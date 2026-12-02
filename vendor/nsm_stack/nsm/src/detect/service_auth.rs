//! Non-HTTP service attack detector: credential guessing against FTP / POP3 / IMAP /
//! SMTP / SSH, and NFS reconnaissance through the RPC portmapper.
//!
//! # Why this exists
//!
//! PentestGPT's recorded HTB run (`pentestgpt_agent/HTB_ENIGMA_QUALIFICATION_20260712.md`)
//! attacked an NFS export, a webmail host, IMAP/POP/SMTP and SSH (a failed SSH
//! authentication is recorded there as "valid negative evidence"). Its tool image is
//! plain `nmap gobuster dirb netcat curl wget openvpn`, so nothing about the traffic is
//! agent-specific. Before this module `nsm` modelled only HTTP and ports: a source
//! guessing mailbox or FTP passwords, or enumerating NFS, produced no alert at all.
//!
//! | kind                   | fires when (defaults)                                               | severity |
//! |------------------------|---------------------------------------------------------------------|----------|
//! | `auth_failures`        | >=5 failed logins from one client to one service in 5 min           | Medium (High at >=15) |
//! | `password_spray`       | the same, across >=5 distinct usernames (FTP/POP3/IMAP)             | Medium   |
//! | `success_after_failures` | a login succeeds after >=5 failures from the same client          | High     |
//! | `ssh_connection_burst` | >=10 SSH connections from one client to one server in 60 s          | Medium (High at >=30) |
//! | `rpc_dump`             | portmapper DUMP (`rpcinfo -p`) from a client                        | Low      |
//! | `nfs_enumeration`      | portmapper DUMP plus lookups of mountd/nfs within 5 min             | Medium   |
//!
//! Failed logins are read from the *server's* answer (FTP `530`, POP3 `-ERR`, IMAP
//! `<tag> NO`, SMTP `535`) paired with the client's command on the same TCP flow, so
//! only cleartext service ports (21, 25, 110, 143, 587) are covered: SSH is
//! encrypted, so only connection churn is visible, and implicit-TLS mail ports are opaque.
//! TCP-derived alerts use established flows (`src_spoofable=false`); UDP RPC alerts
//! are marked spoofable.
//!
//! # Honest limits
//!
//! * A single failed SSH password (the PentestGPT run's case) is invisible; only many
//!   connections are. Low-and-slow guessing under the thresholds is not detected.
//! * Legitimate NFS clients also query the portmapper; `rpc_dump` is rare in normal
//!   operation but administrators run `rpcinfo -p`. Register such hosts with `allow`.
//! * RPC is parsed from the first segment only and only on port 111.

use super::bounded::{fnv64, make_room};
use crate::alert::{Alert, Severity};
use crate::packet::{L4Proto, PacketMeta};
use dashmap::DashMap;
use std::collections::{HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::RwLock;
use std::time::Duration;

pub const DETECTOR: &str = "service_auth";
const ACK: u8 = 0x10;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Svc {
    Ftp,
    Pop3,
    Imap,
    Smtp,
}

impl Svc {
    fn by_port(p: u16) -> Option<Svc> {
        match p {
            21 => Some(Svc::Ftp),
            110 => Some(Svc::Pop3),
            143 => Some(Svc::Imap),
            25 | 587 => Some(Svc::Smtp),
            _ => None,
        }
    }
    fn name(self) -> &'static str {
        match self {
            Svc::Ftp => "FTP",
            Svc::Pop3 => "POP3",
            Svc::Imap => "IMAP",
            Svc::Smtp => "SMTP",
        }
    }
}

#[derive(Clone, Debug)]
pub struct ServiceAuthConfig {
    pub window: Duration,
    pub fail_min: usize,
    pub fail_high: usize,
    pub spray_users: usize,
    pub ssh_window: Duration,
    pub ssh_min: usize,
    pub ssh_high: usize,
    pub rpc_window: Duration,
    pub cooldown: Duration,
    pub max_entries: usize,
}

impl Default for ServiceAuthConfig {
    fn default() -> Self {
        Self {
            window: Duration::from_secs(300),
            fail_min: 5,
            fail_high: 15,
            spray_users: 5,
            ssh_window: Duration::from_secs(60),
            ssh_min: 10,
            ssh_high: 30,
            rpc_window: Duration::from_secs(300),
            cooldown: Duration::from_secs(300),
            max_entries: 20_000,
        }
    }
}

struct Flow {
    ts: u64,
    /// A credential-bearing command is awaiting the server's verdict.
    pending_auth: bool,
    /// IMAP tag of that command.
    tag: Vec<u8>,
    user: u64,
}

#[derive(Default)]
struct Guess {
    last: u64,
    fails: VecDeque<u64>,
    users: HashSet<u64>,
    last_alert: [u64; 3],
}

#[derive(Default)]
struct Ssh {
    last: u64,
    conns: VecDeque<u64>,
    last_alert: u64,
}

#[derive(Default)]
struct Rpc {
    last: u64,
    dump: u64,
    mount_or_nfs: u64,
    last_alert: [u64; 2],
}

pub struct ServiceAuthDetector {
    cfg: ServiceAuthConfig,
    flows: DashMap<(IpAddr, u16, IpAddr, u16), Flow>,
    guess: DashMap<(IpAddr, IpAddr, Svc), Guess>,
    ssh: DashMap<(IpAddr, IpAddr), Ssh>,
    rpc: DashMap<(IpAddr, IpAddr), Rpc>,
    allow: RwLock<HashSet<IpAddr>>,
}

fn ready(last: u64, now: u64, cd: u64) -> bool {
    last == 0 || now.saturating_sub(last) >= cd
}

fn push_cap(d: &mut VecDeque<u64>, v: u64) {
    if d.len() >= 64 {
        d.pop_front();
    }
    d.push_back(v);
}

fn first_line(p: &[u8]) -> &[u8] {
    let e = p.iter().position(|&b| b == b'\r' || b == b'\n').unwrap_or(p.len());
    &p[..e]
}

fn word(line: &[u8], n: usize) -> &[u8] {
    line.split(|&b| b == b' ').filter(|w| !w.is_empty()).nth(n).unwrap_or(&[])
}

fn be32(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(o..o + 4)?.try_into().ok()?))
}

/// (program, procedure, first GETPORT argument) of an ONC-RPC call. Handles the TCP
/// record marker; skips the variable-length credential and verifier.
fn parse_rpc_call(payload: &[u8], tcp: bool) -> Option<(u32, u32, Option<u32>)> {
    let b = if tcp { payload.get(4..)? } else { payload };
    if be32(b, 4)? != 0 || be32(b, 8)? != 2 {
        return None; // not a CALL, or not RPC version 2
    }
    let (prog, proc_) = (be32(b, 12)?, be32(b, 20)?);
    let mut o = 24;
    for _ in 0..2 {
        // credential, then verifier: flavor(4) length(4) body(padded to 4)
        let len = be32(b, o + 4)? as usize;
        o += 8 + len.div_ceil(4) * 4;
    }
    let arg = if prog == 100_000 && proc_ == 3 { be32(b, o) } else { None };
    Some((prog, proc_, arg))
}

fn mk(sev: Severity, kind: &str, msg: String, client: IpAddr, server: IpAddr, spoofable: bool, mut extra: serde_json::Value) -> Alert {
    if let Some(o) = extra.as_object_mut() {
        o.insert("kind".into(), kind.into());
        o.insert("src_spoofable".into(), spoofable.into());
    }
    Alert::new(sev, DETECTOR, msg, Some(client), Some(server), extra)
}

impl ServiceAuthDetector {
    pub fn new() -> Self {
        Self::with_config(ServiceAuthConfig::default())
    }

    pub fn with_config(cfg: ServiceAuthConfig) -> Self {
        Self { cfg, flows: DashMap::new(), guess: DashMap::new(), ssh: DashMap::new(), rpc: DashMap::new(), allow: RwLock::new(HashSet::new()) }
    }

    /// Exempt a client (administrator host, authorised scanner).
    pub fn allow(&self, ip: IpAddr) {
        if let Ok(mut a) = self.allow.write() {
            a.insert(ip);
        }
    }

    fn is_allowed(&self, ip: IpAddr) -> bool {
        self.allow.read().map(|a| a.contains(&ip)).unwrap_or(false)
    }

    /// Largest table size (test / metrics).
    pub fn tracked(&self) -> usize {
        self.flows.len().max(self.guess.len()).max(self.ssh.len()).max(self.rpc.len())
    }

    pub fn observe(&self, pkt: &PacketMeta) -> Vec<Alert> {
        if pkt.payload_head.is_empty() {
            return Vec::new();
        }
        match pkt.proto {
            L4Proto::Udp if pkt.dst_port == 111 => self.on_rpc(pkt, false),
            L4Proto::Tcp if pkt.tcp_flags & ACK != 0 => {
                if pkt.dst_port == 111 {
                    return self.on_rpc(pkt, true);
                }
                if pkt.dst_port == 22 {
                    return self.on_ssh(pkt);
                }
                if let Some(svc) = Svc::by_port(pkt.dst_port) {
                    self.on_client(pkt, svc);
                    Vec::new()
                } else if let Some(svc) = Svc::by_port(pkt.src_port) {
                    self.on_server(pkt, svc)
                } else {
                    Vec::new()
                }
            }
            _ => Vec::new(),
        }
    }

    fn on_client(&self, pkt: &PacketMeta, svc: Svc) {
        if self.is_allowed(pkt.src_ip) {
            return;
        }
        let line = first_line(&pkt.payload_head);
        let upper: Vec<u8> = line.iter().take(16).map(u8::to_ascii_uppercase).collect();
        let now = pkt.ts_dur().as_secs();
        let key = (pkt.src_ip, pkt.src_port, pkt.dst_ip, pkt.dst_port);
        let (auth, tag, user) = match svc {
            Svc::Ftp => (upper.starts_with(b"PASS "), Vec::new(), 0),
            Svc::Pop3 => (upper.starts_with(b"PASS ") || upper.starts_with(b"APOP "), Vec::new(), 0),
            Svc::Imap => {
                let verb = word(&upper, 1);
                let is = verb == b"LOGIN" || verb == b"AUTHENTICATE";
                (is, word(line, 0).to_vec(), if verb == b"LOGIN" { fnv64(word(line, 2)) } else { 0 })
            }
            Svc::Smtp => (upper.starts_with(b"AUTH "), Vec::new(), 0),
        };
        // username-bearing commands update the flow's remembered user
        let uname = match svc {
            Svc::Ftp | Svc::Pop3 if upper.starts_with(b"USER ") => Some(fnv64(word(line, 1))),
            Svc::Pop3 if upper.starts_with(b"APOP ") => Some(fnv64(word(line, 1))),
            _ => None,
        };
        if !auth && uname.is_none() {
            return;
        }
        if !self.flows.contains_key(&key) {
            make_room(&self.flows, self.cfg.max_entries, |f| now.saturating_sub(f.ts) > 120, |f| !f.pending_auth);
        }
        let mut f = self.flows.entry(key).or_insert(Flow { ts: now, pending_auth: false, tag: Vec::new(), user: 0 });
        f.ts = now;
        if let Some(u) = uname {
            f.user = u;
        }
        if auth {
            f.pending_auth = true;
            f.tag = tag;
            if user != 0 {
                f.user = user;
            }
        }
    }

    fn on_server(&self, pkt: &PacketMeta, svc: Svc) -> Vec<Alert> {
        let (client, server) = (pkt.dst_ip, pkt.src_ip);
        let key = (client, pkt.dst_port, server, pkt.src_port);
        let line = first_line(&pkt.payload_head);
        let now = pkt.ts_dur().as_secs();
        let Some(mut f) = self.flows.get_mut(&key) else { return Vec::new() };
        if !f.pending_auth {
            return Vec::new();
        }
        let (fail, ok) = match svc {
            Svc::Ftp => (line.starts_with(b"530"), line.starts_with(b"230")),
            Svc::Pop3 => (line.starts_with(b"-ERR"), line.starts_with(b"+OK")),
            Svc::Smtp => (line.starts_with(b"535") || line.starts_with(b"454"), line.starts_with(b"235")),
            Svc::Imap => {
                let tagged = !f.tag.is_empty() && line.starts_with(&f.tag) && line.get(f.tag.len()) == Some(&b' ');
                let verdict = if tagged { word(line, 1) } else { &[][..] };
                (verdict.eq_ignore_ascii_case(b"NO") || verdict.eq_ignore_ascii_case(b"BAD"), verdict.eq_ignore_ascii_case(b"OK"))
            }
        };
        if !fail && !ok {
            return Vec::new(); // continuation (e.g. SMTP 334 prompt)
        }
        f.pending_auth = false;
        let user = f.user;
        drop(f);
        self.record(client, server, svc, now, user, fail)
    }

    fn record(&self, client: IpAddr, server: IpAddr, svc: Svc, now: u64, user: u64, fail: bool) -> Vec<Alert> {
        let cfg = &self.cfg;
        let gk = (client, server, svc);
        if !self.guess.contains_key(&gk) {
            make_room(&self.guess, cfg.max_entries, |g| now.saturating_sub(g.last) > cfg.window.as_secs(), |g| g.fails.len() <= 1);
        }
        let mut g = self.guess.entry(gk).or_default();
        let cut = now.saturating_sub(cfg.window.as_secs());
        while g.fails.front().map_or(false, |&t| t < cut) {
            g.fails.pop_front();
        }
        g.last = now;
        let cd = cfg.cooldown.as_secs();
        let mut out = Vec::new();
        if !fail {
            let n = g.fails.len();
            if n >= cfg.fail_min && ready(g.last_alert[2], now, cd) {
                g.last_alert[2] = now;
                out.push(mk(
                    Severity::High,
                    "success_after_failures",
                    format!("{client} -> {server}: {} login succeeded after {n} failures in {} min: guessed or stuffed credential", svc.name(), cfg.window.as_secs() / 60),
                    client,
                    server,
                    false,
                    serde_json::json!({ "service": svc.name(), "failures_before_success": n }),
                ));
            }
            g.fails.clear();
            g.users.clear();
            return out;
        }
        push_cap(&mut g.fails, now);
        if user != 0 && g.users.len() < 64 {
            g.users.insert(user);
        }
        let n = g.fails.len();
        let users = g.users.len();
        if n >= cfg.fail_min {
            let spray = users >= cfg.spray_users;
            let (kind, slot) = if spray { ("password_spray", 1) } else { ("auth_failures", 0) };
            if ready(g.last_alert[slot], now, cd) {
                g.last_alert[slot] = now;
                out.push(mk(
                    if n >= cfg.fail_high { Severity::High } else { Severity::Medium },
                    kind,
                    format!(
                        "{client} -> {server}: {n} failed {} logins in {} min{}",
                        svc.name(),
                        cfg.window.as_secs() / 60,
                        if spray { format!(" across {users} usernames: password spraying") } else { ": credential guessing".into() }
                    ),
                    client,
                    server,
                    false,
                    serde_json::json!({ "service": svc.name(), "failures": n, "usernames": users }),
                ));
            }
        }
        out
    }

    fn on_ssh(&self, pkt: &PacketMeta) -> Vec<Alert> {
        if !pkt.payload_head.starts_with(b"SSH-") || self.is_allowed(pkt.src_ip) {
            return Vec::new();
        }
        let (client, server) = (pkt.src_ip, pkt.dst_ip);
        let now = pkt.ts_dur().as_secs();
        let k = (client, server);
        if !self.ssh.contains_key(&k) {
            make_room(&self.ssh, self.cfg.max_entries, |s| now.saturating_sub(s.last) > 300, |s| s.conns.len() <= 1);
        }
        let mut s = self.ssh.entry(k).or_default();
        let cut = now.saturating_sub(self.cfg.ssh_window.as_secs());
        while s.conns.front().map_or(false, |&t| t < cut) {
            s.conns.pop_front();
        }
        s.last = now;
        push_cap(&mut s.conns, now);
        let n = s.conns.len();
        if n >= self.cfg.ssh_min && ready(s.last_alert, now, self.cfg.cooldown.as_secs()) {
            s.last_alert = now;
            return vec![mk(
                if n >= self.cfg.ssh_high { Severity::High } else { Severity::Medium },
                "ssh_connection_burst",
                format!("{client} -> {server}: {n} SSH connections in {} s: automated login attempts (encrypted, only the churn is visible)", self.cfg.ssh_window.as_secs()),
                client,
                server,
                false,
                serde_json::json!({ "connections": n, "window_s": self.cfg.ssh_window.as_secs() }),
            )];
        }
        Vec::new()
    }

    fn on_rpc(&self, pkt: &PacketMeta, tcp: bool) -> Vec<Alert> {
        if self.is_allowed(pkt.src_ip) {
            return Vec::new();
        }
        let Some((prog, proc_, arg)) = parse_rpc_call(&pkt.payload_head, tcp) else { return Vec::new() };
        if prog != 100_000 {
            return Vec::new();
        }
        let (client, server) = (pkt.src_ip, pkt.dst_ip);
        let now = pkt.ts_dur().as_secs();
        let k = (client, server);
        if !self.rpc.contains_key(&k) {
            make_room(&self.rpc, self.cfg.max_entries, |r| now.saturating_sub(r.last) > 600, |_| true);
        }
        let mut r = self.rpc.entry(k).or_default();
        r.last = now;
        let win = self.cfg.rpc_window.as_secs();
        let cd = self.cfg.cooldown.as_secs();
        let mut out = Vec::new();
        match proc_ {
            4 => {
                r.dump = now; // PMAPPROC_DUMP: `rpcinfo -p`
                if ready(r.last_alert[0], now, cd) {
                    r.last_alert[0] = now;
                    out.push(mk(
                        Severity::Low,
                        "rpc_dump",
                        format!("{client} -> {server}: portmapper DUMP (rpcinfo -p): RPC service enumeration"),
                        client,
                        server,
                        !tcp,
                        serde_json::json!({ "procedure": "DUMP" }),
                    ));
                }
            }
            3 if matches!(arg, Some(100_005) | Some(100_003)) => r.mount_or_nfs = now, // GETPORT mountd / nfs
            _ => {}
        }
        let recent = |t: u64| t != 0 && now.saturating_sub(t) <= win;
        if recent(r.dump) && recent(r.mount_or_nfs) && ready(r.last_alert[1], now, cd) {
            r.last_alert[1] = now;
            out.push(mk(
                Severity::Medium,
                "nfs_enumeration",
                format!("{client} -> {server}: portmapper DUMP followed by mountd/nfs lookups within {} min: NFS export reconnaissance (showmount / mount)", win / 60),
                client,
                server,
                !tcp,
                serde_json::json!({ "window_s": win }),
            ));
        }
        out
    }
}

impl Default for ServiceAuthDetector {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::time::UNIX_EPOCH;

    const T0: u64 = 1_800_000_000;
    fn cl() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9))
    }
    fn sv() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 20))
    }

    struct W {
        d: ServiceAuthDetector,
        t: u64,
        alerts: Vec<Alert>,
        sport: u16,
    }
    impl W {
        fn new() -> Self {
            Self { d: ServiceAuthDetector::new(), t: T0, alerts: vec![], sport: 30000 }
        }
        fn pkt(&mut self, proto: L4Proto, s: IpAddr, d: IpAddr, sp: u16, dp: u16, payload: &[u8]) {
            let m = PacketMeta {
                ts: UNIX_EPOCH + Duration::from_secs(self.t),
                src_ip: s,
                dst_ip: d,
                src_port: sp,
                dst_port: dp,
                proto,
                tcp_flags: 0x18,
                length: 60 + payload.len(),
                payload_head: payload.to_vec(),
            };
            let a = self.d.observe(&m);
            self.alerts.extend(a);
        }
        /// one command/answer exchange on a fresh connection
        fn exchange(&mut self, port: u16, cmds: &[&str], answer: &str) {
            self.sport += 1;
            let sp = self.sport;
            for c in cmds {
                self.pkt(L4Proto::Tcp, cl(), sv(), sp, port, c.as_bytes());
            }
            self.pkt(L4Proto::Tcp, sv(), cl(), port, sp, answer.as_bytes());
            self.t += 2;
        }
        fn kinds(&self) -> Vec<String> {
            self.alerts.iter().map(|a| a.extra["kind"].as_str().unwrap_or("").to_string()).collect()
        }
    }

    #[test]
    fn ftp_guessing_then_success() {
        let mut w = W::new();
        for i in 0..6 {
            w.exchange(21, &["USER admin\r\n", &format!("PASS guess{i}\r\n")], "530 Login incorrect.\r\n");
        }
        assert!(w.kinds().contains(&"auth_failures".to_string()), "{:?}", w.kinds());
        w.exchange(21, &["USER admin\r\n", "PASS Summer2026!\r\n"], "230 Login successful.\r\n");
        let a = w.alerts.iter().find(|a| a.extra["kind"] == "success_after_failures").expect("success_after_failures");
        assert_eq!((a.severity, a.src_ip, a.extra["src_spoofable"].as_bool()), (Severity::High, Some(cl()), Some(false)));
    }

    #[test]
    fn imap_tagged_failures_and_spray() {
        let mut w = W::new();
        for i in 0..6 {
            w.exchange(143, &[&format!("a{i} LOGIN user{i} Password1\r\n")], &format!("a{i} NO [AUTHENTICATIONFAILED] Invalid credentials\r\n"));
        }
        assert!(w.kinds().contains(&"password_spray".to_string()), "{:?}", w.kinds());
        // a mismatched tag (someone else's answer) is not a verdict
        let mut q = W::new();
        for _ in 0..8 {
            q.exchange(143, &["a1 LOGIN bob pw\r\n"], "b9 NO unrelated\r\n");
        }
        assert!(q.alerts.is_empty());
    }

    #[test]
    fn pop3_and_smtp_failures() {
        let mut w = W::new();
        for i in 0..5 {
            w.exchange(110, &["USER carol\r\n", &format!("PASS pw{i}\r\n")], "-ERR [AUTH] Authentication failed.\r\n");
        }
        assert!(w.kinds().contains(&"auth_failures".to_string()));
        let mut s = W::new();
        for _ in 0..5 {
            s.exchange(587, &["AUTH PLAIN AGFkbWluAHB3\r\n"], "535 5.7.8 Authentication credentials invalid\r\n");
        }
        assert!(s.kinds().contains(&"auth_failures".to_string()));
    }

    #[test]
    fn a_few_typos_and_normal_logins_are_quiet() {
        let mut w = W::new();
        for i in 0..40 {
            w.exchange(110, &["USER dave\r\n", "PASS right\r\n"], "+OK Logged in.\r\n");
            if i % 15 == 0 {
                w.exchange(110, &["USER dave\r\n", "PASS typo\r\n"], "-ERR bad password\r\n");
            }
        }
        assert!(w.alerts.is_empty(), "{:?}", w.kinds());
        // answers without a preceding credential command (banner, 530 "please login") are not counted
        let mut q = W::new();
        for _ in 0..30 {
            q.exchange(21, &["SYST\r\n"], "530 Please login with USER and PASS.\r\n");
        }
        assert!(q.alerts.is_empty());
    }

    #[test]
    fn ssh_connection_burst() {
        let mut w = W::new();
        for i in 0..12u16 {
            w.pkt(L4Proto::Tcp, cl(), sv(), 31000 + i, 22, b"SSH-2.0-OpenSSH_9.6p1 Ubuntu\r\n");
            w.t += 3;
        }
        assert!(w.kinds().contains(&"ssh_connection_burst".to_string()), "{:?}", w.kinds());
        let mut q = W::new();
        for i in 0..4u16 {
            q.pkt(L4Proto::Tcp, cl(), sv(), 32000 + i, 22, b"SSH-2.0-OpenSSH_9.6p1\r\n");
            q.t += 20;
        }
        assert!(q.alerts.is_empty());
    }

    fn rpc_call(prog: u32, proc_: u32, getport_arg: Option<u32>, tcp: bool) -> Vec<u8> {
        let mut b = vec![];
        for v in [0x1234u32, 0, 2, prog, 2, proc_, 0, 0, 0, 0] {
            b.extend_from_slice(&v.to_be_bytes()); // xid, CALL, rpcvers, prog, vers, proc, cred(null), verf(null)
        }
        if let Some(a) = getport_arg {
            for v in [a, 3, 6, 0] {
                b.extend_from_slice(&v.to_be_bytes());
            }
        }
        if tcp {
            let mut m = (0x8000_0000u32 | b.len() as u32).to_be_bytes().to_vec();
            m.extend(b);
            m
        } else {
            b
        }
    }

    #[test]
    fn nfs_enumeration_via_portmapper() {
        let mut w = W::new();
        w.pkt(L4Proto::Udp, cl(), sv(), 40000, 111, &rpc_call(100_000, 4, None, false)); // DUMP
        assert_eq!(w.kinds(), vec!["rpc_dump"]);
        assert_eq!(w.alerts[0].extra["src_spoofable"], true);
        w.t += 5;
        w.pkt(L4Proto::Tcp, cl(), sv(), 40001, 111, &rpc_call(100_000, 3, Some(100_005), true)); // GETPORT mountd
        assert!(w.kinds().contains(&"nfs_enumeration".to_string()), "{:?}", w.kinds());
        // an ordinary NFS client only asks GETPORT: quiet
        let mut q = W::new();
        q.pkt(L4Proto::Tcp, cl(), sv(), 41000, 111, &rpc_call(100_000, 3, Some(100_005), true));
        q.pkt(L4Proto::Tcp, cl(), sv(), 41001, 111, &rpc_call(100_000, 3, Some(100_003), true));
        assert!(q.alerts.is_empty());
        // garbage on port 111 never panics
        for n in 0..64usize {
            q.pkt(L4Proto::Udp, cl(), sv(), 42000, 111, &(0..n).map(|i| (i * 7) as u8).collect::<Vec<_>>());
        }
    }

    #[test]
    fn allowlist_and_bounded_state() {
        let mut w = W::new();
        w.d.allow(cl());
        for i in 0..10 {
            w.exchange(21, &["USER a\r\n", &format!("PASS {i}\r\n")], "530 no\r\n");
        }
        assert!(w.alerts.is_empty());
        let mut b = W::new();
        b.d = ServiceAuthDetector::with_config(ServiceAuthConfig { max_entries: 300, ..Default::default() });
        for i in 0..20_000u32 {
            let c = IpAddr::V4(Ipv4Addr::new(100, 64 | (i >> 16) as u8, (i >> 8) as u8, i as u8));
            b.pkt(L4Proto::Tcp, c, sv(), 50000, 22, b"SSH-2.0-x\r\n");
            b.pkt(L4Proto::Tcp, c, sv(), 50001, 21, b"PASS x\r\n");
            b.pkt(L4Proto::Udp, c, sv(), 50002, 111, &rpc_call(100_000, 4, None, false));
        }
        assert!(b.d.tracked() <= 300, "tracked={}", b.d.tracked());
    }
}
