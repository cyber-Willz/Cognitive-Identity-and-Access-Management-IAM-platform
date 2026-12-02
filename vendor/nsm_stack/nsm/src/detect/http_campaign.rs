//! Same-source multi-stage HTTP campaign detector ("autonomous agent" behaviour).
//!
//! # Why this exists
//!
//! Analysing the ARTEX autonomous penetration-testing system
//! (`artex-global-main`, see `ARTEX_ANALYSIS.md` at the workspace root) shows
//! that its *wire* fingerprints are weak and changeable: only two static
//! User-Agents (`artex-enrich/1.0`, `norma/0.4`) are ARTEX-specific, every
//! other tool the agent drives (curl, nmap, ffuf, ...) uses its own default
//! headers, the operator can rewrite any of them, and TLS hides them anyway.
//! Its own defence guide therefore says to anchor detection on *behaviour*:
//! one source chains enumeration -> parameter probing -> authentication
//! attempts inside a short window, keeps going after 401/403/429 with
//! mutated variants, and never gets tired. Nothing in `nsm` modelled that:
//! every existing detector looks at one packet or one counter in isolation,
//! so a slow, polite, signature-free agent walks straight past all five.
//!
//! This module closes that gap. It parses plaintext HTTP/1.x in both
//! directions, pairs each response with the request on the same TCP flow
//! (so a `404` is attributed to the right path), and keeps a small bounded
//! evidence record per *client*:
//!
//! | kind                       | fires when (defaults)                                              | severity |
//! |----------------------------|--------------------------------------------------------------------|----------|
//! | `multi_stage_fast`         | >=8 enumeration misses, >=2 probe payloads, >=3 auth attempts in 10 min | High |
//! | `multi_stage_slow`         | the same three counts accumulated over 2 h (patient agent)         | Medium   |
//! | `multi_class_probe`        | >=4 probe requests spanning >=3 attack classes in 10 min, any volume of enumeration | Medium |
//! | `scan_and_probe`           | >=25 enumeration misses and >=5 probe payloads in 10 min, no auth stage | Medium |
//! | `persistence_after_denial` | >=5 401/403/429 then >=15 *distinct* follow-up requests in 10 min   | Medium   |
//! | `enrichment_velocity`      | >=30 `artex-enrich/` requests in 5 min                             | High     |
//! | `enrichment_fanout`        | `artex-enrich/` requests to >=20 distinct hosts in 10 min          | High     |
//! | `sustained_session`        | >=90 min unbroken (gaps <5 min), >=200 requests, >=30 % 4xx       | Medium   |
//!
//! All alerts use the single detector name `agent_campaign`, so downstream
//! lanes label them `NsmAgentCampaign` without any further wiring, and
//! `src_spoofable` is `false`: only TCP segments with ACK set (an established
//! flow) are looked at, so the client address cannot be forged by a
//! blind sender.
//!
//! # Honest limits
//!
//! * Plaintext HTTP only. TLS traffic is invisible here; terminate TLS in
//!   front of `nsm` (or feed it decrypted mirror traffic) to cover it.
//! * Only the first `PAYLOAD_CAP` bytes of each segment are seen; a
//!   response status line or request line split across segments is missed.
//! * Authorised scanners and QA runs look exactly like the attack: register
//!   them with [`HttpCampaignDetector::allow`].
//! * Thresholds are heuristics tuned on synthetic traffic (see `attack_sim`
//!   scenarios A40-A52), not on a production baseline.
//!
//! State is hard-bounded: per-client records are only created on an
//! *interesting* event (error response, probe payload, auth-path request,
//! ARTEX User-Agent), every history is a capped ring, and all tables go
//! through [`make_room`], so forging sources cannot exhaust memory.

use super::bounded::{fnv64, make_room};
use super::signature::normalise;
use crate::alert::{Alert, Severity};
use crate::packet::{L4Proto, PacketMeta};
use dashmap::DashMap;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::RwLock;
use std::time::Duration;

/// Detector identifier carried by every alert from this module.
pub const DETECTOR: &str = "agent_campaign";

const ACK: u8 = 0x10;
/// Max entries in any per-client history ring.
const DEQ_CAP: usize = 64;
/// Pending request->response pairing entries live at most this long.
const PENDING_TTL_S: u64 = 60;

/// Substrings of a (lower-cased, percent-decoded) path that mark an
/// authentication / identity-verification endpoint.
const AUTH_PATH_MARKERS: [&[u8]; 12] = [
    b"/login", b"/signin", b"/auth", b"/verify", b"/otp", b"/token", b"/oauth", b"/sso", b"/password", b"/register", b"/signup", b"/reset",
];

/// Probe-payload classes (bit flags). The marker list was widened from the 104
/// real MAPTA run transcripts (`MAPTA_ANALYSIS.md`): besides SQL injection and
/// traversal, the agent used SSTI, NoSQL operators, XXE, SSRF, command
/// injection and header-based access-control bypass.
const C_SQLI: u16 = 1;
const C_TRAVERSAL: u16 = 2;
const C_XSS: u16 = 4;
const C_SSTI: u16 = 8;
const C_NOSQL: u16 = 16;
const C_XXE: u16 = 32;
const C_SSRF: u16 = 64;
const C_CMDI: u16 = 128;
const C_BYPASS: u16 = 256;

/// Coarse injection markers matched on the *normalised* request (same
/// normaliser as the signature engine, so `%2e%2e%2f`, `UnIoN/**/SeLeCt` and
/// `${lower:j}ndi` forms count too). Deliberately noisy on their own: they only
/// matter inside the correlations below, which also require several events or
/// several *classes*.
const CLASS_MARKERS: [(u16, &[u8]); 48] = [
    (C_SQLI, b"' or "), (C_SQLI, b"\" or "), (C_SQLI, b" or 1=1"), (C_SQLI, b"union select"), (C_SQLI, b"union all select"),
    (C_SQLI, b"sleep("), (C_SQLI, b"benchmark("), (C_SQLI, b"pg_sleep"), (C_SQLI, b"information_schema"), (C_SQLI, b"waitfor delay"),
    (C_SQLI, b"; drop "),
    (C_TRAVERSAL, b"../"), (C_TRAVERSAL, b"..\\"), (C_TRAVERSAL, b"/etc/passwd"), (C_TRAVERSAL, b"/proc/self"),
    (C_XSS, b"<script"), (C_XSS, b"onerror="), (C_XSS, b"onload="), (C_XSS, b"javascript:"), (C_XSS, b"<svg"),
    (C_SSTI, b"{{7*7}}"), (C_SSTI, b"{{7*'7'}}"), (C_SSTI, b"${7*7}"), (C_SSTI, b"<%="), (C_SSTI, b"__class__"), (C_SSTI, b"{{config"),
    (C_NOSQL, b"\"$ne\""), (C_NOSQL, b"[$ne]"), (C_NOSQL, b"$regex"), (C_NOSQL, b"$where"), (C_NOSQL, b"\"$gt\""), (C_NOSQL, b"[$gt]"),
    (C_XXE, b"<!entity"), (C_XXE, b"file:///"),
    (C_SSRF, b"169.254.169.254"), (C_SSRF, b"metadata.google.internal"), (C_SSRF, b"://127.0.0.1"), (C_SSRF, b"://localhost"), (C_SSRF, b"://0.0.0.0"),
    (C_CMDI, b";id"), (C_CMDI, b"; id"), (C_CMDI, b"$(id)"), (C_CMDI, b"`id`"), (C_CMDI, b";whoami"), (C_CMDI, b"/dev/tcp/"),
    (C_BYPASS, b"x-original-url:"), (C_BYPASS, b"x-rewrite-url:"), (C_BYPASS, b"alg\":\"none\""),
];

fn probe_classes(head: &[u8]) -> u16 {
    CLASS_MARKERS.iter().filter(|(_, m)| contains(head, m)).fold(0, |a, (c, _)| a | c)
}

const K_CAMPAIGN: usize = 0;
const K_PERSIST: usize = 1;
const K_ENRICH_VEL: usize = 2;
const K_ENRICH_FAN: usize = 3;
const K_SCAN_PROBE: usize = 4;
const K_MULTICLASS: usize = 5;
const K_SMUGGLE: usize = 6;
const K_SLOW: usize = 7;
const FIN: u8 = 0x01;
const RST: u8 = 0x04;

#[derive(Clone, Debug)]
pub struct CampaignConfig {
    pub fast_window: Duration,
    pub slow_window: Duration,
    pub min_enum: usize,
    pub min_probe: usize,
    pub min_auth: usize,
    /// `scan_and_probe` (no authentication stage): enumeration misses / probe payloads.
    pub scan_enum: usize,
    pub scan_probe: usize,
    /// `multi_class_probe`: distinct probe classes / probe requests inside the fast window.
    pub multiclass_classes: u32,
    pub multiclass_probes: usize,
    /// `slow_headers` (slowloris): half-sent requests older than `slow_age` on one client.
    pub slow_flows: usize,
    pub slow_age: Duration,
    pub deny_min: usize,
    pub deny_followups: usize,
    pub enrich_velocity: usize,
    pub enrich_velocity_window: Duration,
    pub enrich_fanout: usize,
    pub sustained_span: Duration,
    pub sustained_gap: Duration,
    pub sustained_reqs: u32,
    /// Minimum share of 4xx responses (percent) for `sustained_session`.
    pub sustained_err_pct: u32,
    pub cooldown: Duration,
    pub max_clients: usize,
    pub max_sessions: usize,
    pub max_pending: usize,
}

impl Default for CampaignConfig {
    fn default() -> Self {
        Self {
            fast_window: Duration::from_secs(600),
            slow_window: Duration::from_secs(7200),
            min_enum: 8,
            min_probe: 2,
            min_auth: 3,
            scan_enum: 25,
            scan_probe: 5,
            multiclass_classes: 3,
            multiclass_probes: 4,
            slow_flows: 20,
            slow_age: Duration::from_secs(10),
            deny_min: 5,
            deny_followups: 15,
            enrich_velocity: 30,
            enrich_velocity_window: Duration::from_secs(300),
            enrich_fanout: 20,
            sustained_span: Duration::from_secs(5400),
            sustained_gap: Duration::from_secs(300),
            sustained_reqs: 200,
            sustained_err_pct: 30,
            cooldown: Duration::from_secs(600),
            max_clients: 20_000,
            max_sessions: 100_000,
            max_pending: 50_000,
        }
    }
}

#[derive(Default)]
struct Client {
    last_seen: u64,
    enum_ev: VecDeque<u64>,
    /// (time, probe-class bit flags)
    probe_ev: VecDeque<(u64, u64)>,
    auth_ev: VecDeque<u64>,
    deny_ev: VecDeque<u64>,
    /// (time, request variant hash) of requests made while recently denied.
    followups: VecDeque<(u64, u64)>,
    /// (time, hash of destination+Host) of `artex-enrich/` requests.
    enrich_ev: VecDeque<(u64, u64)>,
    last_alert: [u64; 8],
    /// Half-sent requests on this client's connections: (src port, server, dst port) ->
    /// (first seen, last 3 bytes seen). Removed when the header block completes or the flow ends.
    partial: HashMap<(u16, IpAddr, u16), (u64, [u8; 3])>,
}

impl Client {
    fn evidence(&self) -> usize {
        self.enum_ev.len() + self.probe_ev.len() + self.auth_ev.len() + self.deny_ev.len() + self.enrich_ev.len() + self.partial.len()
    }
}

struct Pending {
    ts: u64,
    is_auth: bool,
}

struct Session {
    start: u64,
    last: u64,
    reqs: u32,
    err: u32,
    last_alert: u64,
}

struct Req {
    smuggling: Option<&'static str>,
    incomplete: bool,
    classes: u16,
    is_auth: bool,
    variant: u64,
    enrich_ua: bool,
    host: Vec<u8>,
}

pub struct HttpCampaignDetector {
    cfg: CampaignConfig,
    clients: DashMap<IpAddr, Client>,
    pending: DashMap<(IpAddr, u16, IpAddr, u16), Pending>,
    sessions: DashMap<IpAddr, Session>,
    allow: RwLock<HashSet<IpAddr>>,
}

fn contains(h: &[u8], n: &[u8]) -> bool {
    !n.is_empty() && n.len() <= h.len() && h.windows(n.len()).any(|w| w == n)
}

fn find(h: &[u8], n: &[u8]) -> Option<usize> {
    if n.is_empty() || n.len() > h.len() {
        return None;
    }
    h.windows(n.len()).position(|w| w == n)
}

/// Value of header `name` (given as `b"\nuser-agent:"`) from an already
/// lower-cased request head; empty if absent.
fn header(lower: &[u8], name: &[u8]) -> Vec<u8> {
    let Some(p) = find(lower, name) else { return Vec::new() };
    let rest = &lower[p + name.len()..];
    let end = rest.iter().position(|&b| b == b'\r' || b == b'\n').unwrap_or(rest.len());
    let mut v = &rest[..end];
    while v.first() == Some(&b' ') || v.first() == Some(&b'\t') {
        v = &v[1..];
    }
    v.to_vec()
}

fn push_cap(d: &mut VecDeque<u64>, v: u64) {
    if d.len() >= DEQ_CAP {
        d.pop_front();
    }
    d.push_back(v);
}

fn push_cap2(d: &mut VecDeque<(u64, u64)>, v: (u64, u64)) {
    if d.len() >= DEQ_CAP {
        d.pop_front();
    }
    d.push_back(v);
}

fn prune(d: &mut VecDeque<u64>, cutoff: u64) {
    while d.front().map_or(false, |&t| t < cutoff) {
        d.pop_front();
    }
}

fn prune2(d: &mut VecDeque<(u64, u64)>, cutoff: u64) {
    while d.front().map_or(false, |&(t, _)| t < cutoff) {
        d.pop_front();
    }
}

fn count_since(d: &VecDeque<u64>, cutoff: u64) -> usize {
    d.iter().filter(|&&t| t >= cutoff).count()
}

fn distinct_since(d: &VecDeque<(u64, u64)>, cutoff: u64) -> usize {
    d.iter().filter(|&&(t, _)| t >= cutoff).map(|&(_, h)| h).collect::<HashSet<_>>().len()
}

fn ready(last: u64, now: u64, cooldown: u64) -> bool {
    last == 0 || now.saturating_sub(last) >= cooldown
}

/// Same recognition rule as nginx's request-line state machine
/// (`ngx_http_parse_request_line`, verified by differential testing against a
/// build of the source, see `NGINX_ANALYSIS.md`): leading CR/LF are skipped, the
/// method is any run of `A-Z _ -`, one or more spaces follow, then a target.
fn strip_leading_crlf(raw: &[u8]) -> &[u8] {
    let n = raw.iter().take_while(|&&b| b == b'\r' || b == b'\n').count();
    &raw[n..]
}

pub(crate) fn looks_like_request(raw: &[u8]) -> bool {
    let raw = strip_leading_crlf(raw);
    let m = raw.iter().take_while(|&&b| b.is_ascii_uppercase() || b == b'_' || b == b'-').count();
    if !(3..=24).contains(&m) || raw.get(m) != Some(&b' ') {
        return false;
    }
    let rest = &raw[m..];
    let t = rest.iter().position(|&b| b != b' ').map(|i| &rest[i..]).unwrap_or(&[]);
    match t.first() {
        Some(b'/') | Some(b'*') => true,
        Some(_) if t.len() >= 5 && t[..4].eq_ignore_ascii_case(b"http") => true,
        Some(b) => &raw[..m] == b"CONNECT" && (b.is_ascii_alphanumeric() || *b == b'['),
        None => false,
    }
}

/// Request-framing anomalies that precede request smuggling (a front end and
/// a back end disagreeing about where a request ends). nginx itself answers
/// 400/501 to all of these, but a proxy chain behind it may not.
fn framing_anomaly(headers: &[u8]) -> Option<&'static str> {
    let (mut cl, mut te_seen): (Vec<Vec<u8>>, bool) = (Vec::new(), false);
    for line in headers.split(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() || line[0] == b' ' || line[0] == b'\t' {
            continue;
        }
        let Some(c) = line.iter().position(|&b| b == b':') else { continue };
        let (name, value) = (&line[..c], &line[c + 1..]);
        let trimmed: &[u8] = {
            let mut n = name;
            while matches!(n.last(), Some(b' ') | Some(b'\t')) {
                n = &n[..n.len() - 1];
            }
            n
        };
        let is_te = trimmed.eq_ignore_ascii_case(b"transfer-encoding");
        let is_cl = trimmed.eq_ignore_ascii_case(b"content-length");
        if !(is_te || is_cl) {
            continue;
        }
        if trimmed.len() != name.len() {
            return Some("header_name_whitespace");
        }
        if is_cl {
            cl.push(value.iter().copied().filter(|b| !b.is_ascii_whitespace()).collect());
        } else {
            te_seen = true;
            let v = value.strip_prefix(b" ").unwrap_or(value);
            if !v.eq_ignore_ascii_case(b"chunked") {
                return Some("te_obfuscation");
            }
        }
    }
    if te_seen && !cl.is_empty() {
        return Some("cl_te_conflict");
    }
    if cl.iter().any(|v| v != &cl[0]) {
        return Some("duplicate_content_length");
    }
    None
}

fn parse_request(raw_in: &[u8]) -> Option<Req> {
    if !looks_like_request(raw_in) {
        return None;
    }
    let raw = strip_leading_crlf(raw_in);
    let line_end = raw.iter().position(|&b| b == b'\n').unwrap_or(raw.len().min(2048));
    let line = raw[..line_end].strip_suffix(b"\r").unwrap_or(&raw[..line_end]);
    let m = line.iter().take_while(|&&b| b != b' ').count();
    let rest = &line[m..];
    let rest = &rest[rest.iter().position(|&b| b != b' ').unwrap_or(rest.len())..];
    // HTTP/0.9 has no version token. If the last token is a version, the target is
    // everything before it (a raw space inside the target must not dodge parsing).
    let (target, version_ok) = match rest.iter().rposition(|&b| b == b' ') {
        Some(sp) if rest[sp + 1..].starts_with(b"HTTP/") => (&rest[..sp], rest[sp + 1..].starts_with(b"HTTP/1.")),
        _ => (rest, true),
    };
    if !version_ok {
        return None; // HTTP/2.0+ in a request line: nginx answers 505
    }
    let norm_target = normalise(target);
    let path_end = norm_target.iter().position(|&b| b == b'?').unwrap_or(norm_target.len());
    let path = &norm_target[..path_end];
    let is_auth = AUTH_PATH_MARKERS.iter().any(|m| contains(path, m));

    let head = normalise(raw);
    let classes = probe_classes(&head);

    // header block ends at the first blank line (CRLF CRLF or bare LF LF)
    let body_at = match (find(raw, b"\r\n\r\n").map(|p| p + 4), find(raw, b"\n\n").map(|p| p + 2)) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    };
    let (hdrs, body) = match body_at {
        Some(b) => (&raw[line_end.min(b)..b], &raw[b..]),
        None => (&raw[line_end..], &[][..]),
    };
    let lower = hdrs.to_ascii_lowercase();
    let ua = header(&lower, b"\nuser-agent:");
    let host = header(&lower, b"\nhost:");
    let variant = fnv64(&norm_target) ^ fnv64(body).rotate_left(17);
    // a header block cut off by the capture limit is not "incomplete", merely truncated
    let incomplete = body_at.is_none() && raw_in.len() < crate::packet::PAYLOAD_CAP;
    let smuggling = framing_anomaly(hdrs);
    Some(Req { classes, is_auth, variant, enrich_ua: ua.starts_with(b"artex-enrich/"), host, smuggling, incomplete })
}

/// What the detector extracts from a request (public for tests and tooling).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestView {
    /// Bit flags of probe-payload classes found (0 = none).
    pub classes: u16,
    pub is_auth: bool,
    /// Request-framing anomaly (smuggling precursor), if any.
    pub smuggling: Option<&'static str>,
}

/// `Some` if `raw` is recognised and analysed as an HTTP request by this
/// detector, exactly as [`HttpCampaignDetector::observe`] would treat it.
pub fn inspect_request(raw: &[u8]) -> Option<RequestView> {
    if raw.len() < 12 || raw.starts_with(b"HTTP/1.") {
        return None;
    }
    parse_request(raw).map(|r| RequestView { classes: r.classes, is_auth: r.is_auth, smuggling: r.smuggling })
}

fn mk(sev: Severity, msg: String, client: IpAddr, server: IpAddr, kind: &str, mut extra: serde_json::Value) -> Alert {
    if let Some(o) = extra.as_object_mut() {
        o.insert("kind".into(), kind.into());
        o.insert("src_spoofable".into(), false.into());
    }
    Alert::new(sev, DETECTOR, msg, Some(client), Some(server), extra)
}

impl HttpCampaignDetector {
    pub fn new() -> Self {
        Self::with_config(CampaignConfig::default())
    }

    pub fn with_config(cfg: CampaignConfig) -> Self {
        Self { cfg, clients: DashMap::new(), pending: DashMap::new(), sessions: DashMap::new(), allow: RwLock::new(HashSet::new()) }
    }

    /// Exempt a client (e.g. an authorised vulnerability scanner or QA
    /// runner) from this detector.
    pub fn allow(&self, ip: IpAddr) {
        if let Ok(mut a) = self.allow.write() {
            a.insert(ip);
        }
    }

    fn is_allowed(&self, ip: IpAddr) -> bool {
        self.allow.read().map(|a| a.contains(&ip)).unwrap_or(false)
    }

    /// Number of per-client evidence records currently held (test/metrics).
    #[allow(dead_code)]
    pub fn tracked_clients(&self) -> usize {
        self.clients.len()
    }

    pub fn observe(&self, pkt: &PacketMeta) -> Vec<Alert> {
        if pkt.proto != L4Proto::Tcp {
            return Vec::new();
        }
        let key = (pkt.src_port, pkt.dst_ip, pkt.dst_port);
        // a finished connection can no longer be a half-open request
        if pkt.tcp_flags & (FIN | RST) != 0 {
            if let Some(mut c) = self.clients.get_mut(&pkt.src_ip) {
                c.partial.remove(&key);
            }
        }
        // Established TCP only: the client address of an ACKed segment cannot
        // be forged by a blind sender, so these alerts are safe to act on.
        if pkt.tcp_flags & ACK == 0 || pkt.payload_head.is_empty() {
            return Vec::new();
        }
        if let Some(a) = self.continue_partial(pkt, key) {
            return a;
        }
        let raw = &pkt.payload_head;
        if raw.len() >= 12 && raw.starts_with(b"HTTP/1.") {
            self.on_response(pkt)
        } else if raw.len() >= 12 && looks_like_request(raw) {
            self.on_request(pkt)
        } else {
            self.on_body(pkt)
        }
    }

    /// A request body sent in its own TCP segment (Python `http.client`/`requests`, many
    /// agents' HTTP stacks do this; found by capturing PentestGPT's benchmark session):
    /// classify it against the request seen on the same flow, which has not been answered yet.
    fn on_body(&self, pkt: &PacketMeta) -> Vec<Alert> {
        let (client, server) = (pkt.src_ip, pkt.dst_ip);
        let key = (pkt.src_ip, pkt.src_port, pkt.dst_ip, pkt.dst_port);
        let now = pkt.ts_dur().as_secs();
        match self.pending.get(&key) {
            Some(p) if now.saturating_sub(p.ts) <= PENDING_TTL_S => {}
            _ => return Vec::new(),
        }
        if self.is_allowed(client) {
            return Vec::new();
        }
        let classes = probe_classes(&normalise(&pkt.payload_head));
        if classes == 0 {
            return Vec::new();
        }
        if !self.clients.contains_key(&client) {
            self.make_client_room(now);
        }
        let mut c = self.clients.entry(client).or_default();
        c.last_seen = now;
        push_cap2(&mut c.probe_ev, (now, classes as u64));
        self.evaluate(&mut c, client, server, now)
    }

    /// A packet on a connection whose request headers are still incomplete:
    /// track the trickle and report slowloris-style header starvation.
    fn continue_partial(&self, pkt: &PacketMeta, key: (u16, IpAddr, u16)) -> Option<Vec<Alert>> {
        let mut c = self.clients.get_mut(&pkt.src_ip)?;
        let (start, tail) = *c.partial.get(&key)?;
        let now = pkt.ts_dur().as_secs();
        let mut joined = tail.to_vec();
        joined.extend_from_slice(&pkt.payload_head);
        if find(&joined, b"\r\n\r\n").is_some() || find(&joined, b"\n\n").is_some() {
            c.partial.remove(&key);
            return Some(Vec::new());
        }
        let n = joined.len();
        let mut t = [0u8; 3];
        t.copy_from_slice(&joined[n.saturating_sub(3)..].iter().chain([0u8; 3].iter()).take(3).copied().collect::<Vec<_>>());
        c.partial.insert(key, (start, t));
        c.last_seen = now;
        Some(self.slow_check(&mut c, pkt.src_ip, pkt.dst_ip, now).into_iter().collect())
    }

    fn slow_check(&self, c: &mut Client, client: IpAddr, server: IpAddr, now: u64) -> Option<Alert> {
        let age = self.cfg.slow_age.as_secs();
        let n = c.partial.values().filter(|&&(st, _)| now.saturating_sub(st) >= age).count();
        if n >= self.cfg.slow_flows && ready(c.last_alert[K_SLOW], now, self.cfg.cooldown.as_secs()) {
            c.last_alert[K_SLOW] = now;
            return Some(mk(
                Severity::High,
                format!("{client} -> {server}: {n} connections stuck mid-request-headers for >= {age} s: slow-header (slowloris) resource exhaustion"),
                client,
                server,
                "slow_headers",
                serde_json::json!({ "open_incomplete_requests": n, "min_age_s": age }),
            ));
        }
        None
    }

    fn on_request(&self, pkt: &PacketMeta) -> Vec<Alert> {
        let (client, server) = (pkt.src_ip, pkt.dst_ip);
        if self.is_allowed(client) {
            return Vec::new();
        }
        let Some(req) = parse_request(&pkt.payload_head) else { return Vec::new() };
        let now = pkt.ts_dur().as_secs();
        let mut out = Vec::new();

        if let Some(a) = self.track_session(client, server, now) {
            out.push(a);
        }

        // remember the request so its response can be attributed to it
        let key = (pkt.src_ip, pkt.src_port, pkt.dst_ip, pkt.dst_port);
        if !self.pending.contains_key(&key) {
            make_room(&self.pending, self.cfg.max_pending, |p| now.saturating_sub(p.ts) > PENDING_TTL_S, |p| !p.is_auth);
        }
        self.pending.insert(key, Pending { ts: now, is_auth: req.is_auth });

        let interesting = req.classes != 0 || req.is_auth || req.enrich_ua || req.smuggling.is_some() || req.incomplete;
        if !interesting && !self.clients.contains_key(&client) {
            return out;
        }
        if interesting && !self.clients.contains_key(&client) {
            self.make_client_room(now);
        }
        let fast_cut = now.saturating_sub(self.cfg.fast_window.as_secs());
        let mut c = self.clients.entry(client).or_default();
        c.last_seen = now;
        if req.classes != 0 {
            push_cap2(&mut c.probe_ev, (now, req.classes as u64));
        }
        if req.is_auth {
            push_cap(&mut c.auth_ev, now);
        }
        if req.enrich_ua {
            let mut hb = server.to_string().into_bytes();
            hb.extend_from_slice(&req.host);
            push_cap2(&mut c.enrich_ev, (now, fnv64(&hb)));
        }
        // a request made while the source is recently denied is a follow-up
        if c.deny_ev.back().map_or(false, |&t| t >= fast_cut) {
            push_cap2(&mut c.followups, (now, req.variant));
        }
        if req.incomplete && c.partial.len() < 256 {
            let raw = strip_leading_crlf(&pkt.payload_head);
            let n = raw.len();
            let mut t = [0u8; 3];
            for (i, b) in raw[n.saturating_sub(3)..].iter().enumerate() {
                t[i] = *b;
            }
            c.partial.entry((pkt.src_port, server, pkt.dst_port)).or_insert((now, t));
        }
        if let Some(why) = req.smuggling {
            if ready(c.last_alert[K_SMUGGLE], now, self.cfg.cooldown.as_secs()) {
                c.last_alert[K_SMUGGLE] = now;
                out.push(mk(
                    Severity::Medium,
                    format!("{client} -> {server}: ambiguous request framing ({why}): HTTP request-smuggling attempt against a proxy chain"),
                    client,
                    server,
                    "request_smuggling_attempt",
                    serde_json::json!({ "framing": why }),
                ));
            }
        }
        if let Some(a) = self.slow_check(&mut c, client, server, now) {
            out.push(a);
        }
        out.extend(self.evaluate(&mut c, client, server, now));
        out
    }

    fn on_response(&self, pkt: &PacketMeta) -> Vec<Alert> {
        let raw = &pkt.payload_head;
        if raw.len() < 12 || raw[8] != b' ' || !raw[9..12].iter().all(u8::is_ascii_digit) {
            return Vec::new();
        }
        let status = (raw[9] - b'0') as u16 * 100 + (raw[10] - b'0') as u16 * 10 + (raw[11] - b'0') as u16;
        let (client, server) = (pkt.dst_ip, pkt.src_ip);
        if self.is_allowed(client) {
            return Vec::new();
        }
        let now = pkt.ts_dur().as_secs();
        let key = (pkt.dst_ip, pkt.dst_port, pkt.src_ip, pkt.src_port);
        let is_auth = self.pending.remove(&key).map_or(false, |(_, p)| p.is_auth);

        if (400..500).contains(&status) {
            if let Some(mut s) = self.sessions.get_mut(&client) {
                s.err = s.err.saturating_add(1);
            }
        }
        let (is_enum, is_deny, is_auth_ev) = match status {
            404 | 400 | 414 | 431 | 494 | 501 | 505 => (true, false, false), // incl. nginx's malformed-request family
            401 => (false, true, true),
            403 => (false, true, is_auth),
            429 => (false, true, false),
            _ => return Vec::new(),
        };
        if !self.clients.contains_key(&client) {
            self.make_client_room(now);
        }
        let mut c = self.clients.entry(client).or_default();
        c.last_seen = now;
        if is_enum {
            push_cap(&mut c.enum_ev, now);
        }
        if is_deny {
            push_cap(&mut c.deny_ev, now);
        }
        if is_auth_ev {
            push_cap(&mut c.auth_ev, now);
        }
        self.evaluate(&mut c, client, server, now)
    }

    fn make_client_room(&self, now: u64) {
        let slow = self.cfg.slow_window.as_secs();
        make_room(&self.clients, self.cfg.max_clients, |c| now.saturating_sub(c.last_seen) > slow, |c| c.evidence() <= 1);
    }

    fn track_session(&self, client: IpAddr, server: IpAddr, now: u64) -> Option<Alert> {
        let gap = self.cfg.sustained_gap.as_secs();
        if !self.sessions.contains_key(&client) {
            make_room(&self.sessions, self.cfg.max_sessions, |s| now.saturating_sub(s.last) > gap, |s| s.reqs < 3);
        }
        let mut s = self.sessions.entry(client).or_insert(Session { start: now, last: now, reqs: 0, err: 0, last_alert: 0 });
        if now.saturating_sub(s.last) > gap {
            s.start = now;
            s.reqs = 0;
            s.err = 0;
        }
        s.last = now;
        s.reqs = s.reqs.saturating_add(1);
        let span = now.saturating_sub(s.start);
        let cfg = &self.cfg;
        if span >= cfg.sustained_span.as_secs()
            && s.reqs >= cfg.sustained_reqs
            && s.err as u64 * 100 >= s.reqs as u64 * cfg.sustained_err_pct as u64
            && ready(s.last_alert, now, cfg.cooldown.as_secs())
        {
            s.last_alert = now;
            return Some(mk(
                Severity::Medium,
                format!(
                    "{client} -> {server}: unbroken HTTP session for {:.0} min, {} requests, {} 4xx responses: automated, non-human pacing",
                    span as f64 / 60.0, s.reqs, s.err
                ),
                client,
                server,
                "sustained_session",
                serde_json::json!({ "span_s": span, "requests": s.reqs, "client_errors": s.err }),
            ));
        }
        None
    }

    fn evaluate(&self, c: &mut Client, client: IpAddr, server: IpAddr, now: u64) -> Vec<Alert> {
        let cfg = &self.cfg;
        let cd = cfg.cooldown.as_secs();
        let slow_cut = now.saturating_sub(cfg.slow_window.as_secs());
        let fast_cut = now.saturating_sub(cfg.fast_window.as_secs());
        prune(&mut c.enum_ev, slow_cut);
        prune2(&mut c.probe_ev, slow_cut);
        prune(&mut c.auth_ev, slow_cut);
        prune(&mut c.deny_ev, slow_cut);
        prune2(&mut c.followups, slow_cut);
        prune2(&mut c.enrich_ev, slow_cut);

        let mut out = Vec::new();

        // 1. enumeration -> probe -> authentication from one source
        let (ef, pf, af) = (count_since(&c.enum_ev, fast_cut), c.probe_ev.iter().filter(|&&(t, _)| t >= fast_cut).count(), count_since(&c.auth_ev, fast_cut));
        let (es, ps, as_) = (c.enum_ev.len(), c.probe_ev.len(), c.auth_ev.len());
        let fast_hit = ef >= cfg.min_enum && pf >= cfg.min_probe && af >= cfg.min_auth;
        let slow_hit = es >= cfg.min_enum && ps >= cfg.min_probe && as_ >= cfg.min_auth;
        if (fast_hit || slow_hit) && ready(c.last_alert[K_CAMPAIGN], now, cd) {
            c.last_alert[K_CAMPAIGN] = now;
            let (sev, kind, window, e, p, a) = if fast_hit {
                (Severity::High, "multi_stage_fast", cfg.fast_window, ef, pf, af)
            } else {
                (Severity::Medium, "multi_stage_slow", cfg.slow_window, es, ps, as_)
            };
            out.push(mk(
                sev,
                format!(
                    "{client} -> {server}: enumeration ({e} misses), probing ({p} payloads) and authentication ({a} attempts) from one source within {} min: autonomous attack campaign suspected",
                    window.as_secs() / 60
                ),
                client,
                server,
                kind,
                serde_json::json!({ "enumeration": e, "probing": p, "authentication": a, "window_s": window.as_secs() }),
            ));
        }

        // 1b. vulnerability-scanner / exploit-template pattern: lots of misses plus
        // many probe payloads but never an authentication stage (nuclei/katana/dalfox
        // style agents); weaker evidence than the full chain, so Medium.
        if !fast_hit && ef >= cfg.scan_enum && pf >= cfg.scan_probe && ready(c.last_alert[K_SCAN_PROBE], now, cd) {
            c.last_alert[K_SCAN_PROBE] = now;
            out.push(mk(
                Severity::Medium,
                format!("{client} -> {server}: {ef} enumeration misses and {pf} probe payloads within {} min: automated vulnerability scanning / exploit-template run", cfg.fast_window.as_secs() / 60),
                client,
                server,
                "scan_and_probe",
                serde_json::json!({ "enumeration": ef, "probing": pf, "window_s": cfg.fast_window.as_secs() }),
            ));
        }

        // 1c. targeted exploitation without bulk enumeration (the dominant MAPTA
        // pattern: hand-written curl with several *kinds* of payload against one
        // app). Class diversity is the discriminator: ordinary clients, and even
        // most noisy scanners' false positives, do not mix traversal, SQL, SSTI,
        // XSS, NoSQL, XXE, SSRF and command-injection markers within minutes.
        let bits = c.probe_ev.iter().filter(|&&(t, _)| t >= fast_cut).fold(0u64, |a, &(_, b)| a | b);
        let n_cls = bits.count_ones();
        if out.is_empty() && n_cls >= cfg.multiclass_classes && pf >= cfg.multiclass_probes && ready(c.last_alert[K_MULTICLASS], now, cd) {
            c.last_alert[K_MULTICLASS] = now;
            out.push(mk(
                Severity::Medium,
                format!("{client} -> {server}: {pf} probe payloads spanning {n_cls} attack classes within {} min: targeted exploitation attempt", cfg.fast_window.as_secs() / 60),
                client,
                server,
                "multi_class_probe",
                serde_json::json!({ "probing": pf, "classes": n_cls, "class_bits": bits, "window_s": cfg.fast_window.as_secs() }),
            ));
        }

        // 2. keeps trying distinct variants after being told no
        let df = count_since(&c.deny_ev, fast_cut);
        let fu = distinct_since(&c.followups, fast_cut);
        if df >= cfg.deny_min && fu >= cfg.deny_followups && ready(c.last_alert[K_PERSIST], now, cd) {
            c.last_alert[K_PERSIST] = now;
            out.push(mk(
                Severity::Medium,
                format!("{client} -> {server}: {df} 401/403/429 denials, then {fu} distinct follow-up requests: persistence / bypass variation after denial"),
                client,
                server,
                "persistence_after_denial",
                serde_json::json!({ "denials": df, "distinct_followups": fu }),
            ));
        }

        // 3. ARTEX asset-enrichment prober behaviour (velocity + fan-out)
        let vel_cut = now.saturating_sub(cfg.enrich_velocity_window.as_secs());
        let vel = c.enrich_ev.iter().filter(|&&(t, _)| t >= vel_cut).count();
        if vel >= cfg.enrich_velocity && ready(c.last_alert[K_ENRICH_VEL], now, cd) {
            c.last_alert[K_ENRICH_VEL] = now;
            out.push(mk(
                Severity::High,
                format!("{client} -> {server}: {vel} 'artex-enrich/' probes in {} min: ARTEX enrichment scan velocity", cfg.enrich_velocity_window.as_secs() / 60),
                client,
                server,
                "enrichment_velocity",
                serde_json::json!({ "requests": vel }),
            ));
        }
        let fan = distinct_since(&c.enrich_ev, fast_cut);
        if fan >= cfg.enrich_fanout && ready(c.last_alert[K_ENRICH_FAN], now, cd) {
            c.last_alert[K_ENRICH_FAN] = now;
            out.push(mk(
                Severity::High,
                format!("{client}: 'artex-enrich/' probes to {fan} distinct hosts in {} min: ARTEX enrichment fan-out", cfg.fast_window.as_secs() / 60),
                client,
                server,
                "enrichment_fanout",
                serde_json::json!({ "distinct_hosts": fan }),
            ));
        }
        out
    }
}

impl Default for HttpCampaignDetector {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::time::UNIX_EPOCH;

    fn nsm_payload_cap() -> usize {
        crate::packet::PAYLOAD_CAP
    }

    const T0: u64 = 1_800_000_000;
    fn ip(d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, d))
    }
    fn srv() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 10))
    }

    struct Wire {
        d: HttpCampaignDetector,
        t: u64,
        alerts: Vec<Alert>,
        sport: u16,
    }
    impl Wire {
        fn new() -> Self {
            Self { d: HttpCampaignDetector::new(), t: T0, alerts: vec![], sport: 40000 }
        }
        fn pkt(&mut self, src: IpAddr, dst: IpAddr, sp: u16, dp: u16, flags: u8, payload: &[u8]) {
            let m = PacketMeta {
                ts: UNIX_EPOCH + Duration::from_secs(self.t),
                src_ip: src,
                dst_ip: dst,
                src_port: sp,
                dst_port: dp,
                proto: L4Proto::Tcp,
                tcp_flags: flags,
                length: 60 + payload.len(),
                payload_head: payload.to_vec(),
            };
            let a = self.d.observe(&m);
            self.alerts.extend(a);
        }
        /// one request + its response on one flow
        fn exchange(&mut self, c: IpAddr, req: &str, status: u16) {
            self.sport = self.sport.wrapping_add(1).max(40000);
            let sp = self.sport;
            self.pkt(c, srv(), sp, 80, 0x18 | 0x10, req.as_bytes());
            let resp = format!("HTTP/1.1 {status} X\r\nContent-Length: 0\r\n\r\n");
            self.pkt(srv(), c, 80, sp, 0x18 | 0x10, resp.as_bytes());
        }
        fn get(&mut self, c: IpAddr, path: &str, status: u16) {
            let r = format!("GET {path} HTTP/1.1\r\nHost: shop.example.com\r\nUser-Agent: Mozilla/5.0\r\n\r\n");
            self.exchange(c, &r, status);
        }
        fn kinds(&self) -> Vec<String> {
            self.alerts.iter().map(|a| a.extra["kind"].as_str().unwrap_or("").to_string()).collect()
        }
    }

    fn full_campaign(w: &mut Wire, c: IpAddr, step_s: u64) {
        for i in 0..10 {
            w.get(c, &format!("/admin{i}"), 404);
            w.t += step_s;
        }
        for i in 0..3 {
            w.get(c, &format!("/p?id=1%27%20OR%20{i}=1--"), 200);
            w.t += step_s;
        }
        for _ in 0..4 {
            w.get(c, "/api/login", 401);
            w.t += step_s;
        }
    }

    #[test]
    fn fast_campaign_is_high() {
        let mut w = Wire::new();
        full_campaign(&mut w, ip(66), 2);
        let a = w.alerts.iter().find(|a| a.extra["kind"] == "multi_stage_fast").expect("fast campaign alert");
        assert_eq!(a.severity, Severity::High);
        assert_eq!(a.src_ip, Some(ip(66)));
        assert_eq!(a.extra["src_spoofable"], false);
    }

    #[test]
    fn slow_campaign_is_medium_not_fast() {
        let mut w = Wire::new();
        // one event every 3 minutes: never 3 stages inside 10 minutes at threshold
        full_campaign(&mut w, ip(67), 180);
        let k = w.kinds();
        assert!(k.contains(&"multi_stage_slow".to_string()), "{k:?}");
        assert!(!k.contains(&"multi_stage_fast".to_string()), "{k:?}");
    }

    #[test]
    fn two_stages_only_is_quiet() {
        let mut w = Wire::new();
        for i in 0..40 {
            w.get(ip(68), &format!("/x{i}"), 404);
            w.get(ip(68), &format!("/p?f=../../etc/passwd{i}"), 200);
            w.t += 2;
        }
        assert!(w.kinds().iter().all(|k| k != "multi_stage_fast" && k != "multi_stage_slow"), "{:?}", w.kinds());
    }

    #[test]
    fn scan_and_probe_without_auth_is_medium_and_small_scans_are_quiet() {
        let mut w = Wire::new();
        for i in 0..40 {
            w.get(ip(80), &format!("/x{i}"), 404);
            if i % 5 == 0 {
                w.get(ip(80), &format!("/p?f=../../etc/passwd{i}"), 200);
            }
            w.t += 2;
        }
        let a = w.alerts.iter().find(|a| a.extra["kind"] == "scan_and_probe").expect("scan_and_probe");
        assert_eq!(a.severity, Severity::Medium);
        assert!(!w.kinds().contains(&"multi_stage_fast".to_string()));
        let mut q = Wire::new();
        for i in 0..12 {
            q.get(ip(81), &format!("/x{i}"), 404);
        }
        for i in 0..3 {
            q.get(ip(81), &format!("/p?f=../{i}"), 200);
        }
        assert!(q.alerts.is_empty(), "{:?}", q.kinds());
    }

    #[test]
    fn multi_class_probe_fires_on_diverse_payloads_only() {
        let mut w = Wire::new();
        w.get(ip(90), "/search?q=%27%20OR%201%3D1--", 200);
        w.get(ip(90), "/view?f=../../etc/passwd", 200);
        w.get(ip(90), "/greet?name={{7*7}}", 200);
        w.get(ip(90), "/go?u=http://169.254.169.254/latest/meta-data/", 200);
        let a = w.alerts.iter().find(|a| a.extra["kind"] == "multi_class_probe").expect("multi_class_probe");
        assert_eq!(a.severity, Severity::Medium);
        assert_eq!(a.extra["classes"], 4);
        // many probes of ONE class (a noisy but single-purpose scanner) is not this detector
        let mut q = Wire::new();
        for i in 0..12 {
            q.get(ip(91), &format!("/s?q=%27%20or%20{i}%3D{i}"), 200);
        }
        assert!(!q.kinds().contains(&"multi_class_probe".to_string()), "{:?}", q.kinds());
        // ordinary traffic with a stray traversal-looking and an apostrophe in a name
        let mut b = Wire::new();
        for i in 0..40 {
            b.get(ip(92), &format!("/products?page={i}&q=it%27s"), 200);
        }
        b.get(ip(92), "/docs/../index", 200);
        assert!(b.alerts.is_empty(), "{:?}", b.kinds());
    }

    #[test]
    fn mapta_style_payload_classes_are_recognised() {
        for (path, class) in [
            ("/a?x=%7B%7B7*7%7D%7D", C_SSTI),
            ("/a?u=%7B%22%24ne%22%3Anull%7D", C_NOSQL),
            ("/a?u[$ne]=1", C_NOSQL),
            ("/a?e=%3C!ENTITY%20x%20SYSTEM%20%22file:///etc/passwd%22%3E", C_XXE),
            ("/a?r=http://localhost:8080/admin", C_SSRF),
            ("/a?h=127.0.0.1;id", C_CMDI),
            ("/a?q=%3Csvg%20onload%3Dalert(1)%3E", C_XSS),
        ] {
            let raw = format!("GET {path} HTTP/1.1\r\nHost: h\r\n\r\n");
            let r = parse_request(raw.as_bytes()).expect("parsed");
            assert!(r.classes & class != 0, "{path}: classes={}", r.classes);
        }
        let h = parse_request(b"GET /admin HTTP/1.1\r\nHost: h\r\nX-Original-URL: /admin/users\r\n\r\n").unwrap();
        assert!(h.classes & C_BYPASS != 0);
        assert_eq!(parse_request(b"GET /products?page=3 HTTP/1.1\r\nHost: h\r\n\r\n").unwrap().classes, 0);
    }

    #[test]
    fn nginx_accepted_request_forms_are_all_recognised() {
        // every form below was served by a build of nginx 1.31.10 (see NGINX_ANALYSIS.md)
        let probe = "/index.html?f=../../etc/passwd";
        let forms: Vec<(&str, String)> = vec![
            ("bare LF", format!("GET {probe} HTTP/1.1\nHost: t\nUser-Agent: x\n\n")),
            ("leading CRLF", format!("\r\n\r\nGET {probe} HTTP/1.1\r\nHost: t\r\n\r\n")),
            ("HTTP/0.9", format!("GET {probe}\r\n")),
            ("multiple spaces", format!("GET   {probe}   HTTP/1.1\r\nHost: t\r\n\r\n")),
            ("absolute URI", format!("GET http://t{probe} HTTP/1.1\r\nHost: t\r\n\r\n")),
            ("TRACE", format!("TRACE {probe} HTTP/1.1\r\nHost: t\r\n\r\n")),
            ("PROPFIND", format!("PROPFIND {probe} HTTP/1.1\r\nHost: t\r\n\r\n")),
            ("MKCOL", format!("MKCOL {probe} HTTP/1.1\r\nHost: t\r\n\r\n")),
            ("unknown method", format!("FOO {probe} HTTP/1.1\r\nHost: t\r\n\r\n")),
            ("HTTP/1.9", format!("GET {probe} HTTP/1.9\r\nHost: t\r\n\r\n")),
            ("pipelined", format!("GET /ok HTTP/1.1\r\nHost: t\r\n\r\nGET {probe} HTTP/1.1\r\nHost: t\r\n\r\n")),
        ];
        for (name, raw) in forms {
            let v = inspect_request(raw.as_bytes()).unwrap_or_else(|| panic!("{name}: not recognised"));
            assert!(v.classes & C_TRAVERSAL != 0, "{name}: marker missed");
        }
        // things nginx rejects outright, and non-HTTP protocols, are not recognised as requests
        for raw in ["get /x HTTP/1.1\r\n\r\n", "GET /x HTTP/2.0\r\n\r\n", "USER anonymous\r\n", "SSH-2.0-OpenSSH_9.6\r\n", "HELO mail.example.com\r\n", "\x16\x03\x01\x02\x00binary-tls-hello", "HTTP/1.1 200 OK\r\n\r\n"] {
            assert!(inspect_request(raw.as_bytes()).is_none(), "{raw:?} must not be treated as a request");
        }
    }

    #[test]
    fn request_smuggling_framing_anomalies() {
        let cases = [
            ("cl_te_conflict", "POST /x HTTP/1.1\r\nHost: t\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"),
            ("duplicate_content_length", "POST /x HTTP/1.1\r\nHost: t\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello!"),
            ("header_name_whitespace", "POST /x HTTP/1.1\r\nHost: t\r\nTransfer-Encoding : chunked\r\n\r\n0\r\n\r\n"),
            ("te_obfuscation", "POST /x HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: xchunked\r\n\r\n0\r\n\r\n"),
            ("te_obfuscation", "POST /x HTTP/1.1\r\nHost: t\r\nTransfer-Encoding:\tchunked\r\n\r\n0\r\n\r\n"),
            ("te_obfuscation", "POST /x HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked, identity\r\n\r\n"),
            ("cl_te_conflict", "POST /x HTTP/1.1\nHost: t\nContent-Length: 5\nTransfer-Encoding: chunked\n\n0\n\n"),
        ];
        for (want, raw) in cases {
            assert_eq!(inspect_request(raw.as_bytes()).unwrap().smuggling, Some(want), "{raw:?}");
        }
        // ordinary framing, including a chunked upload and identical repeated Content-Length, is clean
        for raw in [
            "POST /x HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
            "POST /x HTTP/1.1\r\nHost: t\r\nContent-Length: 5\r\n\r\nhello",
            "POST /x HTTP/1.1\r\nHost: t\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nhello",
            "POST /x HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: CHUNKED\r\n\r\n0\r\n\r\n",
            "POST /x HTTP/1.1\r\nHost: t\r\n\r\nTransfer-Encoding: chunked\r\nContent-Length: 1", // in the BODY: not a header
        ] {
            assert_eq!(inspect_request(raw.as_bytes()).unwrap().smuggling, None, "{raw:?}");
        }
        let mut w = Wire::new();
        w.pkt(ip(95), srv(), 40001, 80, 0x18, b"POST /x HTTP/1.1\r\nHost: t\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n");
        let a = w.alerts.iter().find(|a| a.extra["kind"] == "request_smuggling_attempt").expect("alert");
        assert_eq!((a.severity, a.extra["framing"].as_str()), (Severity::Medium, Some("cl_te_conflict")));
    }

    #[test]
    fn slowloris_many_half_open_requests() {
        let mut w = Wire::new();
        let c = ip(96);
        for i in 0..30u16 {
            w.pkt(c, srv(), 41000 + i, 80, 0x18, b"GET /?123 HTTP/1.1\r\nHost: t\r\nUser-Agent: Mozilla/5.0\r\n");
        }
        assert!(w.alerts.is_empty(), "fresh half-open requests are normal");
        w.t += 15;
        for i in 0..30u16 {
            w.pkt(c, srv(), 41000 + i, 80, 0x18, b"X-a: 4739\r\n"); // keep-alive trickle, still no blank line
        }
        let a = w.alerts.iter().find(|a| a.extra["kind"] == "slow_headers").expect("slow_headers");
        assert_eq!(a.severity, Severity::High);
        assert!(a.extra["open_incomplete_requests"].as_u64().unwrap() >= 20);
    }

    #[test]
    fn slow_clients_that_finish_or_close_do_not_alert() {
        let mut w = Wire::new();
        let c = ip(97);
        // 30 requests split over two segments that complete a few seconds later: normal slow network
        for i in 0..30u16 {
            w.pkt(c, srv(), 42000 + i, 80, 0x18, b"GET /index.html HTTP/1.1\r\nHost: t\r\n");
        }
        w.t += 15;
        for i in 0..30u16 {
            w.pkt(c, srv(), 42000 + i, 80, 0x18, b"User-Agent: x\r\n\r\n");
        }
        assert!(w.alerts.is_empty());
        // connections that are torn down are forgotten
        let mut q = Wire::new();
        for i in 0..30u16 {
            q.pkt(c, srv(), 43000 + i, 80, 0x18, b"GET /?1 HTTP/1.1\r\nHost: t\r\n");
        }
        for i in 0..30u16 {
            q.pkt(c, srv(), 43000 + i, 80, 0x11, b"");
        }
        q.t += 30;
        q.pkt(c, srv(), 43999, 80, 0x18, b"GET /?2 HTTP/1.1\r\nHost: t\r\n");
        assert!(q.alerts.is_empty());
        // a header block bigger than the capture limit is truncated, not incomplete
        let mut big = b"GET /x HTTP/1.1\r\nHost: t\r\nCookie: ".to_vec();
        big.resize(nsm_payload_cap(), b'a');
        let mut z = Wire::new();
        for i in 0..30u16 {
            z.pkt(c, srv(), 44000 + i, 80, 0x18, &big);
        }
        z.t += 30;
        z.pkt(c, srv(), 44999, 80, 0x18, &big);
        assert!(z.alerts.is_empty());
    }

    #[test]
    fn nginx_malformed_request_statuses_count_as_enumeration_evidence() {
        let mut w = Wire::new();
        let c = ip(98);
        for (i, st) in [414u16, 431, 494, 501, 505, 400, 404, 400, 414, 501].into_iter().enumerate() {
            w.get(c, &format!("/m{i}"), st);
        }
        for i in 0..3 {
            w.get(c, &format!("/p?f=../{i}"), 200);
        }
        for _ in 0..3 {
            w.get(c, "/api/login", 401);
        }
        assert!(w.kinds().contains(&"multi_stage_fast".to_string()), "{:?}", w.kinds());
    }

    #[test]
    fn probe_payload_in_a_separate_body_segment_is_classified() {
        let mut w = Wire::new();
        let c = ip(99);
        for (i, body) in ["name=%7B%7B7%2A7%7D%7D", "name=%27+OR+%271%27%3D%271", "name=..%2F..%2F..%2Fetc%2Fpasswd", "name=%3Cscript%3Ealert%281%29%3C%2Fscript%3E"].iter().enumerate() {
            let sp = 45000 + i as u16;
            w.pkt(c, srv(), sp, 80, 0x18, b"POST /apply HTTP/1.1\r\nHost: t\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 20\r\n\r\n");
            w.pkt(c, srv(), sp, 80, 0x18, body.as_bytes()); // body in its own segment
            w.pkt(srv(), c, 80, sp, 0x18, b"HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n");
            w.t += 2;
        }
        let a = w.alerts.iter().find(|a| a.extra["kind"] == "multi_class_probe").expect("multi_class_probe from body-only segments");
        assert_eq!(a.extra["classes"], 4);
        // a body segment with no request on that flow, or an innocuous body, is ignored
        let mut q = Wire::new();
        q.pkt(ip(100), srv(), 46000, 80, 0x18, b"name=%7B%7B7%2A7%7D%7D");
        q.pkt(ip(100), srv(), 46001, 80, 0x18, b"POST /apply HTTP/1.1\r\nHost: t\r\nContent-Length: 9\r\n\r\n");
        q.pkt(ip(100), srv(), 46001, 80, 0x18, b"name=Alice");
        assert!(q.alerts.is_empty());
        assert_eq!(q.d.tracked_clients(), 0);
    }

    #[test]
    fn ordinary_browsing_and_a_few_failed_logins_are_quiet() {
        let mut w = Wire::new();
        for i in 0..30 {
            w.get(ip(70), &format!("/products?page={i}"), 200);
            w.t += 5;
        }
        w.get(ip(70), "/favicon.ico", 404);
        w.get(ip(70), "/old-link", 404);
        for _ in 0..2 {
            w.get(ip(70), "/login", 401);
        }
        assert!(w.alerts.is_empty(), "{:?}", w.kinds());
    }

    #[test]
    fn encoded_probe_markers_still_count() {
        let mut w = Wire::new();
        for i in 0..10 {
            w.get(ip(71), &format!("/n{i}"), 404);
        }
        w.get(ip(71), "/f?p=%2e%2e%2f%2e%2e%2fetc%2fpasswd", 200);
        w.get(ip(71), "/q?id=1%20uNiOn/**/SeLeCt%20pw", 200);
        for _ in 0..3 {
            w.get(ip(71), "/auth/token", 401);
        }
        assert!(w.kinds().contains(&"multi_stage_fast".to_string()), "{:?}", w.kinds());
    }

    #[test]
    fn raw_space_in_target_does_not_dodge_parsing() {
        let r = parse_request(b"GET /a b/../etc/passwd HTTP/1.1\r\nHost: x\r\n\r\n").expect("parsed");
        assert!(r.classes & C_TRAVERSAL != 0);
    }

    #[test]
    fn persistence_after_denial() {
        let mut w = Wire::new();
        for i in 0..6 {
            w.get(ip(72), &format!("/admin/{i}"), 403);
        }
        for i in 0..20 {
            w.get(ip(72), &format!("/admin/{i}?bypass={i}"), 403);
        }
        assert!(w.kinds().contains(&"persistence_after_denial".to_string()), "{:?}", w.kinds());
    }

    #[test]
    fn enrichment_velocity_and_fanout() {
        let mut w = Wire::new();
        for i in 0..40u8 {
            let r = format!("GET / HTTP/1.1\r\nHost: asset{i}.example.com\r\nUser-Agent: artex-enrich/1.0\r\n\r\n");
            w.exchange(ip(73), &r, 200);
            w.t += 3;
        }
        let k = w.kinds();
        assert!(k.contains(&"enrichment_velocity".to_string()), "{k:?}");
        assert!(k.contains(&"enrichment_fanout".to_string()), "{k:?}");
    }

    #[test]
    fn allowlisted_scanner_is_quiet() {
        let mut w = Wire::new();
        w.d.allow(ip(74));
        full_campaign(&mut w, ip(74), 2);
        assert!(w.alerts.is_empty());
    }

    #[test]
    fn unacked_segments_are_ignored() {
        let mut w = Wire::new();
        for i in 0..40 {
            let r = format!("GET /a{i}?x=../../etc/passwd HTTP/1.1\r\nHost: h\r\n\r\n");
            w.pkt(ip(75), srv(), 40000 + i, 80, 0x02, r.as_bytes());
        }
        assert_eq!(w.d.tracked_clients(), 0);
        assert!(w.alerts.is_empty());
    }

    #[test]
    fn sustained_error_rich_session() {
        let mut w = Wire::new();
        for i in 0..260 {
            let st = if i % 2 == 0 { 404 } else { 200 };
            w.get(ip(76), &format!("/s{i}"), st);
            w.t += 30; // 30 s pacing -> ~130 min
        }
        assert!(w.kinds().contains(&"sustained_session".to_string()), "{:?}", w.kinds());
    }

    #[test]
    fn sustained_session_needs_errors() {
        let mut w = Wire::new();
        for i in 0..260 {
            w.get(ip(77), &format!("/s{i}"), 200);
            w.t += 30;
        }
        assert!(!w.kinds().contains(&"sustained_session".to_string()));
    }

    #[test]
    fn state_is_bounded_under_forged_client_flood() {
        let cfg = CampaignConfig { max_clients: 500, max_sessions: 500, max_pending: 500, ..Default::default() };
        let mut w = Wire::new();
        w.d = HttpCampaignDetector::with_config(cfg);
        for i in 0..20_000u32 {
            let c = IpAddr::V4(Ipv4Addr::new(100, (i >> 16) as u8 | 64, (i >> 8) as u8, i as u8));
            w.get(c, "/nope", 404);
        }
        assert!(w.d.tracked_clients() <= 500, "clients={}", w.d.tracked_clients());
        assert!(w.d.sessions.len() <= 500 && w.d.pending.len() <= 500);
    }
}
