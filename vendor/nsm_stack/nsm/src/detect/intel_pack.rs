//! Threat-intelligence pack engine: runs a data pack of buffer-aware content rules and
//! sourced IP indicators (built by `tools/build_intel_pack.py` from ThreatDefence's MIT-licensed
//! `agentic-attack-detections` Suricata rules) against the traffic `nsm` sees.
//!
//! The pack is DATA, not code: the default one is embedded (`nsm/intel/agentic_pack.json`) and can be
//! replaced or refreshed without recompiling (`nsm --intel-pack <file>`, `--no-intel-pack`).
//!
//! # What it does
//!
//! Each rule names a *buffer* (HTTP method / URI / User-Agent / Host / headers / cookie / request body /
//! response body / status code, DNS query, TLS SNI, SSH software, or raw payload), one or more
//! content matches with `nocase / startswith / endswith / bsize / depth / offset / distance / within`
//! (negation too), and optional regular expressions. Buffers are extracted from the first TCP segment
//! of a request or response, from DNS questions and from a TLS ClientHello, so a User-Agent string in a
//! request *body* does not match a User-Agent rule, which the plain substring signature engine could not tell.
//! IP indicators are matched on both packet addresses.
//!
//! # Severity and attribution
//!
//! Indicators are attacker-chosen strings or third-party reports, never proof, so severity is capped
//! one step below the pack's confidence (High->Medium, Medium->Low, Low->Info; "trojan"/"admin"
//! class rules go one step up) and IP indicators are Low at most. Rules about the *server* side of a conversation
//! (a console page in a response) and address contacts initiated from a local host are reported **victim-only**
//! (`src_ip=None`, `dst_ip` = the entity, `victim_only: true`): they can corroborate and reach a human but
//! can never ban your own server. TCP alerts need an established flow to count as non-spoofable.
//!
//! # Honest limits
//!
//! * Looser than Suricata: header addresses/ports, thresholds and flowbits are ignored; PCRE constructs the
//!   `regex` crate cannot express (look-around, back-references) are dropped and the rule marked `approx`.
//! * Only the first segment of a message is inspected (a request body or response body in a later segment is
//!   not), TLS certificate rules are skipped, and TLS contents beyond the SNI are invisible.
//! * A pack is a snapshot of third-party research: indicators age (IP entries carry a review date and
//!   overdue ones are left out at build time), and a renamed tool defeats string rules.

use super::bounded::make_room;
use super::http_campaign::looks_like_request;
use crate::alert::{Alert, Severity};
use crate::packet::{L4Proto, PacketMeta};
use dashmap::DashMap;
use serde::Deserialize;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, OnceLock, RwLock};

pub const DETECTOR: &str = "intel_pack";
const EMBEDDED: &str = include_str!("../../intel/agentic_pack.json");
const ACK: u8 = 0x10;
const COOLDOWN_S: u64 = 60;
const IP_COOLDOWN_S: u64 = 600;

// ---- pack file format -------------------------------------------------------------------

#[derive(Deserialize)]
struct PackFile {
    #[serde(default)]
    as_of: String,
    rules: Vec<RuleJson>,
    #[serde(default)]
    ips: Vec<IpJson>,
}

#[derive(Deserialize)]
struct RuleJson {
    sid: u32,
    msg: String,
    proto: String,
    dir: String,
    #[serde(default)]
    contents: Vec<ContentJson>,
    #[serde(default)]
    pcre: Vec<PcreJson>,
    conf: String,
    #[serde(default)]
    classtype: String,
    #[serde(default)]
    mitre: String,
    #[serde(default)]
    family: String,
    #[serde(default)]
    src: String,
    #[serde(default)]
    dst: String,
    #[serde(default)]
    sports: Vec<[u16; 2]>,
    #[serde(default)]
    dports: Vec<[u16; 2]>,
}

#[derive(Deserialize)]
struct ContentJson {
    buf: String,
    pat: String,
    #[serde(default)]
    neg: bool,
    #[serde(default)]
    nocase: bool,
    #[serde(default)]
    startswith: bool,
    #[serde(default)]
    endswith: bool,
    #[serde(default)]
    dotprefix: bool,
    depth: Option<usize>,
    offset: Option<usize>,
    distance: Option<i64>,
    within: Option<usize>,
    bsize: Option<String>,
}

#[derive(Deserialize)]
struct PcreJson {
    buf: String,
    re: String,
    #[serde(default)]
    flags: String,
    #[serde(default)]
    neg: bool,
}

#[derive(Deserialize)]
struct IpJson {
    ip: String,
    conf: String,
    #[serde(default)]
    framework: String,
    #[serde(default)]
    context: String,
    #[serde(default)]
    source: String,
    #[serde(default)]
    review_by: String,
}

// ---- compiled form ----------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Buf {
    Method,
    Uri,
    UriRaw,
    UserAgent,
    Host,
    Header,
    HeaderNames,
    Cookie,
    ContentType,
    Server,
    Accept,
    AcceptLang,
    RequestBody,
    ResponseBody,
    StatCode,
    DnsQuery,
    TlsSni,
    SshSoftware,
    Raw,
}
const NBUF: usize = 19;

fn buf_of(s: &str) -> Option<Buf> {
    Some(match s {
        "method" => Buf::Method,
        "uri" => Buf::Uri,
        "uri_raw" => Buf::UriRaw,
        "user_agent" => Buf::UserAgent,
        "host" => Buf::Host,
        "header" => Buf::Header,
        "header_names" => Buf::HeaderNames,
        "cookie" => Buf::Cookie,
        "content_type" => Buf::ContentType,
        "server" => Buf::Server,
        "accept" => Buf::Accept,
        "accept_lang" => Buf::AcceptLang,
        "request_body" => Buf::RequestBody,
        "response_body" => Buf::ResponseBody,
        "stat_code" => Buf::StatCode,
        "dns_query" => Buf::DnsQuery,
        "tls_sni" => Buf::TlsSni,
        "ssh_software" => Buf::SshSoftware,
        "raw" => Buf::Raw,
        _ => return None,
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Proto {
    Http,
    Dns,
    Tls,
    Ssh,
    Tcp,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Dir {
    ToServer,
    ToClient,
    Any,
}

enum Size {
    Eq(usize),
    Lt(usize),
    Gt(usize),
}

enum Item {
    Content {
        buf: Buf,
        pat: Vec<u8>,
        neg: bool,
        nocase: bool,
        starts: bool,
        ends: bool,
        dotprefix: bool,
        depth: Option<usize>,
        offset: Option<usize>,
        distance: Option<i64>,
        within: Option<usize>,
        bsize: Option<Size>,
    },
    Re {
        buf: Buf,
        re: regex::bytes::Regex,
        neg: bool,
        /// PCRE `R`: match starts after the previous content match in the same buffer
        relative: bool,
    },
}

struct Rule {
    sid: u32,
    msg: String,
    proto: Proto,
    dir: Dir,
    items: Vec<Item>,
    severity: Severity,
    mitre: String,
    family: String,
    approx: bool,
    /// header constraints: 1 = local ($HOME_NET), 2 = external, 0 = any
    src_side: u8,
    dst_side: u8,
    sports: Vec<[u16; 2]>,
    dports: Vec<[u16; 2]>,
}

struct IpMeta {
    conf: String,
    framework: String,
    context: String,
    source: String,
    review_by: String,
}

/// Immutable compiled pack, shared between engines.
pub struct PackData {
    rules: Vec<Rule>,
    ips: HashMap<IpAddr, IpMeta>,
    pub as_of: String,
    /// rules whose PCRE could not be compiled and were loosened
    pub approx_rules: usize,
}

impl PackData {
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }
    pub fn ip_count(&self) -> usize {
        self.ips.len()
    }

    pub fn from_json(json: &str) -> Result<PackData, String> {
        let pf: PackFile = serde_json::from_str(json).map_err(|e| format!("pack JSON: {e}"))?;
        let mut rules = Vec::with_capacity(pf.rules.len());
        let mut approx_rules = 0;
        for r in pf.rules {
            let proto = match r.proto.as_str() {
                "http" => Proto::Http,
                "dns" => Proto::Dns,
                "tls" => Proto::Tls,
                "ssh" => Proto::Ssh,
                "tcp" => Proto::Tcp,
                _ => continue,
            };
            let dir = match r.dir.as_str() {
                "to_server" => Dir::ToServer,
                "to_client" => Dir::ToClient,
                _ => Dir::Any,
            };
            let mut items = Vec::new();
            let mut ok = true;
            let mut approx = false;
            for c in &r.contents {
                let Some(buf) = buf_of(&c.buf) else {
                    ok = false;
                    break;
                };
                let hex = c.pat.as_bytes();
                let mut pat = Vec::with_capacity(hex.len() / 2);
                for i in (0..hex.len().saturating_sub(1)).step_by(2) {
                    match u8::from_str_radix(&c.pat[i..i + 2], 16) {
                        Ok(b) => pat.push(b),
                        Err(_) => {
                            ok = false;
                        }
                    }
                }
                if c.nocase {
                    pat.make_ascii_lowercase();
                }
                let bsize = c.bsize.as_ref().and_then(|s| {
                    let s = s.trim();
                    if let Some(n) = s.strip_prefix('<') {
                        n.trim().parse().ok().map(Size::Lt)
                    } else if let Some(n) = s.strip_prefix('>') {
                        n.trim().parse().ok().map(Size::Gt)
                    } else {
                        s.parse().ok().map(Size::Eq)
                    }
                });
                items.push(Item::Content {
                    buf,
                    pat,
                    neg: c.neg,
                    nocase: c.nocase,
                    starts: c.startswith,
                    ends: c.endswith,
                    dotprefix: c.dotprefix,
                    depth: c.depth,
                    offset: c.offset,
                    distance: c.distance,
                    within: c.within,
                    bsize,
                });
            }
            for p in &r.pcre {
                let Some(buf) = buf_of(&p.buf) else {
                    ok = false;
                    break;
                };
                let mut pat = String::new();
                for f in p.flags.chars() {
                    match f {
                        'i' => pat.push_str("(?i)"),
                        's' => pat.push_str("(?s)"),
                        'm' => pat.push_str("(?m)"),
                        'x' => pat.push_str("(?x)"),
                        _ => {}
                    }
                }
                pat.push_str(&p.re);
                match regex::bytes::RegexBuilder::new(&pat).unicode(false).size_limit(1 << 20).build() {
                    Ok(re) => items.push(Item::Re { buf, re, neg: p.neg, relative: p.flags.contains('R') }),
                    Err(_) => approx = true, // look-around / back-reference: drop the refinement
                }
            }
            if !ok || items.is_empty() {
                continue;
            }
            if approx {
                approx_rules += 1;
            }
            let mut sev = match r.conf.as_str() {
                "high" => Severity::Medium,
                "medium" => Severity::Low,
                _ => Severity::Info,
            };
            if matches!(r.classtype.as_str(), "trojan-activity" | "attempted-admin" | "successful-admin" | "web-application-attack") && sev < Severity::Medium {
                sev = match sev {
                    Severity::Info => Severity::Low,
                    _ => Severity::Medium,
                };
            }
            let side = |s: &str| match s {
                "home" => 1u8,
                "external" => 2,
                _ => 0,
            };
            rules.push(Rule {
                sid: r.sid,
                msg: r.msg,
                proto,
                dir,
                items,
                severity: sev,
                mitre: r.mitre,
                family: r.family,
                approx,
                src_side: side(&r.src),
                dst_side: side(&r.dst),
                sports: r.sports,
                dports: r.dports,
            });
        }
        let mut ips = HashMap::new();
        for i in pf.ips {
            if let Ok(ip) = i.ip.parse::<IpAddr>() {
                ips.entry(ip).or_insert(IpMeta { conf: i.conf, framework: i.framework, context: i.context, source: i.source, review_by: i.review_by });
            }
        }
        Ok(PackData { rules, ips, as_of: pf.as_of, approx_rules })
    }
}

fn embedded() -> Arc<PackData> {
    static CELL: OnceLock<Arc<PackData>> = OnceLock::new();
    CELL.get_or_init(|| Arc::new(PackData::from_json(EMBEDDED).expect("embedded intel pack is valid"))).clone()
}

// ---- buffers ------------------------------------------------------------------------------

#[derive(Default)]
struct Bufs {
    v: [Option<Vec<u8>>; NBUF],
}

impl Bufs {
    fn set(&mut self, b: Buf, data: Vec<u8>) {
        self.v[b as usize] = Some(data);
    }
    fn get(&self, b: Buf) -> Option<&Vec<u8>> {
        self.v[b as usize].as_ref()
    }
}

fn pct_decode(s: &[u8]) -> Vec<u8> {
    let mut o = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        if s[i] == b'%' && i + 2 < s.len() {
            if let (Some(h), Some(l)) = ((s[i + 1] as char).to_digit(16), (s[i + 2] as char).to_digit(16)) {
                o.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        o.push(s[i]);
        i += 1;
    }
    o
}

fn find(h: &[u8], n: &[u8]) -> Option<usize> {
    if n.is_empty() || n.len() > h.len() {
        return None;
    }
    h.windows(n.len()).position(|w| w == n)
}

/// Splits an HTTP head into (first line, header lines, body).
fn split_http(raw: &[u8]) -> (&[u8], Vec<&[u8]>, &[u8]) {
    let n = raw.iter().take_while(|&&b| b == b'\r' || b == b'\n').count();
    let raw = &raw[n..];
    let body_at = match (find(raw, b"\r\n\r\n").map(|p| (p, p + 4)), find(raw, b"\n\n").map(|p| (p, p + 2))) {
        (Some(a), Some(b)) => Some(if a.0 <= b.0 { a } else { b }),
        (a, b) => a.or(b),
    };
    let (head, body) = match body_at {
        Some((h, b)) => (&raw[..h], &raw[b..]),
        None => (raw, &raw[raw.len()..]),
    };
    let mut lines = head.split(|&b| b == b'\n').map(|l| l.strip_suffix(b"\r").unwrap_or(l));
    let first = lines.next().unwrap_or(&[]);
    (first, lines.filter(|l| !l.is_empty()).collect(), body)
}

/// Host header without a trailing `:port` (Suricata's `http.host` is the bare host).
fn host_only(v: &[u8]) -> Vec<u8> {
    let v = v.to_ascii_lowercase();
    if v.first() == Some(&b'[') {
        return v.iter().position(|&b| b == b']').map(|i| v[..=i].to_vec()).unwrap_or(v);
    }
    match v.iter().rposition(|&b| b == b':') {
        Some(i) if v[i + 1..].iter().all(u8::is_ascii_digit) && !v[i + 1..].is_empty() => v[..i].to_vec(),
        _ => v,
    }
}

fn header_buffers(b: &mut Bufs, headers: &[&[u8]], response: bool) {
    let mut all = Vec::new();
    let mut names = b"\r\n".to_vec();
    for h in headers {
        all.extend_from_slice(h);
        all.extend_from_slice(b"\r\n");
        let Some(c) = h.iter().position(|&x| x == b':') else { continue };
        let (name, mut val) = (&h[..c], &h[c + 1..]);
        while val.first() == Some(&b' ') || val.first() == Some(&b'\t') {
            val = &val[1..];
        }
        names.extend_from_slice(name);
        names.extend_from_slice(b"\r\n");
        let lname = name.to_ascii_lowercase();
        let slot = match lname.as_slice() {
            b"user-agent" => Some(Buf::UserAgent),
            b"host" => Some(Buf::Host),
            b"cookie" if !response => Some(Buf::Cookie),
            b"set-cookie" if response => Some(Buf::Cookie), // Suricata: http.cookie is Set-Cookie on a response
            b"content-type" => Some(Buf::ContentType),
            b"server" => Some(Buf::Server),
            b"accept" => Some(Buf::Accept),
            b"accept-language" => Some(Buf::AcceptLang),
            _ => None,
        };
        if let Some(s) = slot {
            if b.get(s).is_none() {
                b.set(s, if s == Buf::Host { host_only(val) } else { val.to_vec() });
            }
        }
    }
    names.extend_from_slice(b"\r\n");
    b.set(Buf::Header, all);
    b.set(Buf::HeaderNames, names);
}

fn http_request(raw: &[u8]) -> Option<Bufs> {
    let (first, headers, body) = split_http(raw);
    let m = first.iter().position(|&b| b == b' ')?;
    let rest = &first[m + 1..];
    let rest = &rest[rest.iter().position(|&b| b != b' ').unwrap_or(rest.len())..];
    let target = match rest.iter().rposition(|&b| b == b' ') {
        Some(sp) if rest[sp + 1..].starts_with(b"HTTP/") => &rest[..sp],
        _ => rest,
    };
    let mut b = Bufs::default();
    b.set(Buf::Method, first[..m].to_vec());
    b.set(Buf::UriRaw, target.to_vec());
    b.set(Buf::Uri, pct_decode(target));
    header_buffers(&mut b, &headers, false);
    if !body.is_empty() {
        b.set(Buf::RequestBody, body.to_vec());
    }
    Some(b)
}

fn http_response(raw: &[u8]) -> Option<Bufs> {
    let (first, headers, body) = split_http(raw);
    let sp = first.iter().position(|&b| b == b' ')?;
    let code: Vec<u8> = first[sp + 1..].iter().copied().take_while(|c| c.is_ascii_digit()).collect();
    if code.len() != 3 {
        return None;
    }
    let mut b = Bufs::default();
    b.set(Buf::StatCode, code);
    header_buffers(&mut b, &headers, true);
    if !body.is_empty() {
        b.set(Buf::ResponseBody, body.to_vec());
    }
    Some(b)
}

fn dns_query(p: &[u8], tcp: bool) -> Option<Vec<u8>> {
    let p = if tcp { p.get(2..)? } else { p };
    if p.len() < 13 || p[2] & 0x80 != 0 || u16::from_be_bytes([p[4], p[5]]) == 0 {
        return None; // a response, or no question
    }
    let (mut i, mut name) = (12usize, Vec::new());
    loop {
        let l = *p.get(i)? as usize;
        if l == 0 {
            break;
        }
        if l & 0xc0 != 0 || name.len() > 253 {
            return None;
        }
        if !name.is_empty() {
            name.push(b'.');
        }
        name.extend_from_slice(p.get(i + 1..i + 1 + l)?);
        i += 1 + l;
    }
    Some(name)
}

fn tls_sni(p: &[u8]) -> Option<Vec<u8>> {
    // record: 16 03 xx len(2); handshake: 01 len(3) version(2) random(32) sid(1+n) ciphers(2+n) comp(1+n) ext(2+n)
    if p.len() < 45 || p[0] != 0x16 || p[1] != 3 || p[5] != 1 {
        return None;
    }
    let mut i = 43;
    i += 1 + *p.get(i)? as usize;
    i += 2 + u16::from_be_bytes([*p.get(i)?, *p.get(i + 1)?]) as usize;
    i += 1 + *p.get(i)? as usize;
    let ext_len = u16::from_be_bytes([*p.get(i)?, *p.get(i + 1)?]) as usize;
    i += 2;
    let end = (i + ext_len).min(p.len());
    while i + 4 <= end {
        let (t, l) = (u16::from_be_bytes([p[i], p[i + 1]]), u16::from_be_bytes([p[i + 2], p[i + 3]]) as usize);
        i += 4;
        if t == 0 {
            // server_name_list: len(2) type(1) name_len(2) name
            let nl = u16::from_be_bytes([*p.get(i + 3)?, *p.get(i + 4)?]) as usize;
            return Some(p.get(i + 5..i + 5 + nl)?.to_vec());
        }
        i += l;
    }
    None
}

fn ssh_software(p: &[u8]) -> Option<Vec<u8>> {
    if !p.starts_with(b"SSH-") {
        return None;
    }
    let rest = &p[4..];
    let d = rest.iter().position(|&b| b == b'-')?;
    let s = &rest[d + 1..];
    Some(s.iter().copied().take_while(|&b| b != b' ' && b != b'\r' && b != b'\n').collect())
}

// ---- matching -----------------------------------------------------------------------------

fn rule_matches(rule: &Rule, bufs: &Bufs) -> bool {
    let mut last_end: [Option<usize>; NBUF] = [None; NBUF];
    for item in &rule.items {
        match item {
            Item::Re { buf, re, neg, relative } => {
                let Some(h) = bufs.get(*buf) else { return false };
                let h: &[u8] = if *relative { &h[last_end[*buf as usize].unwrap_or(0).min(h.len())..] } else { h };
                if re.is_match(h) == *neg {
                    return false;
                }
            }
            Item::Content { buf, pat, neg, nocase, starts, ends, dotprefix, depth, offset, distance, within, bsize } => {
                let Some(raw) = bufs.get(*buf) else { return false };
                let mut h: Vec<u8> = if *dotprefix {
                    let mut d = vec![b'.'];
                    d.extend_from_slice(raw);
                    d
                } else {
                    raw.clone()
                };
                if *nocase {
                    h.make_ascii_lowercase();
                }
                if let Some(sz) = bsize {
                    let ok = match sz {
                        Size::Eq(n) => raw.len() == *n,
                        Size::Lt(n) => raw.len() < *n,
                        Size::Gt(n) => raw.len() > *n,
                    };
                    if !ok {
                        return false;
                    }
                }
                let start = match distance {
                    Some(d) => (last_end[*buf as usize].unwrap_or(0) as i64 + d).max(0) as usize,
                    None => offset.unwrap_or(0),
                };
                let mut end = h.len();
                if let Some(w) = within {
                    end = end.min(start + w);
                } else if let Some(d) = depth {
                    end = end.min(start + d);
                }
                let found = if start > end || start > h.len() {
                    None
                } else {
                    let region = &h[start..end];
                    match (*starts, *ends) {
                        (true, true) => (h.as_slice() == pat.as_slice()).then_some(0),
                        (true, false) => (h.starts_with(pat) && h.len() >= pat.len()).then_some(0),
                        (false, true) => (h.ends_with(pat) && h.len() - pat.len() >= start).then(|| h.len() - pat.len()),
                        (false, false) => find(region, pat).map(|p| p + start),
                    }
                };
                if found.is_some() == *neg {
                    return false;
                }
                if let (Some(p), false) = (found, *neg) {
                    last_end[*buf as usize] = Some(p + pat.len());
                }
            }
        }
    }
    true
}

// ---- engine -------------------------------------------------------------------------------

pub struct IntelPack {
    data: RwLock<Option<Arc<PackData>>>,
    local: RwLock<std::collections::HashSet<IpAddr>>,
    cooldown_s: std::sync::atomic::AtomicU64,
    seen: DashMap<(IpAddr, u32), u64>,
    ip_seen: DashMap<(IpAddr, IpAddr, bool), u64>,
}

fn mk(sev: Severity, msg: String, src: Option<IpAddr>, dst: Option<IpAddr>, spoofable: bool, victim_only: bool, extra: serde_json::Value) -> Alert {
    let mut extra = extra;
    if let Some(o) = extra.as_object_mut() {
        o.insert("src_spoofable".into(), spoofable.into());
        o.insert("victim_only".into(), victim_only.into());
    }
    Alert::new(sev, DETECTOR, msg, src, dst, extra)
}

impl IntelPack {
    /// Engine with the embedded pack.
    pub fn new() -> Self {
        Self { data: RwLock::new(Some(embedded())), local: RwLock::new(Default::default()), cooldown_s: COOLDOWN_S.into(), seen: DashMap::new(), ip_seen: DashMap::new() }
    }

    /// Engine with no pack loaded (disabled until [`IntelPack::load_json`]).
    pub fn disabled() -> Self {
        Self { data: RwLock::new(None), local: RwLock::new(Default::default()), cooldown_s: COOLDOWN_S.into(), seen: DashMap::new(), ip_seen: DashMap::new() }
    }

    /// Addresses of the protected network, used for `$HOME_NET` / `$EXTERNAL_NET` rule directions.
    /// With an empty set (the default) address constraints are not enforced.
    pub fn set_local(&self, local: std::collections::HashSet<IpAddr>) {
        if let Ok(mut l) = self.local.write() {
            *l = local;
        }
    }

    /// Per-(source, rule) repeat suppression in seconds (default 60; 0 reports every match).
    pub fn set_cooldown(&self, secs: u64) {
        self.cooldown_s.store(secs, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn disable(&self) {
        if let Ok(mut d) = self.data.write() {
            *d = None;
        }
    }

    /// Replace the active pack with one from JSON text.
    pub fn load_json(&self, json: &str) -> Result<(usize, usize), String> {
        let p = PackData::from_json(json)?;
        let counts = (p.rule_count(), p.ip_count());
        if let Ok(mut d) = self.data.write() {
            *d = Some(Arc::new(p));
        }
        Ok(counts)
    }

    pub fn load_file(&self, path: &str) -> Result<(usize, usize), String> {
        let s = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
        self.load_json(&s)
    }

    pub fn stats(&self) -> Option<(usize, usize, usize, String)> {
        let g = self.data.read().ok()?;
        let d = g.as_ref()?;
        Some((d.rule_count(), d.ip_count(), d.approx_rules, d.as_of.clone()))
    }

    pub fn observe(&self, pkt: &PacketMeta) -> Vec<Alert> {
        let Some(data) = self.data.read().ok().and_then(|g| g.clone()) else { return Vec::new() };
        let mut out = Vec::new();
        let now = pkt.ts_dur().as_secs();
        let cooldown = self.cooldown_s.load(std::sync::atomic::Ordering::Relaxed);
        let local = self.local.read().ok().filter(|l| !l.is_empty());
        let tcp = pkt.proto == L4Proto::Tcp;
        let established = tcp && pkt.tcp_flags & ACK != 0;
        if !data.ips.is_empty() && matches!(pkt.proto, L4Proto::Tcp | L4Proto::Udp) {
            self.ip_check(&data, pkt, now, established, &mut out);
        }
        if pkt.payload_head.is_empty() || (tcp && !established) {
            return out;
        }
        let p = &pkt.payload_head;
        // classify the message and build the buffers for it
        let mut bufs = Bufs::default();
        let (mut http_dir, mut proto_hits): (Option<Dir>, [bool; 5]) = (None, [false; 5]);
        let is_dns_port = pkt.dst_port == 53 || pkt.src_port == 53;
        if tcp && p.len() >= 12 && p.starts_with(b"HTTP/1.") {
            if let Some(b) = http_response(p) {
                bufs = b;
                http_dir = Some(Dir::ToClient);
                proto_hits[0] = true;
            }
        } else if tcp && p.len() >= 12 && looks_like_request(p) {
            if let Some(b) = http_request(p) {
                bufs = b;
                http_dir = Some(Dir::ToServer);
                proto_hits[0] = true;
            }
        } else if tcp && p.starts_with(b"SSH-") {
            if let Some(s) = ssh_software(p) {
                bufs.set(Buf::SshSoftware, s);
                http_dir = Some(if pkt.dst_port == 22 || pkt.src_port != 22 { Dir::ToServer } else { Dir::ToClient });
                proto_hits[3] = true;
            }
        } else if tcp && p.len() > 5 && p[0] == 0x16 && p[1] == 3 {
            if let Some(s) = tls_sni(p) {
                bufs.set(Buf::TlsSni, s);
                http_dir = Some(Dir::ToServer);
                proto_hits[2] = true;
            }
        }
        if is_dns_port && http_dir.is_none() {
            if let Some(q) = dns_query(p, tcp) {
                bufs.set(Buf::DnsQuery, q);
                http_dir = Some(Dir::ToServer);
                proto_hits[1] = true;
            }
        }
        // raw payload rules (any TCP payload; direction is a heuristic: the lower port is the server)
        bufs.set(Buf::Raw, p.clone());
        proto_hits[4] = tcp;
        let raw_dir = if pkt.dst_port <= pkt.src_port { Dir::ToServer } else { Dir::ToClient };
        for rule in &data.rules {
            let (applies, dir) = match rule.proto {
                Proto::Http => (proto_hits[0], http_dir),
                Proto::Dns => (proto_hits[1], http_dir),
                Proto::Tls => (proto_hits[2], http_dir),
                Proto::Ssh => (proto_hits[3], http_dir),
                Proto::Tcp => (proto_hits[4], Some(raw_dir)),
            };
            if !applies {
                continue;
            }
            let dir = dir.unwrap_or(Dir::Any);
            if rule.dir != Dir::Any && rule.dir != dir {
                continue;
            }
            let in_ranges = |r: &[[u16; 2]], p: u16| r.is_empty() || r.iter().any(|x| p >= x[0] && p <= x[1]);
            if !in_ranges(&rule.sports, pkt.src_port) || !in_ranges(&rule.dports, pkt.dst_port) {
                continue;
            }
            if let Some(l) = &local {
                let side_ok = |side: u8, ip: IpAddr| side == 0 || (side == 1) == l.contains(&ip);
                if !side_ok(rule.src_side, pkt.src_ip) || !side_ok(rule.dst_side, pkt.dst_ip) {
                    continue;
                }
            }
            if !rule_matches(rule, &bufs) {
                continue;
            }
            let to_client = dir == Dir::ToClient;
            let key = (pkt.src_ip, rule.sid);
            if !self.seen.contains_key(&key) {
                make_room(&self.seen, 50_000, |&t| now.saturating_sub(t) > cooldown, |_| true);
            }
            if cooldown > 0 {
                if let Some(t) = self.seen.get(&key) {
                    if now.saturating_sub(*t) < cooldown {
                        continue;
                    }
                }
            }
            self.seen.insert(key, now);
            let extra = serde_json::json!({
                "kind": "pack_rule", "rule": rule.sid.to_string(), "sid": rule.sid, "framework": rule.family, "mitre": rule.mitre,
                "approx": rule.approx, "msg": rule.msg,
            });
            if to_client {
                // a server-side artefact (console page, API answer): about the host that served it, never an attacker
                let mut extra = extra;
                extra["peer"] = pkt.dst_ip.to_string().into(); // the client it answered
                out.push(mk(rule.severity, rule.msg.clone(), None, Some(pkt.src_ip), true, true, extra));
            } else {
                out.push(mk(rule.severity, rule.msg.clone(), Some(pkt.src_ip), Some(pkt.dst_ip), !established, false, extra));
            }
        }
        out
    }

    fn ip_check(&self, data: &PackData, pkt: &PacketMeta, now: u64, established: bool, out: &mut Vec<Alert>) {
        for (listed, other, inbound) in [(pkt.src_ip, pkt.dst_ip, true), (pkt.dst_ip, pkt.src_ip, false)] {
            let Some(meta) = data.ips.get(&listed) else { continue };
            let key = (listed, other, inbound);
            if !self.ip_seen.contains_key(&key) {
                make_room(&self.ip_seen, 50_000, |&t| now.saturating_sub(t) > IP_COOLDOWN_S, |_| true);
            }
            if let Some(t) = self.ip_seen.get(&key) {
                if now.saturating_sub(*t) < IP_COOLDOWN_S {
                    continue;
                }
            }
            self.ip_seen.insert(key, now);
            let sev = if meta.conf == "high" { Severity::Low } else { Severity::Info };
            let extra = serde_json::json!({
                "kind": if inbound { "listed_address" } else { "contact_listed_address" },
                "rule": "ip", "framework": meta.framework, "confidence": meta.conf, "source": meta.source, "review_by": meta.review_by, "context": meta.context,
            });
            if inbound {
                out.push(mk(
                    sev,
                    format!("traffic from {listed}, an address reported for {} ({}, {})", meta.framework, meta.source, meta.context),
                    Some(listed),
                    Some(other),
                    !established,
                    false,
                    extra,
                ));
            } else {
                // a local host talking to a listed address: about our host, never an attacker
                out.push(mk(
                    sev,
                    format!("{other} contacted {listed}, an address reported for {} ({}, {})", meta.framework, meta.source, meta.context),
                    None,
                    Some(other),
                    true,
                    true,
                    extra,
                ));
            }
        }
    }
}

impl Default for IntelPack {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::time::UNIX_EPOCH;

    fn hex(s: &str) -> String {
        s.bytes().map(|b| format!("{b:02x}")).collect()
    }
    fn ip(a: u8, b: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, a)).max(IpAddr::V4(Ipv4Addr::new(198, 51, 100, b)))
    }
    const CLIENT: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
    const SERVER: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));

    fn pkt(src: IpAddr, dst: IpAddr, sp: u16, dp: u16, tcp: bool, payload: &[u8], t: u64) -> PacketMeta {
        PacketMeta {
            ts: UNIX_EPOCH + std::time::Duration::from_secs(t),
            src_ip: src,
            dst_ip: dst,
            src_port: sp,
            dst_port: dp,
            proto: if tcp { L4Proto::Tcp } else { L4Proto::Udp },
            tcp_flags: if tcp { 0x18 } else { 0 },
            length: 60 + payload.len(),
            payload_head: payload.to_vec(),
        }
    }

    /// One rule as pack JSON: contents are (buffer, pattern, extra-json-fields).
    fn rule(sid: u32, proto: &str, dir: &str, contents: &[(&str, &str, &str)], extra: &str) -> String {
        let cs: Vec<String> = contents
            .iter()
            .map(|(b, p, e)| format!(r#"{{"buf":"{b}","pat":"{}"{}{e}}}"#, hex(p), if e.is_empty() { "" } else { "," }))
            .collect();
        format!(r#"{{"sid":{sid},"msg":"rule {sid}","proto":"{proto}","dir":"{dir}","conf":"high","contents":[{}]{}{extra}}}"#, cs.join(","), if extra.is_empty() { "" } else { "," })
    }

    fn engine(rules: &[String], ips: &str) -> IntelPack {
        let e = IntelPack::disabled();
        e.load_json(&format!(r#"{{"as_of":"t","rules":[{}],"ips":[{ips}]}}"#, rules.join(","))).expect("pack loads");
        e
    }
    fn sids(a: &[Alert]) -> Vec<u32> {
        a.iter().filter_map(|x| x.extra["sid"].as_u64().map(|s| s as u32)).collect()
    }
    fn get(path: &str, ua: &str, host: &str) -> Vec<u8> {
        format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {ua}\r\n\r\n").into_bytes()
    }

    #[test]
    fn embedded_pack_loads_and_flags_a_framework_user_agent() {
        let e = IntelPack::new();
        let (rules, ips, _, _) = e.stats().expect("embedded pack");
        assert!(rules >= 700 && ips >= 100, "rules={rules} ips={ips}");
        let a = e.observe(&pkt(CLIENT, SERVER, 40000, 80, true, &get("/", "artex-readonly/1.0", "shop.example.com"), 100));
        assert!(!a.is_empty(), "artex role user agent must match");
        assert!(a.iter().all(|x| x.detector == DETECTOR && x.src_ip == Some(CLIENT)));
        // an ordinary browser request and ordinary DNS stay silent
        let quiet = e.observe(&pkt(CLIENT, SERVER, 40001, 80, true, &get("/index.html", "Mozilla/5.0 (X11; Linux x86_64) Firefox/131.0", "shop.example.com"), 101));
        assert!(quiet.is_empty(), "{:?}", quiet.iter().map(|a| a.message.clone()).collect::<Vec<_>>());
    }

    #[test]
    fn buffers_are_respected_so_a_user_agent_string_in_the_body_does_not_match() {
        let e = engine(&[rule(1, "http", "to_server", &[("user_agent", "evilscan", r#""nocase":true"#)], "")], "");
        assert_eq!(sids(&e.observe(&pkt(CLIENT, SERVER, 1, 80, true, &get("/", "EvilScan/2.0", "h"), 1))), vec![1]);
        let body = b"POST /x HTTP/1.1\r\nHost: h\r\nUser-Agent: curl/8\r\nContent-Length: 9\r\n\r\nevilscan!".to_vec();
        assert!(e.observe(&pkt(CLIENT, SERVER, 2, 80, true, &body, 2)).is_empty());
    }

    #[test]
    fn content_options_startswith_endswith_bsize_distance_within_and_negation() {
        let r = vec![
            rule(10, "http", "to_server", &[("uri", "/api/", r#""startswith":true"#), ("uri", "/run", r#""endswith":true"#)], ""),
            rule(11, "http", "to_server", &[("uri", "AAA", ""), ("uri", "BBB", r#""distance":0,"within":4"#)], ""),
            rule(12, "http", "to_server", &[("uri", "/x", ""), ("uri", "evil", r#""neg":true"#)], ""),
            rule(13, "http", "to_server", &[("method", "POST", r#""bsize":"4""#)], ""),
        ];
        let e = engine(&r, "");
        let hit = |path: &str, t: u64| sids(&e.observe(&pkt(CLIENT, SERVER, 5, 80, true, &get(path, "x", "h"), t)));
        assert_eq!(hit("/api/job/run", 1), vec![10]);
        assert!(!hit("/v2/api/job/run", 2).contains(&10) && !hit("/api/job/run2", 3).contains(&10));
        assert!(hit("/AAAxBBB", 4).contains(&11)); // BBB ends 4 bytes after AAA ends: inside `within:4`
        assert!(!hit("/AAAxxxxxxxxBBB", 5).contains(&11)); // too far
        assert!(hit("/x?q=fine", 6).contains(&12) && !hit("/x?q=evil", 7).contains(&12));
        let post = b"POST /p HTTP/1.1\r\nHost: h\r\n\r\n".to_vec();
        assert!(sids(&e.observe(&pkt(CLIENT, SERVER, 6, 80, true, &post, 8))).contains(&13));
    }

    #[test]
    fn host_buffer_drops_the_port_and_supports_dotprefix() {
        let e = engine(&[rule(20, "http", "to_server", &[("host", ".evil.example", r#""nocase":true,"endswith":true,"dotprefix":true"#)], "")], "");
        e.set_cooldown(0);
        assert_eq!(sids(&e.observe(&pkt(CLIENT, SERVER, 1, 88, true, &get("/", "x", "FTP.Evil.Example:88"), 1))), vec![20]);
        assert_eq!(sids(&e.observe(&pkt(CLIENT, SERVER, 2, 80, true, &get("/", "x", "evil.example"), 2))), vec![20]);
        assert!(e.observe(&pkt(CLIENT, SERVER, 3, 80, true, &get("/", "x", "notevil.example"), 3)).is_empty());
    }

    #[test]
    fn ports_ranges_and_home_external_directions() {
        let r = vec![
            rule(30, "http", "to_server", &[("uri", "/svc", "")], r#""dports":[[5000,5000]]"#),
            rule(31, "http", "to_server", &[("uri", "/rng", "")], r#""dports":[[28000,29999]]"#),
            rule(32, "http", "to_server", &[("uri", "/out", "")], r#""src":"home","dst":"external""#),
        ];
        let e = engine(&r, "");
        e.set_local([SERVER].into());
        let go = |src, dst, dp, path: &str, t| sids(&e.observe(&pkt(src, dst, 4000, dp, true, &get(path, "x", "h"), t)));
        assert_eq!(go(CLIENT, SERVER, 5000, "/svc", 1), vec![30]);
        assert!(go(CLIENT, SERVER, 5001, "/svc", 2).is_empty());
        assert_eq!(go(CLIENT, SERVER, 28500, "/rng", 3), vec![31]);
        assert!(go(CLIENT, SERVER, 30000, "/rng", 4).is_empty());
        assert_eq!(go(SERVER, CLIENT, 80, "/out", 5), vec![32]); // local -> external
        assert!(go(CLIENT, SERVER, 80, "/out", 6).is_empty()); // external -> local
    }

    #[test]
    fn response_rules_are_victim_only_and_carry_the_peer() {
        let r = rule(40, "http", "to_client", &[("response_body", "<title>Console", ""), ("stat_code", "200", "")], "");
        let e = engine(&[r], "");
        let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n<html><title>Console</title>".to_vec();
        let a = e.observe(&pkt(SERVER, CLIENT, 8787, 40000, true, &resp, 1));
        assert_eq!(a.len(), 1);
        assert_eq!((a[0].src_ip, a[0].dst_ip), (None, Some(SERVER)), "about the serving host, never an attacker");
        assert_eq!((a[0].extra["victim_only"].as_bool(), a[0].extra["peer"].as_str()), (Some(true), Some("198.51.100.7")));
        // wrong status code or wrong direction does not match
        let resp404 = b"HTTP/1.1 404 Not Found\r\nContent-Length: 20\r\n\r\n<html><title>Console</title>".to_vec();
        assert!(e.observe(&pkt(SERVER, CLIENT, 8787, 40001, true, &resp404, 70)).is_empty());
    }

    #[test]
    fn response_cookie_is_set_cookie_and_header_names_work() {
        let r = vec![
            rule(50, "http", "to_client", &[("cookie", "agent_csrf=", r#""startswith":true"#)], ""),
            rule(51, "http", "to_server", &[("header_names", "\r\nX-Scan-Id\r\n", r#""nocase":true"#)], ""),
        ];
        let e = engine(&r, "");
        let resp = b"HTTP/1.1 200 OK\r\nSet-Cookie: agent_csrf=abc; Path=/\r\nContent-Length: 0\r\n\r\n".to_vec();
        assert_eq!(sids(&e.observe(&pkt(SERVER, CLIENT, 80, 4000, true, &resp, 1))), vec![50]);
        let req = b"GET / HTTP/1.1\r\nHost: h\r\nx-scan-id: 7\r\n\r\n".to_vec();
        assert_eq!(sids(&e.observe(&pkt(CLIENT, SERVER, 4001, 80, true, &req, 2))), vec![51]);
    }

    #[test]
    fn regex_relative_regex_and_unsupported_regex_is_dropped_as_approximate() {
        let r = vec![
            rule(60, "http", "to_server", &[("uri", "/id/", "")], r#""pcre":[{"buf":"uri","re":"^/id/[0-9a-f]{8}$","flags":"i"}]"#),
            rule(61, "http", "to_server", &[("request_body", "token:", "")], r#""pcre":[{"buf":"request_body","re":"^[0-9A-F]{4}","flags":"R"}]"#),
            rule(62, "http", "to_server", &[("uri", "/look", "")], r#""pcre":[{"buf":"uri","re":"/look(?=ahead)","flags":""}]"#),
        ];
        let e = engine(&r, "");
        let post = |body: &str| format!("POST /p HTTP/1.1\r\nHost: h\r\nContent-Length: {}\r\n\r\n{body}", body.len()).into_bytes();
        assert_eq!(sids(&e.observe(&pkt(CLIENT, SERVER, 1, 80, true, &get("/id/DEADBEEF", "x", "h"), 1))), vec![60]);
        assert!(e.observe(&pkt(CLIENT, SERVER, 2, 80, true, &get("/id/ZZZZZZZZ", "x", "h"), 2)).is_empty());
        assert_eq!(sids(&e.observe(&pkt(CLIENT, SERVER, 3, 80, true, &post("token:AB12 rest"), 3))), vec![61]);
        assert!(e.observe(&pkt(CLIENT, SERVER, 4, 80, true, &post("token:zzzz"), 4)).is_empty());
        // look-ahead is not supported by the regex crate: the refinement is dropped, the content stays
        assert!(sids(&e.observe(&pkt(CLIENT, SERVER, 5, 80, true, &get("/look", "x", "h"), 5))).contains(&62));
        assert_eq!(e.stats().unwrap().2, 1);
    }

    #[test]
    fn dns_tls_and_ssh_buffers() {
        let r = vec![
            rule(70, "dns", "any", &[("dns_query", ".c2.example", r#""nocase":true,"endswith":true,"dotprefix":true"#)], ""),
            rule(71, "tls", "to_server", &[("tls_sni", ".c2.example", r#""nocase":true,"endswith":true,"dotprefix":true"#)], ""),
            rule(72, "ssh", "to_server", &[("ssh_software", "AsyncSSH_", r#""startswith":true"#)], ""),
        ];
        let e = engine(&r, "");
        // DNS question for abc.c2.example
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for l in ["ABC", "C2", "example"] {
            q.push(l.len() as u8);
            q.extend_from_slice(l.as_bytes());
        }
        q.extend_from_slice(&[0, 0, 1, 0, 1]);
        assert_eq!(sids(&e.observe(&pkt(CLIENT, SERVER, 5000, 53, false, &q, 1))), vec![70]);
        // a DNS *response* is not a query
        let mut resp = q.clone();
        resp[2] = 0x81;
        assert!(e.observe(&pkt(SERVER, CLIENT, 53, 5000, false, &resp, 2)).is_empty());
        // TLS ClientHello with SNI x.c2.example
        let sni = b"x.c2.example";
        let mut ext = vec![0, 0, 0, (sni.len() + 5) as u8, 0, (sni.len() + 3) as u8, 0, 0, sni.len() as u8];
        ext.extend_from_slice(sni);
        let mut hello = vec![3, 3];
        hello.extend_from_slice(&[0u8; 32]);
        hello.extend_from_slice(&[0, 0, 2, 0x13, 0x01, 1, 0]);
        hello.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        hello.extend_from_slice(&ext);
        let mut hs = vec![1, 0, (hello.len() >> 8) as u8, hello.len() as u8];
        hs.extend(hello);
        let mut rec = vec![0x16, 3, 1, (hs.len() >> 8) as u8, hs.len() as u8];
        rec.extend(hs);
        assert_eq!(sids(&e.observe(&pkt(CLIENT, SERVER, 5001, 443, true, &rec, 3))), vec![71]);
        // SSH banner
        let b = b"SSH-2.0-AsyncSSH_2.14.2\r\n".to_vec();
        assert_eq!(sids(&e.observe(&pkt(CLIENT, SERVER, 5002, 22, true, &b, 4))), vec![72]);
    }

    #[test]
    fn listed_addresses_inbound_and_outbound_and_cooldown() {
        let ips = r#"{"ip":"203.0.113.9","conf":"high","framework":"artex","context":"reported c2","source":"test","review_by":"2099-01-01"}"#;
        let e = engine(&[], ips);
        let listed: IpAddr = "203.0.113.9".parse().unwrap();
        let a = e.observe(&pkt(listed, SERVER, 5555, 80, true, b"", 1));
        assert_eq!((a[0].src_ip, a[0].extra["kind"].as_str(), a[0].severity), (Some(listed), Some("listed_address"), Severity::Low));
        assert!(e.observe(&pkt(listed, SERVER, 5555, 80, true, b"", 30)).is_empty(), "repeat suppressed");
        let out = e.observe(&pkt(SERVER, listed, 6000, 443, true, b"", 5));
        assert_eq!((out[0].src_ip, out[0].dst_ip, out[0].extra["victim_only"].as_bool()), (None, Some(SERVER), Some(true)));
        assert!(e.observe(&pkt(CLIENT, SERVER, 1, 80, true, b"", 1)).is_empty());
        let _ = ip(1, 2);
    }

    #[test]
    fn cooldown_disable_and_garbage_never_panics() {
        let e = engine(&[rule(80, "http", "to_server", &[("uri", "/c", "")], "")], "");
        let p = |t| e.observe(&pkt(CLIENT, SERVER, 1, 80, true, &get("/c", "x", "h"), t));
        assert_eq!(p(1).len(), 1);
        assert!(p(2).is_empty(), "same source and rule within the cooldown");
        assert_eq!(p(100).len(), 1);
        e.set_cooldown(0);
        assert_eq!((p(101).len(), p(101).len()), (1, 1));
        e.disable();
        assert!(p(500).is_empty());
        let g = IntelPack::new();
        for n in 0..300usize {
            let junk: Vec<u8> = (0..n).map(|i| (i * 31 + n) as u8).collect();
            for (tcp, dp) in [(true, 80), (true, 443), (true, 22), (false, 53), (true, 53)] {
                let _ = g.observe(&pkt(CLIENT, SERVER, 1234, dp, tcp, &junk, 1000 + n as u64));
            }
        }
        assert!(IntelPack::disabled().load_json("not json").is_err());
    }
}
