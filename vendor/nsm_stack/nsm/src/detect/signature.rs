//! Content-match engine: Suricata/Snort-style substring rules over the first
//! `PAYLOAD_CAP` bytes of the L4 payload.
//!
//! The original matched raw bytes only, which the red-team harness shows is
//! trivially evaded. Matching now runs on a *normalised* view of the payload:
//!
//! * ASCII case-folded, NUL bytes dropped (UTF-16-ish padding),
//! * `%xx` and `+` decoded (single pass, plus a second pass for double
//!   encoding),
//! * SQL inline comments `/* ... */` replaced by a space and whitespace runs
//!   collapsed (`UNION/**/SELECT`, `union%20%20select`),
//! * Log4j lookup obfuscation resolved: `${lower:j}`, `${upper:J}`,
//!   `${::-j}`, `${env:X:-j}` ... so `${${lower:j}ndi:` becomes `${jndi:`.
//!
//! Matches are also carried **across TCP segment boundaries**: the tail of
//! the previous payload on the same 4-tuple is prepended, so a marker split
//! over two segments is still seen (bounded table, stale entries expire).
//!
//! Residual limits (documented, not fixed here): payload beyond the capture
//! window, TLS-encrypted payloads, and full TCP reassembly / IP-fragment
//! reassembly remain out of reach of a stateless header-and-prefix engine.

use super::bounded::make_room;
use crate::alert::{Alert, Severity};
use crate::packet::{L4Proto, PacketMeta};
use dashmap::DashMap;
use std::net::IpAddr;
use std::time::Duration;

pub struct Rule {
    pub name: &'static str,
    /// Lower-case, already-normalised pattern.
    pub pattern: &'static [u8],
    pub severity: Severity,
    /// Only match at the very start of the (normalised) payload. Used for
    /// protocol commands such as FTP `USER`, which must not fire on the
    /// English word "user" in the middle of a case-folded HTTP body.
    pub anchored: bool,
    /// Only evaluate for packets to this destination port.
    pub dst_port: Option<u16>,
}

const TAIL_KEEP: usize = 160;
const FLOW_TTL: Duration = Duration::from_secs(30);
const FLOW_CAP: usize = 20_000;

struct Tail {
    bytes: Vec<u8>,
    last: Duration,
}

pub struct SignatureEngine {
    rules: Vec<Rule>,
    tails: DashMap<(IpAddr, u16, IpAddr, u16), Tail>,
}

impl SignatureEngine {
    pub fn with_default_ruleset() -> Self {
        Self {
            rules: vec![
                Rule { name: "cleartext-http-basic-auth", pattern: b"authorization: basic", severity: Severity::Medium, anchored: false, dst_port: None },
                Rule { name: "ftp-cleartext-user", pattern: b"user ", severity: Severity::Low, anchored: true, dst_port: Some(21) },
                Rule { name: "suspicious-user-agent-curl", pattern: b"user-agent: curl", severity: Severity::Info, anchored: false, dst_port: None },
                Rule { name: "possible-webshell-cmd", pattern: b"cmd=", severity: Severity::Medium, anchored: false, dst_port: None },
                Rule { name: "possible-sqli-union-select", pattern: b"union select", severity: Severity::High, anchored: false, dst_port: None },
                Rule { name: "possible-sqli-union-all-select", pattern: b"union all select", severity: Severity::High, anchored: false, dst_port: None },
                Rule { name: "possible-log4shell", pattern: b"${jndi:", severity: Severity::Critical, anchored: false, dst_port: None },
                Rule { name: "eicar-test-string", pattern: b"eicar-standard-antivirus-test-file", severity: Severity::High, anchored: false, dst_port: None },
                // --- autonomous-agent / offensive-tooling fingerprints (see ARTEX_ANALYSIS.md) ---
                // ARTEX's enrichment prober and its norma-SDK WebFetch tool are the only two
                // ARTEX-specific User-Agents on the wire; an operator can change them, so they
                // are corroboration for the `agent_campaign` detector, not proof.
                Rule { name: "artex-enrich-user-agent", pattern: b"user-agent: artex-enrich/", severity: Severity::Medium, anchored: false, dst_port: None },
                Rule { name: "norma-sdk-user-agent", pattern: b"user-agent: norma/", severity: Severity::Low, anchored: false, dst_port: None },
                // Marker an ARTEX management API returns on a blocked tool call: seeing it on the
                // wire means an ARTEX control plane is reachable on this segment.
                Rule { name: "artex-guard-audit-marker", pattern: "【artex 平台管控·非目标防御】".as_bytes(), severity: Severity::Medium, anchored: false, dst_port: None },
                // Default User-Agents of the scanners an autonomous agent shells out to.
                Rule { name: "scanner-ua-sqlmap", pattern: b"user-agent: sqlmap/", severity: Severity::Medium, anchored: false, dst_port: None },
                Rule { name: "scanner-ua-nikto", pattern: b"(nikto/", severity: Severity::Medium, anchored: false, dst_port: None },
                Rule { name: "scanner-ua-nmap-nse", pattern: b"nmap scripting engine", severity: Severity::Medium, anchored: false, dst_port: None },
                Rule { name: "scanner-ua-dirbuster", pattern: b"user-agent: gobuster/", severity: Severity::Low, anchored: false, dst_port: None },
                Rule { name: "scanner-ua-ffuf", pattern: b"user-agent: fuzz faster u fool", severity: Severity::Low, anchored: false, dst_port: None },
                Rule { name: "scanner-ua-feroxbuster", pattern: b"user-agent: feroxbuster/", severity: Severity::Low, anchored: false, dst_port: None },
                Rule { name: "scanner-ua-nuclei", pattern: b"user-agent: nuclei", severity: Severity::Low, anchored: false, dst_port: None },
                // dirb (in PentestGPT's tool image) sends an MSIE 6 User-Agent by default; from tool
                // knowledge, not verified against the archive. Essentially no real client sends it in 2026.
                Rule { name: "scanner-ua-dirb-msie6", pattern: b"user-agent: mozilla/4.0 (compatible; msie 6.0; windows nt 5.1)", severity: Severity::Low, anchored: false, dst_port: None },
                // --- Cairn-style agent toolchain (see CAIRN_ANALYSIS.md) ---
                // Cairn's dispatcher talks to its (unauthenticated) server with plain HTTP calls
                // to these routes (cairn/dispatcher/protocol/client.py). Seeing them on the wire
                // means a Cairn control plane is reachable from this segment.
                Rule { name: "cairn-control-plane-claim", pattern: b"/reason/claim", severity: Severity::Medium, anchored: false, dst_port: None },
                Rule { name: "cairn-control-plane-heartbeat", pattern: b"/reason/heartbeat", severity: Severity::Medium, anchored: false, dst_port: None },
                // Headless Chromium (playwright-cli in the worker image) keeps "HeadlessChrome" in its UA.
                // Also used by legitimate monitoring/test automation: corroboration only.
                Rule { name: "headless-chrome-user-agent", pattern: b"headlesschrome/", severity: Severity::Low, anchored: false, dst_port: None },
                // From general tool knowledge, not verified against the Cairn archive (binary download).
                Rule { name: "scanner-ua-dalfox", pattern: b"user-agent: dalfox/", severity: Severity::Low, anchored: false, dst_port: None },
                // chisel (pivot tunnel the worker image ships for multi-layer-network targets): the
                // client announces its protocol in the WebSocket upgrade. From tool knowledge.
                Rule { name: "chisel-tunnel-handshake", pattern: b"sec-websocket-protocol: chisel-v", severity: Severity::Medium, anchored: false, dst_port: None },
                // Reverse-shell one-liners delivered through an injection point.
                Rule { name: "reverse-shell-dev-tcp", pattern: b"/dev/tcp/", severity: Severity::Medium, anchored: false, dst_port: None },
                // Out-of-band callbacks to the public interactsh servers that nuclei uses by default
                // (blind SSRF/XXE/RCE confirmation): in cleartext HTTP Host / TLS SNI as `.domain`,
                // in DNS as length-prefixed labels (NULs are stripped by the normaliser).
                Rule { name: "oast-callback-oast-pro-text", pattern: b".oast.pro", severity: Severity::Medium, anchored: false, dst_port: None },
                Rule { name: "oast-callback-oast-pro-dns", pattern: b"\x04oast\x03pro", severity: Severity::Medium, anchored: false, dst_port: None },
                Rule { name: "oast-callback-oast-live-text", pattern: b".oast.live", severity: Severity::Medium, anchored: false, dst_port: None },
                Rule { name: "oast-callback-oast-live-dns", pattern: b"\x04oast\x04live", severity: Severity::Medium, anchored: false, dst_port: None },
                Rule { name: "oast-callback-oast-site-text", pattern: b".oast.site", severity: Severity::Medium, anchored: false, dst_port: None },
                Rule { name: "oast-callback-oast-site-dns", pattern: b"\x04oast\x04site", severity: Severity::Medium, anchored: false, dst_port: None },
                Rule { name: "oast-callback-oast-online-text", pattern: b".oast.online", severity: Severity::Medium, anchored: false, dst_port: None },
                Rule { name: "oast-callback-oast-online-dns", pattern: b"\x04oast\x06online", severity: Severity::Medium, anchored: false, dst_port: None },
                Rule { name: "oast-callback-oast-fun-text", pattern: b".oast.fun", severity: Severity::Medium, anchored: false, dst_port: None },
                Rule { name: "oast-callback-oast-fun-dns", pattern: b"\x04oast\x03fun", severity: Severity::Medium, anchored: false, dst_port: None },
                Rule { name: "oast-callback-oast-me-text", pattern: b".oast.me", severity: Severity::Medium, anchored: false, dst_port: None },
                Rule { name: "oast-callback-oast-me-dns", pattern: b"\x04oast\x02me", severity: Severity::Medium, anchored: false, dst_port: None },
                Rule { name: "oast-callback-interact-sh-text", pattern: b".interact.sh", severity: Severity::Medium, anchored: false, dst_port: None },
                Rule { name: "oast-callback-interact-sh-dns", pattern: b"\x08interact\x02sh", severity: Severity::Medium, anchored: false, dst_port: None },
            ],
            tails: DashMap::new(),
        }
    }

    pub fn scan(&self, pkt: &PacketMeta) -> Vec<Alert> {
        if pkt.payload_head.is_empty() {
            return Vec::new();
        }
        let now = pkt.ts_dur();
        let key = (pkt.src_ip, pkt.src_port, pkt.dst_ip, pkt.dst_port);
        let is_tcp = pkt.proto == L4Proto::Tcp;

        // previous tail on this flow (TCP only)
        let prev: Vec<u8> = if is_tcp {
            match self.tails.get(&key) {
                Some(t) if now.saturating_sub(t.last) <= FLOW_TTL => t.bytes.clone(),
                _ => Vec::new(),
            }
        } else {
            Vec::new()
        };

        let tail_norm = normalise(&prev);
        let mut combined_raw = prev.clone();
        combined_raw.extend_from_slice(&pkt.payload_head);
        let (combined, obfuscated) = normalise_flagged(&combined_raw);

        let mut hits = Vec::new();
        // The TCP source address is only trustworthy when the segment belongs
        // to an established flow (ACK set); UDP/ICMP and bare SYNs can be
        // forged by anyone, so a ban keyed on them would let an attacker get
        // arbitrary third parties (gateway, resolver) blackholed.
        let spoofable = !(is_tcp && pkt.tcp_flags & 0x10 != 0);
        for rule in &self.rules {
            if rule.dst_port.map_or(false, |p| p != pkt.dst_port) {
                continue;
            }
            let (found, seen_before) = if rule.anchored {
                // anchored rules look only at the start of this packet's own payload
                let own = normalise(&pkt.payload_head);
                (own.starts_with(rule.pattern), false)
            } else {
                (contains(&combined, rule.pattern), contains(&tail_norm, rule.pattern))
            };
            if found && !seen_before {
                hits.push(Alert::new(
                    rule.severity,
                    "signature",
                    format!("payload matched rule '{}' ({} -> {})", rule.name, pkt.src_ip, pkt.dst_ip),
                    Some(pkt.src_ip),
                    Some(pkt.dst_ip),
                    serde_json::json!({
                        "rule": rule.name, "obfuscated": obfuscated, "src_spoofable": spoofable
                    }),
                ));
            }
        }

        if is_tcp {
            if !self.tails.contains_key(&key) {
                make_room(&self.tails, FLOW_CAP, |t| now.saturating_sub(t.last) > FLOW_TTL, |t| t.bytes.len() < 8);
            }
            let start = combined_raw.len().saturating_sub(TAIL_KEEP);
            self.tails.insert(key, Tail { bytes: combined_raw[start..].to_vec(), last: now });
        }
        hits
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        match input[i] {
            b'%' if i + 2 < input.len() + 0 && hex_val(input[i + 1]).is_some() && hex_val(input[i + 2]).is_some() => {
                out.push(hex_val(input[i + 1]).unwrap() * 16 + hex_val(input[i + 2]).unwrap());
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    out
}

/// Resolve Log4j-style nested lookups that only exist to hide `jndi`.
fn resolve_lookups(input: &[u8]) -> (Vec<u8>, bool) {
    let mut cur = input.to_vec();
    let mut changed_any = false;
    for _ in 0..12 {
        // find an innermost `${ ... }` (no `${` inside)
        let mut open = None;
        let mut replaced = false;
        let mut out = Vec::with_capacity(cur.len());
        let mut i = 0;
        while i < cur.len() {
            if cur[i] == b'$' && i + 1 < cur.len() && cur[i + 1] == b'{' {
                open = Some(i);
            }
            if cur[i] == b'}' {
                if let Some(o) = open {
                    let inner = &cur[o + 2..i];
                    if !inner.contains(&b'$') {
                        let lower = inner.to_ascii_lowercase();
                        let resolved: Option<Vec<u8>> = if lower.starts_with(b"lower:") || lower.starts_with(b"upper:") {
                            Some(lower[6..].to_vec())
                        } else if let Some(p) = find(&lower, b":-") {
                            Some(lower[p + 2..].to_vec())
                        } else {
                            None
                        };
                        if let Some(r) = resolved {
                            // splice: everything before `${`, the resolution, then continue
                            out.truncate(out.len() - (i - o));
                            out.extend_from_slice(&r);
                            replaced = true;
                            open = None;
                            i += 1;
                            continue;
                        }
                    }
                    open = None;
                }
            }
            out.push(cur[i]);
            i += 1;
        }
        if !replaced {
            break;
        }
        changed_any = true;
        cur = out;
    }
    (cur, changed_any)
}

fn find(h: &[u8], n: &[u8]) -> Option<usize> {
    h.windows(n.len()).position(|w| w == n)
}

pub(crate) fn normalise(raw: &[u8]) -> Vec<u8> {
    normalise_flagged(raw).0
}

fn normalise_flagged(raw: &[u8]) -> (Vec<u8>, bool) {
    // 1. NULs out, then up to two passes of percent-decoding.
    let no_nul: Vec<u8> = raw.iter().copied().filter(|&b| b != 0).collect();
    let mut d = percent_decode(&no_nul);
    if d.contains(&b'%') {
        d = percent_decode(&d);
    }
    // 2. Log4j lookup obfuscation.
    let (resolved, obf) = resolve_lookups(&d);
    // 3. case-fold, drop SQL inline comments, collapse whitespace.
    let lowered = resolved.to_ascii_lowercase();
    let mut out = Vec::with_capacity(lowered.len());
    let mut i = 0;
    let mut last_space = false;
    while i < lowered.len() {
        if lowered[i] == b'/' && i + 1 < lowered.len() && lowered[i + 1] == b'*' {
            if let Some(end) = find(&lowered[i + 2..], b"*/") {
                i += 2 + end + 2;
                if !last_space {
                    out.push(b' ');
                    last_space = true;
                }
                continue;
            }
        }
        let b = lowered[i];
        if b == b' ' || b == b'\t' || b == b'\r' || b == b'\n' {
            // keep single spaces; CR/LF stay as-is so `header: value` rules still line up
            if b == b' ' || b == b'\t' {
                if !last_space {
                    out.push(b' ');
                    last_space = true;
                }
            } else {
                out.push(b);
                last_space = false;
            }
        } else {
            out.push(b);
            last_space = false;
        }
        i += 1;
    }
    (out, obf)
}
