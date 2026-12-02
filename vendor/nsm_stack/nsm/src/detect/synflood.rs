//! SYN-flood detection: SYN-only segments aimed at one destination IP:port
//! within a window, compared against a threshold.
//!
//! Hardening notes (red-team findings):
//! * The alert is about the **victim**. Its sources are, by the nature of a
//!   flood, overwhelmingly forged, so the alert carries `src_ip = None`,
//!   `victim_only = true` and `src_spoofable = true`. Downstream response
//!   logic must never treat the destination of this alert as an attacker to
//!   ban (the original pipeline did, auto-banning the host under attack).
//! * State is bounded: the per-destination table has a hard cap and the
//!   distinct-source set stops growing once it can no longer change the
//!   verdict.
//! * One alert per destination per cooldown instead of one per packet.

use super::bounded::{make_room, DEFAULT_CAP};
use crate::alert::{Alert, Severity};
use crate::packet::{is_syn_only, PacketMeta};
use dashmap::DashMap;
use std::collections::HashSet;
use std::net::IpAddr;
use std::time::Duration;

/// Distinct sources only matter up to this point (`> 20` => Critical).
const SOURCE_CAP: usize = 64;
const ALERT_COOLDOWN: Duration = Duration::from_secs(10);

struct Counter {
    started: Duration,
    syns: u32,
    sources: HashSet<IpAddr>,
    last_alert: Option<Duration>,
}

pub struct SynFloodDetector {
    per_dst: DashMap<(IpAddr, u16), Counter>,
    window: Duration,
    syn_threshold: u32,
    cap: usize,
}

impl SynFloodDetector {
    pub fn new(window: Duration, syn_threshold: u32) -> Self {
        Self { per_dst: DashMap::new(), window, syn_threshold, cap: DEFAULT_CAP }
    }

    pub fn observe(&self, pkt: &PacketMeta) -> Option<Alert> {
        if !is_syn_only(pkt.tcp_flags) {
            return None;
        }
        let key = (pkt.dst_ip, pkt.dst_port);
        let now = pkt.ts_dur();
        if !self.per_dst.contains_key(&key) {
            let window = self.window;
            make_room(&self.per_dst, self.cap, |c| now.saturating_sub(c.started) > window, |c| c.syns <= 1);
        }
        let mut c = self.per_dst.entry(key).or_insert_with(|| Counter {
            started: now,
            syns: 0,
            sources: HashSet::new(),
            last_alert: None,
        });

        if now.saturating_sub(c.started) > self.window {
            c.started = now;
            c.syns = 0;
            c.sources.clear();
        }
        c.syns = c.syns.saturating_add(1);
        if c.sources.len() < SOURCE_CAP {
            c.sources.insert(pkt.src_ip);
        }
        let (syns, n_src) = (c.syns, c.sources.len());
        let cooled = c.last_alert.map_or(true, |t| now.saturating_sub(t) >= ALERT_COOLDOWN);

        if syns >= self.syn_threshold && cooled {
            c.last_alert = Some(now);
            drop(c);
            let severity = if n_src > 20 { Severity::Critical } else { Severity::High };
            return Some(Alert::new(
                severity,
                "synflood",
                format!(
                    "{}:{} received {} SYNs from {}{} sources within {:?}",
                    pkt.dst_ip,
                    pkt.dst_port,
                    syns,
                    n_src,
                    if n_src >= SOURCE_CAP { "+" } else { "" },
                    self.window
                ),
                None,
                Some(pkt.dst_ip),
                serde_json::json!({
                    "syn_count": syns, "distinct_sources": n_src,
                    "victim_only": true, "src_spoofable": true
                }),
            ));
        }
        None
    }
}
