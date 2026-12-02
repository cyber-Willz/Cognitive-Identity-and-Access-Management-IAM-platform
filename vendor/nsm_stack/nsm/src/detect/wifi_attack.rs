//! Wireless intrusion detector (802.11 monitor-mode feed).
//!
//! Derived from reading the aircrack-ng suite (`aireplay-ng`, `airbase-ng`;
//! see `AIRCRACK_ANALYSIS.md`). What those tools put on the air, and what this
//! module keys on:
//!
//! | tool / mode | on-air behaviour (verified in source) | detection `kind` |
//! |---|---|---|
//! | `aireplay-ng -0 <n> -c <sta>` | bursts of 64 deauths, *both directions* (AP->STA then spoofed STA->AP) 2 ms apart, every 180 ms, reason 7, 26-byte frame, duration 314 | `deauth_bidirectional` |
//! | `aireplay-ng -0 <n>` (no -c) | broadcast deauths in bursts | `deauth_broadcast_flood` |
//! | either, then a capture tool | 4-way handshake starts seconds after the burst | `handshake_after_deauth` |
//! | `aireplay-ng -1` | open auth, then assoc request with the fixed template capability `0x0431`, listen interval 100, duration 314 | `fakeauth_template` (Low) |
//! | `aireplay-ng -3/-2` (ARP replay) | identical WEP frames (same IV + ciphertext) re-sent at up to `-x` pps | `wep_replay`, `wep_injection_rate` |
//! | `airbase-ng -P` / `--essids` | one BSSID beacons many SSIDs and answers probes for any SSID ("karma") | `multi_ssid_bssid` |
//! | `airbase-ng` clone of a real SSID | same SSID, new BSSID, weaker or no encryption | `evil_twin_downgrade`, `security_downgrade_same_bssid` |
//!
//! plus two generic wireless checks: `auth_flood` (many distinct stations
//! authenticating to one AP) and `beacon_flood` (a burst of new BSSIDs), and
//! one hygiene finding, `wep_in_use`, since aircrack-ng recovers WEP keys.
//!
//! # Attribution
//!
//! Every address in a management frame is forgeable (deauth *is* a spoofed
//! frame), so alerts never name an attacker: `src_ip` is `None`, `dst_ip` is
//! the **victim** radio (usually the BSSID) as a [`pseudo_ip`], and the extra
//! fields carry `victim_only: true` and `src_spoofable: true`. Downstream, that
//! makes the correlation lane treat the entity as a victim: it can corroborate
//! other lanes and reach a human, but can never trigger an automatic ban.
//! `rssi_mismatch` (deauth signal strength vs. the AP's own beacons, which a
//! stationary sensor sees as steady) is evidence of a *different transmitter*
//! than the AP, the one physical cue spoofing cannot copy.
//!
//! # Honest limits
//!
//! * Needs a monitor-mode feed (`nsm --wifi`), on the channel(s) under attack;
//!   one radio sees one channel at a time. WPA3/802.11w protected management
//!   frames are still seen, but forged ones are dropped by clients, so a
//!   `deauth_*` alert there means attempted rather than effective.
//! * Evil-twin detection learns a baseline for `learn_secs` after start; a
//!   twin already present then is baseline. Multi-AP ESS networks look like
//!   twins: list your own APs with `--wifi-trusted-bssid`.
//! * Thresholds are heuristics validated only on synthetic frames.

use crate::alert::{Alert, Severity};
use crate::wifi::{mac_str, pseudo_ip, Kind, Mac, Security, WifiFrame, BROADCAST};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Mutex;

pub const DETECTOR: &str = "wifi_attack";

#[derive(Clone, Debug)]
pub struct WifiConfig {
    pub deauth_window_ms: u64,
    pub deauth_min: usize,
    pub bidir_window_ms: u64,
    pub bidir_min: usize,
    pub rssi_mismatch_db: i32,
    pub handshake_follow_ms: u64,
    pub auth_window_ms: u64,
    pub auth_sources: usize,
    pub multi_ssid_window_ms: u64,
    pub multi_ssid_min: usize,
    pub beacon_flood_window_ms: u64,
    pub beacon_flood_min: usize,
    pub wep_dup_window_ms: u64,
    pub wep_dup_min: u32,
    pub wep_bcast_window_ms: u64,
    pub wep_bcast_min: usize,
    pub learn_ms: u64,
    pub cooldown_ms: u64,
    pub table_cap: usize,
}

impl Default for WifiConfig {
    fn default() -> Self {
        Self {
            deauth_window_ms: 5_000,
            deauth_min: 20,
            bidir_window_ms: 2_000,
            bidir_min: 3,
            rssi_mismatch_db: 15,
            handshake_follow_ms: 10_000,
            auth_window_ms: 5_000,
            auth_sources: 10,
            multi_ssid_window_ms: 60_000,
            multi_ssid_min: 4,
            beacon_flood_window_ms: 10_000,
            beacon_flood_min: 30,
            wep_dup_window_ms: 10_000,
            wep_dup_min: 20,
            wep_bcast_window_ms: 2_000,
            wep_bcast_min: 100,
            learn_ms: 300_000,
            cooldown_ms: 60_000,
            table_cap: 4096,
        }
    }
}

struct DeauthEv {
    ms: u64,
    src: Mac,
    dst: Mac,
    reason: u16,
    duration: u16,
    rssi: Option<i8>,
}

struct ApInfo {
    sec_max: Security,
    rssi_ema: Option<f32>,
    ssids: VecDeque<(u64, Vec<u8>)>,
}

struct Baseline {
    bssids: HashSet<Mac>,
    max_sec: Security,
}

#[derive(Default)]
struct WepState {
    dup: HashMap<(u64, [u8; 3], Mac), (u32, u64)>,
    bcast: VecDeque<u64>,
}

#[derive(Default)]
struct State {
    start_ms: Option<u64>,
    deauth: HashMap<Mac, VecDeque<DeauthEv>>,
    ap: HashMap<Mac, ApInfo>,
    baseline: HashMap<Vec<u8>, Baseline>,
    new_bssid: VecDeque<u64>,
    auth: HashMap<Mac, VecDeque<(u64, Mac)>>,
    wep: HashMap<Mac, WepState>,
    last_flood: HashMap<Mac, u64>,
    last_alert: HashMap<(&'static str, Mac), u64>,
}

pub struct WifiDetector {
    cfg: WifiConfig,
    trusted: Mutex<HashSet<Mac>>,
    st: Mutex<State>,
}

fn limit<K: std::hash::Hash + Eq, V>(m: &mut HashMap<K, V>, key_present: bool, cap: usize) {
    if !key_present && m.len() >= cap {
        m.clear(); // fail open under a forged-address flood; never grow unbounded
    }
}

fn mk(sev: Severity, kind: &str, msg: String, victim: Mac, mut extra: serde_json::Value) -> Alert {
    if let Some(o) = extra.as_object_mut() {
        o.insert("kind".into(), kind.into());
        o.insert("victim_only".into(), true.into());
        o.insert("src_spoofable".into(), true.into());
        o.insert("radio_entity".into(), mac_str(&victim).into());
    }
    Alert::new(sev, DETECTOR, msg, None, Some(pseudo_ip(&victim)), extra)
}

fn ssid_str(s: &[u8]) -> String {
    String::from_utf8_lossy(s).chars().filter(|c| !c.is_control()).take(32).collect()
}

impl State {
    fn ready(&mut self, kind: &'static str, key: Mac, ms: u64, cd: u64, cap: usize) -> bool {
        let present = self.last_alert.contains_key(&(kind, key));
        limit(&mut self.last_alert, present, cap);
        match self.last_alert.get(&(kind, key)) {
            Some(&t) if ms.saturating_sub(t) < cd => false,
            _ => {
                self.last_alert.insert((kind, key), ms);
                true
            }
        }
    }

    fn process(&mut self, c: &WifiConfig, trusted: &HashSet<Mac>, f: &WifiFrame) -> Vec<Alert> {
        let ms = f.ts.as_millis() as u64;
        let start = *self.start_ms.get_or_insert(ms);
        let learning = ms.saturating_sub(start) < c.learn_ms;
        let mut out = Vec::new();
        match &f.kind {
            Kind::Deauth { reason } | Kind::Disassoc { reason } => self.deauth(c, f, ms, *reason, &mut out),
            Kind::Beacon { ssid, channel, security, .. } => self.ap_frame(c, trusted, f, ms, learning, ssid, *channel, *security, true, &mut out),
            Kind::ProbeResp { ssid, channel, security } => self.ap_frame(c, trusted, f, ms, learning, ssid, *channel, *security, false, &mut out),
            Kind::Auth { seq: 1, .. } if f.src != f.bssid => self.auth(c, f, ms, &mut out),
            Kind::AssocReq { capability, listen_interval, ssid } => {
                // aireplay-ng -1 template (ASSOC_REQ in aireplay-ng.c): cap 0x0431, listen 100, duration 314
                if *capability == 0x0431 && *listen_interval == 100 && self.ready("fakeauth_template", f.src, ms, 600_000, c.table_cap) {
                    out.push(mk(
                        Severity::Low,
                        "fakeauth_template",
                        format!("association request to {} ({}) matches the aireplay-ng fake-authentication template (capability 0x0431, listen interval 100)", mac_str(&f.bssid), ssid_str(ssid)),
                        f.bssid,
                        serde_json::json!({ "bssid": mac_str(&f.bssid), "station": mac_str(&f.src), "duration_314": f.duration == 314 }),
                    ));
                }
            }
            Kind::Data { wep_iv, eapol_msg, body_hash, .. } => {
                if let Some(iv) = wep_iv {
                    self.wep(c, f, ms, *iv, *body_hash, &mut out);
                }
                if *eapol_msg == Some(1) {
                    if let Some(&t) = self.last_flood.get(&f.bssid) {
                        if ms.saturating_sub(t) <= c.handshake_follow_ms && self.ready("handshake_after_deauth", f.bssid, ms, c.cooldown_ms, c.table_cap) {
                            out.push(mk(
                                Severity::Medium,
                                "handshake_after_deauth",
                                format!("4-way handshake on {} began {} s after a deauthentication burst: WPA handshake capture pattern (also what a forced reconnect looks like)", mac_str(&f.bssid), ms.saturating_sub(t) / 1000),
                                f.bssid,
                                serde_json::json!({ "bssid": mac_str(&f.bssid), "station": mac_str(&f.dst) }),
                            ));
                        }
                    }
                }
            }
            _ => {}
        }
        out
    }

    fn deauth(&mut self, c: &WifiConfig, f: &WifiFrame, ms: u64, reason: u16, out: &mut Vec<Alert>) {
        let present = self.deauth.contains_key(&f.bssid);
        limit(&mut self.deauth, present, c.table_cap);
        let q = self.deauth.entry(f.bssid).or_default();
        while q.front().map_or(false, |e| ms.saturating_sub(e.ms) > c.deauth_window_ms) {
            q.pop_front();
        }
        if q.len() >= 256 {
            q.pop_front();
        }
        q.push_back(DeauthEv { ms, src: f.src, dst: f.dst, reason, duration: f.duration, rssi: f.rssi });
        if q.len() < c.deauth_min {
            return;
        }
        let n = q.len();
        // aireplay-ng -0 -c: AP->STA and spoofed STA->AP for the same pair, ms apart
        let mut pair: HashMap<Mac, (usize, usize)> = HashMap::new();
        for e in q.iter().filter(|e| ms.saturating_sub(e.ms) <= c.bidir_window_ms) {
            if e.src == f.bssid && e.dst != BROADCAST {
                pair.entry(e.dst).or_default().0 += 1;
            } else if e.dst == f.bssid && e.src != BROADCAST {
                pair.entry(e.src).or_default().1 += 1;
            }
        }
        let bidir = pair.values().any(|&(a, b)| a >= c.bidir_min && b >= c.bidir_min);
        let bcast = q.iter().filter(|e| e.dst == BROADCAST).count();
        let targets: HashSet<Mac> = q.iter().map(|e| if e.src == f.bssid { e.dst } else { e.src }).collect();
        let kind = if bidir {
            "deauth_bidirectional"
        } else if bcast * 2 >= n {
            "deauth_broadcast_flood"
        } else {
            "deauth_flood"
        };
        let mut rs: HashMap<u16, usize> = HashMap::new();
        for e in q.iter() {
            *rs.entry(e.reason).or_default() += 1;
        }
        let top_reason = rs.into_iter().max_by_key(|&(_, n)| n).map(|(r, _)| r).unwrap_or(0);
        let rssis: Vec<i32> = q.iter().filter_map(|e| e.rssi.map(i32::from)).collect();
        let dur314 = q.iter().filter(|e| e.duration == 314).count() * 2 >= n;
        let frame_rssi = if rssis.is_empty() { None } else { Some(rssis.iter().sum::<i32>() / rssis.len() as i32) };
        let ap_rssi = self.ap.get(&f.bssid).and_then(|a| a.rssi_ema).map(|v| v.round() as i32);
        let mismatch = matches!((frame_rssi, ap_rssi), (Some(a), Some(b)) if (a - b).abs() >= c.rssi_mismatch_db);
        let victim = f.bssid;
        self.last_flood.insert(victim, ms);
        if !self.ready(kind, victim, ms, c.cooldown_ms, c.table_cap) {
            return;
        }
        out.push(mk(
            Severity::High,
            kind,
            format!(
                "{n} deauth/disassoc frames in {} s for {} ({} target(s), reason {top_reason}{}{}): {}",
                c.deauth_window_ms / 1000,
                mac_str(&victim),
                targets.len(),
                if mismatch { ", signal strength differs from the AP's own beacons" } else { "" },
                if dur314 { ", aireplay-ng frame template" } else { "" },
                match kind {
                    "deauth_bidirectional" => "alternating AP->station and spoofed station->AP frames (aireplay-ng -0 pattern)",
                    "deauth_broadcast_flood" => "broadcast deauthentication flood",
                    _ => "deauthentication flood",
                }
            ),
            victim,
            serde_json::json!({
                "bssid": mac_str(&victim), "frames": n, "window_s": c.deauth_window_ms / 1000, "targets": targets.len(),
                "reason": top_reason, "duration_314": dur314, "frame_rssi_dbm": frame_rssi, "ap_rssi_dbm": ap_rssi, "rssi_mismatch": mismatch,
            }),
        ));
    }

    #[allow(clippy::too_many_arguments)]
    fn ap_frame(&mut self, c: &WifiConfig, trusted: &HashSet<Mac>, f: &WifiFrame, ms: u64, learning: bool, ssid: &[u8], channel: Option<u8>, sec: Security, is_beacon: bool, out: &mut Vec<Alert>) {
        let bssid = f.bssid;
        let known = self.ap.contains_key(&bssid);
        if !known {
            self.new_bssid.push_back(ms);
        }
        while self.new_bssid.front().map_or(false, |&t| ms.saturating_sub(t) > c.beacon_flood_window_ms) {
            self.new_bssid.pop_front();
        }
        if self.new_bssid.len() > 4096 {
            self.new_bssid.pop_front();
        }
        if self.new_bssid.len() >= c.beacon_flood_min && self.ready("beacon_flood", BROADCAST, ms, c.cooldown_ms, c.table_cap) {
            out.push(mk(
                Severity::Medium,
                "beacon_flood",
                format!("{} new BSSIDs appeared within {} s: beacon / fake-AP flood", self.new_bssid.len(), c.beacon_flood_window_ms / 1000),
                BROADCAST,
                serde_json::json!({ "new_bssids": self.new_bssid.len(), "window_s": c.beacon_flood_window_ms / 1000 }),
            ));
        }
        limit(&mut self.ap, known, c.table_cap);
        let rssi = f.rssi;
        let ap = self.ap.entry(bssid).or_insert(ApInfo { sec_max: sec, rssi_ema: None, ssids: VecDeque::new() });

        // same BSSID suddenly weaker than it has ever been: cloned BSSID
        let downgraded = sec < ap.sec_max && !trusted.contains(&bssid);
        let prev_max = ap.sec_max;
        if sec > ap.sec_max {
            ap.sec_max = sec;
        }
        if is_beacon {
            if let Some(r) = rssi {
                ap.rssi_ema = Some(match ap.rssi_ema {
                    Some(e) => e * 0.9 + r as f32 * 0.1,
                    None => r as f32,
                });
            }
        }
        // one BSSID, many SSIDs (airbase-ng -P / --essids)
        if !ssid.is_empty() {
            while ap.ssids.front().map_or(false, |(t, _)| ms.saturating_sub(*t) > c.multi_ssid_window_ms) {
                ap.ssids.pop_front();
            }
            if !ap.ssids.iter().any(|(_, s)| s == ssid) {
                if ap.ssids.len() >= 64 {
                    ap.ssids.pop_front();
                }
                ap.ssids.push_back((ms, ssid.to_vec()));
            }
        }
        let n_ssids = ap.ssids.len();
        let sample: Vec<String> = ap.ssids.iter().take(5).map(|(_, s)| ssid_str(s)).collect();
        if n_ssids >= c.multi_ssid_min && !trusted.contains(&bssid) && self.ready("multi_ssid_bssid", bssid, ms, c.cooldown_ms, c.table_cap) {
            out.push(mk(
                Severity::High,
                "multi_ssid_bssid",
                format!("{} advertises {n_ssids} different SSIDs within {} s: soft-AP / karma behaviour (airbase-ng -P or --essids)", mac_str(&bssid), c.multi_ssid_window_ms / 1000),
                bssid,
                serde_json::json!({ "bssid": mac_str(&bssid), "ssids": n_ssids, "sample": sample, "channel": channel }),
            ));
        }
        if downgraded && self.ready("security_downgrade_same_bssid", bssid, ms, c.cooldown_ms, c.table_cap) {
            out.push(mk(
                Severity::High,
                "security_downgrade_same_bssid",
                format!("{} now advertises {:?}, previously {:?}: cloned BSSID with weaker security", mac_str(&bssid), sec, prev_max),
                bssid,
                serde_json::json!({ "bssid": mac_str(&bssid), "now": format!("{sec:?}"), "was": format!("{prev_max:?}"), "ssid": ssid_str(ssid) }),
            ));
        }
        // evil twin: known SSID on a BSSID not in the learned baseline
        if ssid.is_empty() {
            return;
        }
        if learning || trusted.contains(&bssid) {
            if learning || self.baseline.contains_key(ssid) {
                if !self.baseline.contains_key(ssid) && self.baseline.len() >= c.table_cap {
                    return; // stop learning rather than evict
                }
                let b = self.baseline.entry(ssid.to_vec()).or_insert(Baseline { bssids: HashSet::new(), max_sec: sec });
                b.bssids.insert(bssid);
                b.max_sec = b.max_sec.max(sec);
            }
            return;
        }
        let Some(b) = self.baseline.get(ssid) else { return };
        if b.bssids.contains(&bssid) {
            return;
        }
        let weaker = sec < b.max_sec;
        let (max_sec, n_known) = (b.max_sec, b.bssids.len());
        let (sev, kind) = if weaker { (Severity::High, "evil_twin_downgrade") } else { (Severity::Low, "new_bssid_for_known_ssid") };
        if self.ready(kind, bssid, ms, 300_000, c.table_cap) {
            out.push(mk(
                sev,
                kind,
                if weaker {
                    format!("SSID '{}' (baseline {:?}) now also served by unknown {} with {:?}: evil-twin / downgrade", ssid_str(ssid), max_sec, mac_str(&bssid), sec)
                } else {
                    format!("SSID '{}' now also served by unknown {} ({:?}, {n_known} known BSSID(s)): new AP or evil twin", ssid_str(ssid), mac_str(&bssid), sec)
                },
                bssid,
                serde_json::json!({ "bssid": mac_str(&bssid), "ssid": ssid_str(ssid), "security": format!("{sec:?}"), "baseline_security": format!("{max_sec:?}"), "channel": channel }),
            ));
        }
    }

    fn auth(&mut self, c: &WifiConfig, f: &WifiFrame, ms: u64, out: &mut Vec<Alert>) {
        let present = self.auth.contains_key(&f.bssid);
        limit(&mut self.auth, present, c.table_cap);
        let q = self.auth.entry(f.bssid).or_default();
        while q.front().map_or(false, |(t, _)| ms.saturating_sub(*t) > c.auth_window_ms) {
            q.pop_front();
        }
        if q.len() >= 512 {
            q.pop_front();
        }
        q.push_back((ms, f.src));
        let distinct: HashSet<Mac> = q.iter().map(|&(_, s)| s).collect();
        let n = distinct.len();
        if n >= c.auth_sources && self.ready("auth_flood", f.bssid, ms, c.cooldown_ms, c.table_cap) {
            out.push(mk(
                if n >= 3 * c.auth_sources { Severity::High } else { Severity::Medium },
                "auth_flood",
                format!("{n} distinct stations sent authentication requests to {} within {} s: authentication flood", mac_str(&f.bssid), c.auth_window_ms / 1000),
                f.bssid,
                serde_json::json!({ "bssid": mac_str(&f.bssid), "stations": n, "window_s": c.auth_window_ms / 1000 }),
            ));
        }
    }

    fn wep(&mut self, c: &WifiConfig, f: &WifiFrame, ms: u64, iv: [u8; 3], body_hash: u64, out: &mut Vec<Alert>) {
        let present = self.wep.contains_key(&f.bssid);
        let first = !present;
        limit(&mut self.wep, present, c.table_cap);
        let w = self.wep.entry(f.bssid).or_default();
        if w.dup.len() >= 512 {
            w.dup.clear();
        }
        let e = w.dup.entry((body_hash, iv, f.src)).or_insert((0, ms));
        if ms.saturating_sub(e.1) > c.wep_dup_window_ms {
            *e = (0, ms);
        }
        e.0 += 1;
        let dups = e.0;
        if f.dst == BROADCAST {
            w.bcast.push_back(ms);
        }
        while w.bcast.front().map_or(false, |&t| ms.saturating_sub(t) > c.wep_bcast_window_ms) {
            w.bcast.pop_front();
        }
        if w.bcast.len() > 4096 {
            w.bcast.pop_front();
        }
        let rate = w.bcast.len();
        let bssid = f.bssid;
        if first || self.ready("wep_in_use", bssid, ms, 3_600_000, c.table_cap) {
            if first {
                self.last_alert.insert(("wep_in_use", bssid), ms);
            }
            out.push(mk(
                Severity::Low,
                "wep_in_use",
                format!("legacy WEP traffic on {}: aircrack-ng recovers WEP keys from captured IVs in minutes", mac_str(&bssid)),
                bssid,
                serde_json::json!({ "bssid": mac_str(&bssid) }),
            ));
        }
        if dups >= c.wep_dup_min && self.ready("wep_replay", bssid, ms, c.cooldown_ms, c.table_cap) {
            out.push(mk(
                Severity::High,
                "wep_replay",
                format!("identical WEP frame (same IV and ciphertext) seen {dups} times in {} s on {}: ARP-replay style injection (aireplay-ng -3 / -2)", c.wep_dup_window_ms / 1000, mac_str(&bssid)),
                bssid,
                serde_json::json!({ "bssid": mac_str(&bssid), "repeats": dups, "iv": format!("{:02x}{:02x}{:02x}", iv[0], iv[1], iv[2]) }),
            ));
        }
        if rate >= c.wep_bcast_min && self.ready("wep_injection_rate", bssid, ms, c.cooldown_ms, c.table_cap) {
            out.push(mk(
                Severity::High,
                "wep_injection_rate",
                format!("{rate} broadcast WEP data frames in {} s on {}: traffic-injection rate (IV harvesting)", c.wep_bcast_window_ms / 1000, mac_str(&bssid)),
                bssid,
                serde_json::json!({ "bssid": mac_str(&bssid), "frames": rate, "window_s": c.wep_bcast_window_ms / 1000 }),
            ));
        }
    }
}

impl WifiDetector {
    pub fn new() -> Self {
        Self::with_config(WifiConfig::default())
    }

    pub fn with_config(cfg: WifiConfig) -> Self {
        Self { cfg, trusted: Mutex::new(HashSet::new()), st: Mutex::new(State::default()) }
    }

    /// Declare one of your own access points (never reported as a twin / karma AP).
    pub fn trust_bssid(&self, m: Mac) {
        if let Ok(mut t) = self.trusted.lock() {
            t.insert(m);
        }
    }

    pub fn observe(&self, f: &WifiFrame) -> Vec<Alert> {
        let trusted = self.trusted.lock().map(|t| t.clone()).unwrap_or_default();
        match self.st.lock() {
            Ok(mut st) => st.process(&self.cfg, &trusted, f),
            Err(_) => Vec::new(),
        }
    }

    /// Entries across the largest per-radio tables (test / metrics).
    pub fn tracked(&self) -> usize {
        self.st.lock().map(|s| s.deauth.len().max(s.ap.len()).max(s.auth.len()).max(s.wep.len()).max(s.last_alert.len())).unwrap_or(0)
    }
}

impl Default for WifiDetector {
    fn default() -> Self {
        Self::new()
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::wifi::fixtures::*;
    use crate::wifi::parse_80211;
    use std::time::Duration;

    const AP: Mac = [0x02, 0, 0, 0, 0, 0x01];
    const STA: Mac = [0x02, 0, 0, 0, 0, 0x02];
    const T0: u64 = 1_800_000_000_000;

    struct Air {
        d: WifiDetector,
        ms: u64,
        alerts: Vec<Alert>,
    }
    impl Air {
        fn new() -> Self {
            Self { d: WifiDetector::new(), ms: T0, alerts: vec![] }
        }
        fn feed(&mut self, raw: Vec<u8>, rssi: i8) {
            let f = parse_80211(&raw, Duration::from_millis(self.ms), Some(rssi), false).expect("frame parses");
            let a = self.d.observe(&f);
            self.alerts.extend(a);
        }
        fn kinds(&self) -> Vec<String> {
            self.alerts.iter().map(|a| a.extra["kind"].as_str().unwrap_or("").to_string()).collect()
        }
        fn has(&self, k: &str) -> bool {
            self.kinds().iter().any(|x| x == k)
        }
    }
    fn mac(n: u16) -> Mac {
        [0x06, 0x11, (n >> 8) as u8, n as u8, 0x33, 0x44]
    }

    #[test]
    fn bidirectional_deauth_burst_is_high_and_victim_only() {
        let mut a = Air::new();
        for _ in 0..32 {
            a.feed(deauth(STA, AP, AP, 314, 7), -40);
            a.ms += 2;
            a.feed(deauth(AP, STA, AP, 314, 7), -40);
            a.ms += 2;
        }
        let al = a.alerts.iter().find(|x| x.extra["kind"] == "deauth_bidirectional").expect("alert");
        assert_eq!(al.severity, Severity::High);
        assert_eq!(al.src_ip, None);
        assert_eq!(al.dst_ip, Some(pseudo_ip(&AP)));
        assert_eq!(al.extra["victim_only"], true);
        assert_eq!(al.extra["duration_314"], true);
    }

    #[test]
    fn broadcast_flood_and_few_normal_deauths() {
        let mut a = Air::new();
        for _ in 0..40 {
            a.feed(deauth(BROADCAST, AP, AP, 0, 3), -50);
            a.ms += 100;
        }
        assert!(a.has("deauth_broadcast_flood"), "{:?}", a.kinds());
        let mut q = Air::new();
        for _ in 0..4 {
            q.feed(deauth(STA, AP, AP, 0, 8), -50);
            q.ms += 1500;
        }
        assert!(q.alerts.is_empty());
    }

    #[test]
    fn rssi_mismatch_against_ap_beacons() {
        let mut a = Air::new();
        for _ in 0..20 {
            a.feed(beacon_like(8, BROADCAST, AP, b"corp", 6, Security::Wpa2), -40);
            a.ms += 100;
        }
        for _ in 0..30 {
            a.feed(deauth(BROADCAST, AP, AP, 0, 7), -75);
            a.ms += 50;
        }
        let al = a.alerts.iter().find(|x| x.extra["kind"] == "deauth_broadcast_flood").expect("alert");
        assert_eq!(al.extra["rssi_mismatch"], true, "{}", al.extra);
        // same flood at the AP's own signal level is not flagged as mismatched
        let mut b = Air::new();
        for _ in 0..20 {
            b.feed(beacon_like(8, BROADCAST, AP, b"corp", 6, Security::Wpa2), -40);
            b.ms += 100;
        }
        for _ in 0..30 {
            b.feed(deauth(BROADCAST, AP, AP, 0, 7), -41);
            b.ms += 50;
        }
        assert_eq!(b.alerts.iter().find(|x| x.extra["kind"] == "deauth_broadcast_flood").unwrap().extra["rssi_mismatch"], false);
    }

    #[test]
    fn handshake_after_deauth_burst() {
        let mut a = Air::new();
        for _ in 0..30 {
            a.feed(deauth(STA, AP, AP, 314, 7), -40);
            a.ms += 20;
        }
        a.ms += 2000;
        a.feed(eapol_from_ap(AP, STA, 1), -40);
        assert!(a.has("handshake_after_deauth"), "{:?}", a.kinds());
        let mut q = Air::new();
        q.feed(eapol_from_ap(AP, STA, 1), -40);
        assert!(q.alerts.is_empty());
    }

    #[test]
    fn auth_flood_and_fakeauth_template() {
        let mut a = Air::new();
        for i in 0..12 {
            a.feed(auth_req(mac(i), AP), -50);
            a.ms += 100;
        }
        assert!(a.has("auth_flood"));
        let mut b = Air::new();
        b.feed(assoc_req(STA, AP, b"corp", 0x0431, 100), -50);
        assert!(b.has("fakeauth_template"));
        let mut c = Air::new();
        c.feed(assoc_req(STA, AP, b"corp", 0x0421, 10), -50);
        for i in 0..4 {
            c.feed(auth_req(mac(i), AP), -50);
        }
        assert!(c.alerts.is_empty());
    }

    #[test]
    fn karma_multi_ssid_bssid_but_not_distinct_aps() {
        let mut a = Air::new();
        for s in ["default", "linksys", "attwifi", "xfinitywifi", "airport"] {
            a.feed(beacon_like(5, STA, AP, s.as_bytes(), 6, Security::Open), -50);
            a.ms += 500;
        }
        assert!(a.has("multi_ssid_bssid"), "{:?}", a.kinds());
        let mut b = Air::new();
        for (i, s) in ["a", "b", "c", "d", "e"].iter().enumerate() {
            b.feed(beacon_like(8, BROADCAST, mac(i as u16), s.as_bytes(), 6, Security::Wpa2), -50);
        }
        assert!(!b.has("multi_ssid_bssid"));
    }

    #[test]
    fn evil_twin_baseline_trust_and_downgrade() {
        let twin: Mac = [0x0a, 1, 2, 3, 4, 5];
        let mut a = Air::new();
        for _ in 0..5 {
            a.feed(beacon_like(8, BROADCAST, AP, b"corp", 6, Security::Wpa2), -40);
            a.ms += 100;
        }
        // during learning nothing is reported even for a second BSSID
        a.feed(beacon_like(8, BROADCAST, twin, b"corp", 6, Security::Open), -40);
        assert!(a.alerts.is_empty());
        a.ms += 400_000; // learning over
        a.feed(beacon_like(8, BROADCAST, AP, b"corp", 6, Security::Wpa2), -40);
        let other: Mac = [0x0a, 9, 9, 9, 9, 9];
        a.feed(beacon_like(8, BROADCAST, other, b"corp", 6, Security::Open), -40);
        assert!(a.has("evil_twin_downgrade"), "{:?}", a.kinds());
        a.feed(beacon_like(8, BROADCAST, other, b"corp", 6, Security::Open), -40);
        assert_eq!(a.kinds().iter().filter(|k| *k == "evil_twin_downgrade").count(), 1);

        // same-strength new BSSID: Low only; trusted BSSID: silent
        let mut b = Air::new();
        b.feed(beacon_like(8, BROADCAST, AP, b"corp", 6, Security::Wpa2), -40);
        b.ms += 400_000;
        let ap2: Mac = [0x0a, 7, 7, 7, 7, 7];
        b.d.trust_bssid(ap2);
        b.feed(beacon_like(8, BROADCAST, ap2, b"corp", 6, Security::Wpa2), -40);
        assert!(b.alerts.is_empty());
        b.feed(beacon_like(8, BROADCAST, twin, b"corp", 6, Security::Wpa2), -40);
        assert_eq!(b.alerts.len(), 1);
        assert_eq!(b.alerts[0].severity, Severity::Low);
    }

    #[test]
    fn cloned_bssid_with_weaker_security() {
        let mut a = Air::new();
        a.feed(beacon_like(8, BROADCAST, AP, b"corp", 6, Security::Wpa2), -40);
        a.ms += 1000;
        a.feed(beacon_like(8, BROADCAST, AP, b"corp", 6, Security::Open), -40);
        assert!(a.has("security_downgrade_same_bssid"), "{:?}", a.kinds());
    }

    #[test]
    fn beacon_flood() {
        let mut a = Air::new();
        for i in 0..40 {
            a.feed(beacon_like(8, BROADCAST, mac(i), format!("fake{i}").as_bytes(), 6, Security::Open), -50);
            a.ms += 100;
        }
        assert!(a.has("beacon_flood"));
    }

    #[test]
    fn wep_replay_rate_and_hygiene() {
        let mut a = Air::new();
        for _ in 0..30 {
            a.feed(data_to_ap(STA, AP, BROADCAST, Some([9, 9, 9]), &[7u8; 36]), -50);
            a.ms += 10;
        }
        assert!(a.has("wep_replay") && a.has("wep_in_use"), "{:?}", a.kinds());
        let mut b = Air::new();
        for i in 0..150u32 {
            b.feed(data_to_ap(STA, AP, BROADCAST, Some([i as u8, (i >> 8) as u8, 1]), &[i as u8; 36]), -50);
            b.ms += 5;
        }
        assert!(b.has("wep_injection_rate") && !b.has("wep_replay"), "{:?}", b.kinds());
        // ordinary WEP clients: unique IVs, unicast, modest rate -> only the hygiene note
        let mut c = Air::new();
        for i in 0..60u32 {
            c.feed(data_to_ap(STA, AP, mac(7), Some([i as u8, 0, 2]), &[i as u8; 40]), -50);
            c.ms += 200;
        }
        assert_eq!(c.kinds(), vec!["wep_in_use"]);
        // WPA2-style protected frames (ExtIV set) never count as WEP
        let mut d = Air::new();
        let mut raw = data_to_ap(STA, AP, BROADCAST, Some([1, 2, 3]), &[1u8; 30]);
        raw[27] = 0x20;
        for _ in 0..50 {
            d.feed(raw.clone(), -50);
        }
        assert!(d.alerts.is_empty());
    }

    #[test]
    fn state_is_bounded() {
        let mut a = Air::new();
        a.d = WifiDetector::with_config(WifiConfig { table_cap: 300, ..Default::default() });
        for i in 0..20_000u16 {
            a.feed(deauth(STA, mac(i), mac(i), 0, 7), -50);
            a.feed(auth_req(mac(i), mac(i.wrapping_add(1))), -50);
            a.feed(beacon_like(8, BROADCAST, mac(i), b"x", 1, Security::Open), -50);
            a.ms += 1;
        }
        assert!(a.d.tracked() <= 300, "tracked={}", a.d.tracked());
    }
}
