//! Identity-aware detection lanes and the correlator that fuses them.
//!
//! Lanes mirror the NSM/SIEM design: each emits a [`LaneEvent`]; the [`Correlator`] only produces a
//! [`Verdict`] when two independent lanes agree on one entity, or when a honey lane fires.
use iam_core::*;
use iam_graph::IamGraph;
use std::collections::{HashMap, HashSet};

#[derive(Clone, Debug)]
pub struct LaneCfg {
    /// Robust z-score a fan-out must exceed.
    pub fanout_z: f64,
    /// ...and distinct targets in the window.
    pub min_distinct: f64,
    pub spray_min_targets: f64,
    /// Absolute fan-in that is flagged even when the peer population is too uniform for a robust z (MAD = 0).
    pub spray_abs: f64,
    /// Behaviour lane: event-count multiple of the identity's own history.
    pub rate_mult: f64,
    pub rate_floor: u32,
}

impl Default for LaneCfg {
    fn default() -> Self {
        Self { fanout_z: 4.0, min_distinct: 8.0, spray_min_targets: 5.0, spray_abs: 10.0, rate_mult: 4.0, rate_floor: 12 }
    }
}

#[derive(Default)]
pub struct Lanes {
    pub cfg: LaneCfg,
    pub learning: bool,
    pub ioc: HashSet<String>,
    flagged_addrs: HashSet<String>,
    remotes: HashMap<String, HashSet<String>>,
    secrets: HashMap<String, HashSet<String>>,
    hist_fanout: HashMap<String, f64>,
    hist_rate: HashMap<String, u32>,
    cur_rate: HashMap<String, u32>,
    base_exposure: HashMap<String, Option<f64>>,
}

fn ev(entity: EntityRef, lane: Lane, sev: Sev, confidence: f64, detail: String, at: u64) -> LaneEvent {
    LaneEvent { entity, lane, sev, confidence: confidence.clamp(0.0, 1.0), detail, at }
}

impl Lanes {
    pub fn new(cfg: LaneCfg) -> Self {
        Self { cfg, learning: true, ..Default::default() }
    }

    /// Feed a benign-period event into the baselines.
    pub fn learn_event(&mut self, e: &AuthEvent) {
        if e.identity.is_empty() {
            return;
        }
        let id = EntityRef::identity(&e.identity).key();
        match &e.kind {
            EventKind::LoginOk | EventKind::TokenMint => {
                self.remotes.entry(id.clone()).or_default().insert(e.src_addr.clone());
            }
            EventKind::SecretRead => {
                if let Some(r) = &e.resource {
                    self.secrets.entry(id.clone()).or_default().insert(r.clone());
                }
            }
            _ => {}
        }
        if matches!(e.kind, EventKind::Access { .. } | EventKind::SecretRead) {
            *self.cur_rate.entry(id).or_default() += 1;
        }
    }

    /// Close one baseline window: roll per-identity rate history.
    pub fn roll_learning_window(&mut self) {
        for (k, n) in self.cur_rate.drain() {
            let h = self.hist_rate.entry(k).or_default();
            *h = (*h).max(n);
        }
    }

    pub fn end_learning(&mut self, g: &IamGraph) {
        self.roll_learning_window();
        self.base_exposure = g.identities().into_iter().map(|k| (k.clone(), g.exposure(&k, None))).collect();
        self.learning = false;
    }

    pub fn flag_addr(&mut self, a: &str) {
        self.flagged_addrs.insert(a.to_string());
    }

    /// Event-level lanes. The caller has already applied graph-changing events (e.g. `GrantAdd`).
    pub fn on_event(&mut self, g: &IamGraph, e: &AuthEvent) -> Vec<LaneEvent> {
        let mut out = vec![];
        let at = e.ts;
        let ident = (!e.identity.is_empty()).then(|| EntityRef::identity(&e.identity));
        if let Some(id) = &ident {
            let key = id.key();
            // -- honey: decoy identity, decoy resource, or an explicit honey touch
            let honey_res = e.resource.as_ref().map(|r| g.is_honey(&EntityRef::resource(r).key())).unwrap_or(false);
            if matches!(e.kind, EventKind::HoneyTouch) || g.is_honey(&key) || honey_res {
                out.push(ev(id.clone(), Lane::Honey, Sev::Critical, 1.0, format!("decoy touched ({})", e.resource.clone().unwrap_or_else(|| key.clone())), at));
            }
            // -- intel: address already flagged by the spray detector or listed as IOC
            if self.ioc.contains(&e.src_addr) || (self.flagged_addrs.contains(&e.src_addr) && matches!(e.kind, EventKind::LoginOk | EventKind::TokenMint)) {
                out.push(ev(id.clone(), Lane::Intel, Sev::High, 0.85, format!("source {} is flagged/IOC", e.src_addr), at));
            }
            // -- secrets
            match &e.kind {
                EventKind::SecretRead => {
                    if let Some(r) = &e.resource {
                        let known = self.secrets.get(&key);
                        if known.map(|s| !s.is_empty() && !s.contains(r)).unwrap_or(false) {
                            out.push(ev(id.clone(), Lane::Secrets, Sev::Medium, 0.5, format!("first read of secret {r}"), at));
                        }
                    }
                }
                EventKind::LoginOk | EventKind::TokenMint => {
                    let known = self.remotes.get(&key);
                    if known.map(|s| !s.is_empty() && !s.contains(&e.src_addr)).unwrap_or(false) {
                        out.push(ev(id.clone(), Lane::Secrets, Sev::Medium, 0.5, format!("credential used from new remote {}", e.src_addr), at));
                    }
                }
                _ => {}
            }
            // -- posture
            if let EventKind::PostureDrop { score } = &e.kind {
                let privileged = g.meta(&key).and_then(|m| m.tier).map(|t| t <= Tier::T1).unwrap_or(false);
                if *score < 0.4 && privileged {
                    out.push(ev(id.clone(), Lane::Posture, Sev::Medium, 0.5, format!("device posture {score:.2} on privileged identity"), at));
                }
            }
            // -- path: privilege change compared with the learned baseline
            if let EventKind::GrantAdd { group } = &e.kind {
                let base = self.base_exposure.get(&key).copied().flatten();
                let now = g.exposure(&key, None);
                let tier2 = g.meta(&key).and_then(|m| m.tier) == Some(Tier::T2);
                match (base, now) {
                    (None, Some(c)) => out.push(ev(id.clone(), Lane::Path, Sev::High, if tier2 { 0.8 } else { 0.6 }, format!("grant to {group} opened a path to a crown jewel (cost {c:.1})"), at)),
                    (Some(b), Some(c)) if c < 0.7 * b => out.push(ev(id.clone(), Lane::Path, Sev::Medium, 0.55, format!("grant to {group} cut crown-jewel path cost {b:.1} -> {c:.1}"), at)),
                    _ => {}
                }
            }
            if !self.learning && matches!(e.kind, EventKind::Access { .. } | EventKind::SecretRead) {
                *self.cur_rate.entry(key).or_default() += 1;
            }
        }
        // -- network verdicts: resolve address -> device -> identities holding a session then
        if let EventKind::NsmVerdict { severity, label } = &e.kind {
            let devices = g.resolve_ip(&e.src_addr, e.ts);
            let mut who: Vec<String> = devices.iter().flat_map(|d| g.sessions_on(d, e.ts)).collect();
            who.sort();
            who.dedup();
            let sev = if *severity >= 0.8 { Sev::High } else { Sev::Medium };
            if who.is_empty() {
                out.push(ev(EntityRef::address(&e.src_addr), Lane::Network, sev, severity * 0.8, format!("network verdict {label}, no identity bound"), at));
            }
            for w in who {
                if let Some(id) = EntityRef::parse(&w) {
                    out.push(ev(id, Lane::Network, sev, severity * 0.8, format!("network verdict {label} on a device holding their session"), at));
                }
            }
        }
        out
    }

    /// Window-level lanes: graph-shape fan-out/fan-in (NexGraph `cyber.fanout`) and behaviour rate.
    pub fn evaluate_window(&mut self, g: &IamGraph, window: u64, now: u64) -> Vec<LaneEvent> {
        let mut out = vec![];
        if self.learning {
            // baseline period: absorb, never alert
            for f in g.fanout(&IamGraph::window_label("TOUCH", window)) {
                let h = self.hist_fanout.entry(f.key).or_default();
                *h = h.max(f.distinct);
            }
            self.roll_learning_window();
            return out;
        }
        let mut flagged_ids: HashSet<String> = HashSet::new();
        for f in g.fanout(&IamGraph::window_label("TOUCH", window)) {
            if f.distinct >= self.cfg.min_distinct && f.robust_z >= self.cfg.fanout_z {
                let hist = self.hist_fanout.get(&f.key).copied().unwrap_or(0.0);
                if f.distinct > 2.0 * hist {
                    if let Some(id) = EntityRef::parse(&f.key) {
                        let sev = if f.robust_z >= 8.0 { Sev::High } else { Sev::Medium };
                        out.push(ev(id, Lane::GraphShape, sev, (0.4 + 0.05 * f.robust_z).min(0.9), format!("fan-out {:.0} distinct resources (robust z {:.1}, own history max {:.0})", f.distinct, f.robust_z, hist), now));
                        flagged_ids.insert(f.key.clone());
                    }
                }
            }
            if !flagged_ids.contains(&f.key) {
                let h = self.hist_fanout.entry(f.key.clone()).or_default();
                *h = h.max(f.distinct);
            }
        }
        for f in g.fanout(&IamGraph::window_label("AUTHFAIL", window)) {
            if f.distinct >= self.cfg.spray_min_targets && (f.robust_z >= 3.0 || f.distinct >= self.cfg.spray_abs) {
                if let Some(a) = EntityRef::parse(&f.key) {
                    self.flagged_addrs.insert(a.name.clone());
                    out.push(ev(a, Lane::GraphShape, Sev::High, 0.8, format!("credential fan-in: {:.0} identities failed from one source", f.distinct), now));
                }
            }
        }
        let rates: Vec<(String, u32)> = self.cur_rate.drain().collect();
        for (k, n) in rates {
            let hist = self.hist_rate.get(&k).copied().unwrap_or(0);
            if n >= self.cfg.rate_floor && f64::from(n) > self.cfg.rate_mult * f64::from(hist.max(1)) {
                if let Some(id) = EntityRef::parse(&k) {
                    out.push(ev(id, Lane::Behavior, Sev::Medium, 0.5, format!("{n} operations in window vs own history max {hist}"), now));
                    flagged_ids.insert(k.clone());
                }
            }
            if !flagged_ids.contains(&k) {
                let h = self.hist_rate.entry(k).or_default();
                *h = (*h).max(n);
            }
        }
        out
    }
}

/// Fuses lane events per entity. Emits a verdict only on corroboration (>= 2 distinct lanes) or a honey touch.
pub struct Correlator {
    window: u64,
    per: HashMap<EntityRef, Vec<LaneEvent>>,
    emitted: HashMap<EntityRef, (usize, Sev)>,
    seq: u64,
}

impl Correlator {
    pub fn new(window_secs: u64) -> Self {
        Self { window: window_secs, per: HashMap::new(), emitted: HashMap::new(), seq: 0 }
    }

    pub fn risk_score(&self, e: &EntityRef) -> f64 {
        let Some(v) = self.per.get(e) else { return 0.0 };
        let mut best: HashMap<Lane, f64> = HashMap::new();
        for x in v {
            let b = best.entry(x.lane).or_insert(0.0);
            *b = b.max(x.confidence);
        }
        1.0 - best.values().fold(1.0, |a, c| a * (1.0 - c))
    }

    pub fn push(&mut self, ev: LaneEvent) -> Option<Verdict> {
        let now = ev.at;
        let ent = ev.entity.clone();
        let list = self.per.entry(ent.clone()).or_default();
        list.retain(|x| now.saturating_sub(x.at) <= self.window);
        list.push(ev);
        let mut lanes: Vec<Lane> = list.iter().map(|x| x.lane).collect();
        lanes.sort();
        lanes.dedup();
        let honey = lanes.contains(&Lane::Honey);
        if lanes.len() < 2 && !honey {
            return None;
        }
        let evidence = list.clone();
        let mut sev = evidence.iter().map(|x| x.sev).max().unwrap();
        if lanes.len() >= 3 && sev < Sev::Critical {
            sev = Sev::from_idx(sev.idx() + 1);
        }
        if honey {
            sev = Sev::Critical;
        }
        if let Some((n, s)) = self.emitted.get(&ent) {
            if *n >= lanes.len() && *s >= sev {
                return None;
            }
        }
        self.emitted.insert(ent.clone(), (lanes.len(), sev));
        let confidence = if honey { 1.0 } else { self.risk_score(&ent) };
        self.seq += 1;
        Some(Verdict { id: format!("v{:05}", self.seq), entity: ent, sev, confidence, lanes, evidence, honey, at: now })
    }

    /// Forget an entity's evidence (after a human dismissed it).
    pub fn clear(&mut self, e: &EntityRef) {
        self.per.remove(e);
        self.emitted.remove(e);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn g() -> IamGraph {
        let mut g = IamGraph::new();
        for i in 0..15 {
            g.add_identity(&format!("u{i}"), IdKind::Human, Tier::T2, false, false).unwrap();
        }
        for i in 0..30 {
            g.add_resource(&format!("r{i}"), 0.3, false, false).unwrap();
        }
        g.add_identity("svc", IdKind::Workload, Tier::T2, false, false).unwrap();
        g.add_resource("decoy", 0.9, false, true).unwrap();
        g
    }

    fn e(ts: u64, id: &str, kind: EventKind, res: Option<&str>, addr: &str) -> AuthEvent {
        AuthEvent { ts, identity: id.into(), src_addr: addr.into(), device: None, resource: res.map(String::from), kind }
    }

    #[test]
    fn one_lane_never_yields_a_verdict_but_two_do() {
        let mut c = Correlator::new(600);
        let id = EntityRef::identity("u1");
        let mk = |lane, at| LaneEvent { entity: id.clone(), lane, sev: Sev::Medium, confidence: 0.5, detail: String::new(), at };
        assert!(c.push(mk(Lane::Secrets, 10)).is_none());
        assert!(c.push(mk(Lane::Secrets, 11)).is_none(), "same lane twice is not corroboration");
        let v = c.push(mk(Lane::GraphShape, 12)).expect("two lanes");
        assert_eq!(v.lanes.len(), 2);
        assert!(c.push(mk(Lane::GraphShape, 13)).is_none(), "no re-emit without new information");
        assert!(c.push(mk(Lane::Secrets, 2_000)).is_none(), "old evidence expired");
    }

    #[test]
    fn honey_touch_is_critical_on_its_own() {
        let g = g();
        let mut l = Lanes::new(LaneCfg::default());
        l.end_learning(&g);
        let ev = l.on_event(&g, &e(5, "u3", EventKind::SecretRead, Some("decoy"), "10.0.0.3"));
        assert!(ev.iter().any(|x| x.lane == Lane::Honey && x.sev == Sev::Critical));
        let mut c = Correlator::new(600);
        let v = ev.into_iter().filter_map(|x| c.push(x)).next().unwrap();
        assert!(v.honey && v.sev == Sev::Critical && v.confidence == 1.0);
    }

    #[test]
    fn new_remote_alone_is_only_a_weak_single_lane_signal() {
        let g = g();
        let mut l = Lanes::new(LaneCfg::default());
        l.learn_event(&e(1, "u2", EventKind::LoginOk, None, "10.0.0.2"));
        l.end_learning(&g);
        let ev = l.on_event(&g, &e(9, "u2", EventKind::LoginOk, None, "203.0.113.9"));
        assert_eq!(ev.len(), 1);
        let mut c = Correlator::new(600);
        assert!(ev.into_iter().all(|x| c.push(x).is_none()));
    }

    #[test]
    fn window_fanout_flags_new_enumerator_but_not_established_crawler() {
        let mut g = g();
        let mut l = Lanes::new(LaneCfg::default());
        // baseline: `svc` is a nightly crawler touching 25 resources every window
        for w in 0..3u64 {
            for i in 0..15 {
                for r in 0..2 {
                    g.record_touch(&format!("id:u{i}"), &format!("res:r{}", (i + r) % 30), w, w).unwrap();
                }
            }
            for r in 0..25 {
                g.record_touch("id:svc", &format!("res:r{r}"), w, w).unwrap();
            }
            let _ = l.evaluate_window(&g, w, w);
        }
        l.end_learning(&g);
        // window 3: svc behaves as usual, u7 suddenly enumerates
        for i in 0..15 {
            g.record_touch(&format!("id:u{i}"), &format!("res:r{i}"), 3, 3).unwrap();
        }
        for r in 0..25 {
            g.record_touch("id:svc", &format!("res:r{r}"), 3, 3).unwrap();
        }
        for r in 0..28 {
            g.record_touch("id:u7", &format!("res:r{r}"), 3, 3).unwrap();
        }
        let out = l.evaluate_window(&g, 3, 3);
        assert!(out.iter().any(|x| x.entity.name == "u7" && x.lane == Lane::GraphShape), "{out:?}");
        assert!(!out.iter().any(|x| x.entity.name == "svc"), "the established crawler must not be flagged");
    }

    #[test]
    fn spray_flags_the_source_and_later_success_is_intel() {
        let mut g = g();
        let mut l = Lanes::new(LaneCfg::default());
        l.end_learning(&g);
        for i in 0..10 {
            g.record_authfail("198.51.100.7", &format!("id:u{i}"), 4, 5).unwrap();
        }
        for i in 0..8 {
            g.record_authfail(&format!("10.0.1.{i}"), &format!("id:u{i}"), 4, 5).unwrap();
            g.record_authfail(&format!("10.0.1.{i}"), &format!("id:u{}", i + 1), 4, 5).unwrap();
        }
        let out = l.evaluate_window(&g, 5, 4);
        assert!(out.iter().any(|x| x.entity.kind == EntityKind::Address && x.entity.name == "198.51.100.7"), "{out:?}");
        let ev2 = l.on_event(&g, &e(6, "u4", EventKind::LoginOk, None, "198.51.100.7"));
        assert!(ev2.iter().any(|x| x.lane == Lane::Intel));
    }
}
