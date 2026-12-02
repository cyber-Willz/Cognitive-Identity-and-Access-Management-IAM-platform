//! The Security Brain: ingestion -> lanes -> correlation -> cognition -> risk/RL decision -> shield ->
//! review gate -> enforcement -> learning.
use anyhow::{anyhow, Result};
use iam_cognition::Cognition;
use iam_core::*;
use iam_enforce::Gateway;
use iam_graph::IamGraph;
use iam_lanes::{Correlator, LaneCfg, Lanes};
use review_queue::prelude::{now, ContainmentAction, ContainmentDecision, FlowPrediction, IngestOutcome, ReviewQueue, SlaPolicy, TriggerConfig, Verdict as RqVerdict};
use rl_decision::state::idx;
use rl_decision::{Action, Mode, RlConfig, RlDecisionLayer, StateFeatures, STATE_DIM};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

pub mod demo;

#[derive(Clone, Debug)]
pub struct BrainCfg {
    pub window_secs: u64,
    pub corr_window_secs: u64,
    /// Max autonomous suspensions per `breaker_window_secs` (blast-radius circuit breaker).
    pub breaker_cap: usize,
    pub breaker_window_secs: u64,
    /// Risk above which an *uncorroborated* identity gets a reversible step-up.
    pub stepup_risk: f64,
    pub pretrain_episodes: usize,
    pub seed: u64,
}

impl Default for BrainCfg {
    fn default() -> Self {
        Self { window_secs: 3_600, corr_window_secs: 6 * 3_600, breaker_cap: 3, breaker_window_secs: 3_600, stepup_risk: 0.45, pretrain_episodes: 300, seed: 7 }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct DecisionRecord {
    pub id: String,
    pub ts: u64,
    pub entity: String,
    pub trigger: String,
    pub severity: String,
    pub lanes: Vec<String>,
    pub evidence: Vec<String>,
    pub p_malicious: f64,
    pub uncertainty: f64,
    pub rl_action: String,
    pub iam_action: String,
    pub mode: String,
    /// Shadow | Applied | AwaitingReview | Dismissed | Escalated | Graduated | AddressBlocked
    pub status: String,
    pub honey: bool,
    pub protected: bool,
    pub shield: Vec<String>,
    pub exposure: f64,
    pub at_risk_next: Vec<(String, f64)>,
    pub explanation: String,
    pub cognition_note: Option<String>,
    pub reviewed_by: Option<String>,
    pub label: Option<bool>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct BrainStats {
    pub decisions: usize,
    pub applied: usize,
    pub awaiting_review: usize,
    pub shadow: usize,
    pub labels: usize,
    pub labelled_malicious: usize,
    pub verdicts: usize,
    pub blocked_addresses: usize,
}

struct Act<F: Fn(&str) -> std::result::Result<(), String>>(F);
impl<F: Fn(&str) -> std::result::Result<(), String>> ContainmentAction for Act<F> {
    fn execute(&self, flow_id: &str) -> std::result::Result<(), Box<dyn std::error::Error>> {
        (self.0)(flow_id).map_err(|e| e.into())
    }
}

pub struct Brain {
    pub graph: IamGraph,
    pub lanes: Lanes,
    corr: Correlator,
    cog: Cognition,
    pub rl: RlDecisionLayer,
    queue: ReviewQueue,
    pub gw: Arc<Gateway>,
    pub cfg: BrainCfg,
    pub decisions: Vec<DecisionRecord>,
    pending_action: HashMap<String, IamAction>,
    confirmed: HashMap<String, u32>,
    dismissed: HashMap<String, u32>,
    confirmed_lanes: Vec<HashSet<Lane>>,
    suspend_log: Vec<u64>,
    pub blocked_addrs: HashMap<String, u64>,
    window: u64,
    pub now: u64,
    seq: u64,
    nverdicts: usize,
}

fn lane_conf(v: &Verdict, lane: Lane) -> f64 {
    v.evidence.iter().filter(|e| e.lane == lane).map(|e| e.confidence).fold(0.0, f64::max)
}

fn squash(n: u32) -> f64 {
    f64::from(n) / (f64::from(n) + 2.0)
}

fn map_action(a: Action) -> IamAction {
    match a {
        Action::Escalate => IamAction::Escalate,
        Action::BanShort => IamAction::SuspendShort,
        Action::BanStandard => IamAction::SuspendStandard,
        Action::BanExtended => IamAction::SuspendExtended,
    }
}

impl Brain {
    pub fn new(cfg: BrainCfg) -> Result<Brain> {
        let rl = RlDecisionLayer::new(RlConfig::default());
        rl.pretrain_in_sandbox(cfg.pretrain_episodes, cfg.seed);
        rl.set_mode(Mode::Shadow);
        Ok(Brain {
            graph: IamGraph::new(),
            lanes: Lanes::new(LaneCfg::default()),
            corr: Correlator::new(cfg.corr_window_secs),
            cog: Cognition::default(),
            rl,
            queue: ReviewQueue::new(TriggerConfig::default(), SlaPolicy::FailSafe).map_err(|e| anyhow!("{e}"))?,
            gw: Arc::new(Gateway::new().map_err(|e| anyhow!("{e}"))?),
            cfg,
            decisions: vec![],
            pending_action: HashMap::new(),
            confirmed: HashMap::new(),
            dismissed: HashMap::new(),
            confirmed_lanes: vec![],
            suspend_log: vec![],
            blocked_addrs: HashMap::new(),
            window: 0,
            now: 0,
            seq: 0,
            nverdicts: 0,
        })
    }

    pub fn mode(&self) -> Mode {
        self.rl.mode()
    }
    pub fn set_mode(&self, m: Mode) {
        self.rl.set_mode(m)
    }

    pub fn end_learning(&mut self) {
        self.lanes.end_learning(&self.graph);
    }

    // ------------------------------------------------------------------ ingestion

    /// Ingest one normalised event. Returns indices of decisions it produced.
    pub fn ingest(&mut self, e: AuthEvent) -> Vec<usize> {
        let before = self.decisions.len();
        self.now = self.now.max(e.ts);
        let w = e.ts / self.cfg.window_secs;
        while self.window < w {
            let closing = self.window;
            self.close_window(closing);
            self.window += 1;
        }
        let ik = (!e.identity.is_empty()).then(|| EntityRef::identity(&e.identity).key());
        if let Some(ik) = &ik {
            if !self.graph.has(ik) {
                return vec![];
            }
            match &e.kind {
                EventKind::Access { .. } | EventKind::SecretRead | EventKind::HoneyTouch => {
                    if let Some(r) = &e.resource {
                        let rk = EntityRef::resource(r).key();
                        if self.graph.has(&rk) {
                            let _ = self.graph.record_touch(ik, &rk, e.ts, w);
                        }
                    }
                }
                EventKind::LoginFail => {
                    let _ = self.graph.record_authfail(&e.src_addr, ik, e.ts, w);
                }
                EventKind::GrantAdd { group } => {
                    let gk = format!("grp:{group}");
                    if self.graph.has(&gk) {
                        let _ = self.graph.add_member(&gk, ik);
                    }
                }
                _ => {}
            }
        }
        if self.lanes.learning {
            self.lanes.learn_event(&e);
            return vec![];
        }
        for ev in self.lanes.on_event(&self.graph, &e) {
            self.observe(ev);
        }
        (before..self.decisions.len()).collect()
    }

    /// Close an analysis window (called automatically as event time advances; callable explicitly).
    pub fn close_window(&mut self, w: u64) {
        let at = (w + 1) * self.cfg.window_secs;
        for ev in self.lanes.evaluate_window(&self.graph, w, at) {
            self.observe(ev);
        }
    }

    pub fn flush(&mut self) {
        let w = self.window;
        self.close_window(w);
        self.window += 1;
    }

    fn observe(&mut self, ev: LaneEvent) {
        self.now = self.now.max(ev.at);
        // spray source: block the address (internal, leased addresses are never auto-blocked)
        if ev.entity.kind == EntityKind::Address {
            if ev.lane == Lane::GraphShape && self.graph.resolve_ip(&ev.entity.name, ev.at).is_empty() && !self.blocked_addrs.contains_key(&ev.entity.name) {
                self.blocked_addrs.insert(ev.entity.name.clone(), ev.at + 7_200);
                let rec = self.base_record(&ev.entity, "lane:spray", Sev::High, vec![Lane::GraphShape], &[ev.clone()], false, false);
                self.push(DecisionRecord { iam_action: "BlockAddress".into(), status: "AddressBlocked".into(), explanation: ev.detail.clone(), ..rec });
            }
            return;
        }
        let ent = ev.entity.clone();
        match self.corr.push(ev) {
            Some(v) => {
                self.nverdicts += 1;
                self.handle_verdict(v);
            }
            None => {
                let risk = self.corr.risk_score(&ent);
                let key = ent.key();
                let human = self.graph.meta(&key).and_then(|m| m.idkind) == Some(IdKind::Human);
                // step-up is an interactive challenge: it only makes sense for humans (workloads rely on corroboration)
                if human && risk >= self.cfg.stepup_risk && !self.graph.is_honey(&key) && self.mode() != Mode::Shadow && self.gw.posture(&ent.name, self.now).level == Level::Normal {
                    let id = self.next_id();
                    let _ = self.gw.apply(IamAction::StepUp, &ent.name, self.now, &id, &format!("uncorroborated risk {risk:.2}: reversible step-up"));
                    let rec = self.base_record(&ent, "risk-threshold", Sev::Low, vec![], &[], false, self.graph.is_protected(&key));
                    self.push(DecisionRecord { id, iam_action: "StepUp".into(), status: "Graduated".into(), p_malicious: risk, explanation: format!("single-lane risk {risk:.2} crossed {:.2}; reversible step-up only", self.cfg.stepup_risk), ..rec });
                }
            }
        }
    }

    // ------------------------------------------------------------------ decision

    fn next_id(&mut self) -> String {
        self.seq += 1;
        format!("d{:05}", self.seq)
    }

    #[allow(clippy::too_many_arguments)]
    fn base_record(&mut self, ent: &EntityRef, trigger: &str, sev: Sev, lanes: Vec<Lane>, ev: &[LaneEvent], honey: bool, protected: bool) -> DecisionRecord {
        DecisionRecord {
            id: self.next_id(),
            ts: self.now,
            entity: ent.key(),
            trigger: trigger.into(),
            severity: format!("{sev:?}"),
            lanes: lanes.iter().map(|l| format!("{l:?}")).collect(),
            evidence: ev.iter().map(|e| format!("{:?}: {}", e.lane, e.detail)).collect(),
            p_malicious: 0.0,
            uncertainty: 0.0,
            rl_action: "-".into(),
            iam_action: "-".into(),
            mode: format!("{:?}", self.mode()),
            status: "Shadow".into(),
            honey,
            protected,
            shield: vec![],
            exposure: 0.0,
            at_risk_next: vec![],
            explanation: String::new(),
            cognition_note: None,
            reviewed_by: None,
            label: None,
        }
    }

    fn push(&mut self, r: DecisionRecord) -> usize {
        self.decisions.push(r);
        self.decisions.len() - 1
    }

    fn state_vector(&self, v: &Verdict, exposure: f64, protected: bool) -> StateFeatures {
        let mut x = [0.0; STATE_DIM];
        x[idx::SEVERITY] = f64::from(v.sev.idx()) / 3.0;
        x[idx::CONFIDENCE] = v.confidence;
        x[idx::LANES] = (v.lanes.len() as f64 / 6.0).min(1.0);
        x[idx::HONEYTOKEN] = if v.honey { 1.0 } else { 0.0 };
        x[idx::HYPERGRAPH] = lane_conf(v, Lane::GraphShape);
        x[idx::RAMANUJAN] = lane_conf(v, Lane::Path);
        x[idx::CONNECTOME] = exposure;
        x[idx::NSM] = lane_conf(v, Lane::Network).max(lane_conf(v, Lane::Intel));
        x[idx::SPECTRAL] = lane_conf(v, Lane::Secrets).max(lane_conf(v, Lane::Behavior)).max(lane_conf(v, Lane::Posture));
        let k = v.entity.key();
        x[idx::REPEAT_CONFIRMED] = squash(*self.confirmed.get(&k).unwrap_or(&0));
        x[idx::REPEAT_DISMISSED] = squash(*self.dismissed.get(&k).unwrap_or(&0));
        x[idx::PROTECTED] = if protected { 1.0 } else { 0.0 };
        let cur: HashSet<Lane> = v.lanes.iter().copied().collect();
        x[idx::KNOWN_INCIDENT] = self.confirmed_lanes.iter().map(|s| s.intersection(&cur).count() as f64 / s.union(&cur).count().max(1) as f64).fold(0.0, f64::max);
        StateFeatures::from_parts(x, v.sev.idx(), v.lanes.len().min(255) as u8)
    }

    fn breaker_tripped(&mut self) -> bool {
        let w = self.cfg.breaker_window_secs;
        let now = self.now;
        self.suspend_log.retain(|t| now.saturating_sub(*t) < w);
        self.suspend_log.len() >= self.cfg.breaker_cap
    }

    fn handle_verdict(&mut self, v: Verdict) -> usize {
        let key = v.entity.key();
        let protected = self.graph.is_protected(&key);
        let cog = self.cog.analyze(&self.graph, &v);
        let state = self.state_vector(&v, cog.exposure, protected);
        let host = v.entity.key_ip();
        let d = self.rl.decide_state(host, state);
        let mut action = map_action(d.action);
        let mut shield: Vec<String> = d.shield_reasons.iter().map(|s| s.to_string()).collect();
        let mut rec = self.base_record(&v.entity, "verdict", v.sev, v.lanes.clone(), &v.evidence, v.honey, protected);
        rec.id = format!("d{:05}", self.seq);
        rec.p_malicious = d.p_malicious;
        rec.uncertainty = d.uncertainty;
        rec.rl_action = format!("{:?}", d.action);
        rec.exposure = cog.exposure;
        rec.at_risk_next = cog.candidates.iter().map(|c| (c.entity.clone(), c.salience)).collect();
        rec.cognition_note = cog.error.clone();
        // ---- brain-level shield (applied after the RL shield; can only reduce autonomy)
        if protected && action != IamAction::Escalate {
            shield.push("protected identity: human decision only".into());
            action = IamAction::Escalate;
        }
        if action.is_suspend() && self.breaker_tripped() {
            if v.honey && !protected {
                shield.push("circuit breaker tripped: honey touch downgraded to reversible RevokeSession".into());
                action = IamAction::RevokeSession;
            } else {
                shield.push("circuit breaker tripped: autonomous suspensions capped, escalating".into());
                action = IamAction::Escalate;
            }
        }
        rec.iam_action = action.name().into();
        rec.shield = shield;
        rec.explanation = format!(
            "{} corroborated by {} lane(s) [{}]; P(malicious)={:.2}, uncertainty={:.2}; proposed {}. Cognition: {}",
            v.entity.key(),
            v.lanes.len(),
            rec.lanes.join(", "),
            d.p_malicious,
            d.uncertainty,
            action.name(),
            if cog.explanation.is_empty() { "n/a".to_string() } else { cog.explanation.replace('\n', " ") }
        );
        let id = rec.id.clone();
        let mode = self.mode();
        if mode == Mode::Shadow {
            rec.status = "Shadow".into();
            // honey touches are ground truth even in Shadow: learn from them
            if v.honey {
                self.label(&id, &v.entity, true, "honey ground truth", &v.lanes);
                rec.label = Some(true);
            }
            return self.push(rec);
        }
        // ---- review gate (rbao-style fail-safe: anything uncertain goes to a human)
        let force = mode == Mode::Advisory || protected || action == IamAction::Escalate;
        let (label, conf, run_label, run_conf) = if d.p_malicious >= 0.5 { ("Malicious", d.p_malicious, "Benign", 1.0 - d.p_malicious) } else { ("Benign", 1.0 - d.p_malicious, "Malicious", d.p_malicious) };
        let pred = FlowPrediction { flow_id: id.clone(), predicted_label: label.into(), confidence: conf, runner_up_label: Some(run_label.into()), runner_up_confidence: Some(run_conf), is_out_of_distribution: force, observed_at: now() };
        match self.queue.ingest(pred) {
            Ok(IngestOutcome::AutoResolved { verdict: RqVerdict::ExecuteContainment, .. }) if !force => {
                self.pending_action.insert(id.clone(), action);
                let ok = self.execute(&id, &v.entity, action, "auto-resolved by review gate");
                rec.status = if ok { "Applied".into() } else { "AwaitingReview".into() };
            }
            Ok(IngestOutcome::AutoResolved { .. }) => {
                rec.status = "Dismissed".into();
            }
            Ok(IngestOutcome::QueuedForReview { .. }) => {
                self.pending_action.insert(id.clone(), action);
                rec.status = "AwaitingReview".into();
                // contain while waiting: a reversible step-up, never a suspension
                if d.p_malicious >= 0.3 {
                    let _ = self.gw.apply(IamAction::StepUp, &v.entity.name, self.now, &id, "interim step-up while awaiting human review");
                }
            }
            Err(e) => {
                rec.status = "Escalated".into();
                rec.cognition_note = Some(format!("review queue error: {e}"));
            }
        }
        if v.honey {
            self.label(&id, &v.entity, true, "honey ground truth", &v.lanes);
            rec.label = Some(true);
        }
        self.push(rec)
    }

    fn execute(&mut self, id: &str, ent: &EntityRef, action: IamAction, why: &str) -> bool {
        let gw = self.gw.clone();
        let name = ent.name.clone();
        let (now_ts, did, reason) = (self.now, id.to_string(), why.to_string());
        let r = self.queue.execute_containment_if_approved(id, Act(move |_flow: &str| gw.apply(action, &name, now_ts, &did, &reason).map(|_| ()).map_err(|e| e.to_string())));
        let ok = matches!(r, Ok(ContainmentDecision::Approved { .. })) || r.is_ok();
        if ok && action.is_suspend() {
            self.suspend_log.push(self.now);
        }
        ok
    }

    // ------------------------------------------------------------------ human review + learning

    pub fn pending_reviews(&self) -> Vec<&DecisionRecord> {
        self.decisions.iter().filter(|d| d.status == "AwaitingReview").collect()
    }

    /// A human approves (confirms malicious) or dismisses a pending decision. `action` overrides the
    /// proposed one (needed when the layer escalated).
    pub fn review(&mut self, id: &str, operator: &str, approve: bool, action: Option<IamAction>, rationale: &str) -> Result<()> {
        let i = self.decisions.iter().position(|d| d.id == id).ok_or_else(|| anyhow!("unknown decision {id}"))?;
        if self.decisions[i].status != "AwaitingReview" {
            return Err(anyhow!("decision {id} is not awaiting review (status {})", self.decisions[i].status));
        }
        let ent = EntityRef::parse(&self.decisions[i].entity).ok_or_else(|| anyhow!("bad entity"))?;
        let lanes: Vec<Lane> = self.decisions[i].lanes.iter().filter_map(|l| ALL_LANES.iter().copied().find(|x| format!("{x:?}") == *l)).collect();
        let verdict = if approve { RqVerdict::ExecuteContainment } else { RqVerdict::Dismiss };
        let rationale = if rationale.trim().is_empty() { "no rationale given" } else { rationale };
        self.queue.record_decision(id, operator, verdict, rationale).map_err(|e| anyhow!("{e}"))?;
        if approve {
            let proposed = self.pending_action.remove(id).unwrap_or(IamAction::Escalate);
            let act = action.unwrap_or(if proposed == IamAction::Escalate { IamAction::SuspendStandard } else { proposed });
            let ok = self.execute(id, &ent, act, &format!("approved by {operator}: {rationale}"));
            self.decisions[i].iam_action = act.name().into();
            self.decisions[i].status = if ok { "Applied".into() } else { "Escalated".into() };
            self.label(id, &ent, true, operator, &lanes);
            self.decisions[i].label = Some(true);
        } else {
            self.pending_action.remove(id);
            let _ = self.gw.lift(&ent.name, operator, self.now);
            self.corr.clear(&ent);
            self.decisions[i].status = "Dismissed".into();
            self.label(id, &ent, false, operator, &lanes);
            self.decisions[i].label = Some(false);
        }
        self.decisions[i].reviewed_by = Some(operator.into());
        Ok(())
    }

    fn label(&mut self, _id: &str, ent: &EntityRef, malicious: bool, _by: &str, lanes: &[Lane]) {
        let k = ent.key();
        if malicious {
            *self.confirmed.entry(k).or_default() += 1;
            self.confirmed_lanes.push(lanes.iter().copied().collect());
        } else {
            *self.dismissed.entry(k).or_default() += 1;
        }
        let _ = self.rl.record_label(ent.key_ip(), malicious);
    }

    pub fn stats(&self) -> BrainStats {
        let d = &self.decisions;
        BrainStats {
            decisions: d.len(),
            applied: d.iter().filter(|x| x.status == "Applied").count(),
            awaiting_review: d.iter().filter(|x| x.status == "AwaitingReview").count(),
            shadow: d.iter().filter(|x| x.status == "Shadow").count(),
            labels: d.iter().filter(|x| x.label.is_some()).count(),
            labelled_malicious: d.iter().filter(|x| x.label == Some(true)).count(),
            verdicts: self.nverdicts,
            blocked_addresses: self.blocked_addrs.len(),
        }
    }
}

pub const ALL_LANES: [Lane; 8] = [Lane::GraphShape, Lane::Path, Lane::Secrets, Lane::Behavior, Lane::Posture, Lane::Network, Lane::Honey, Lane::Intel];

#[cfg(test)]
mod tests {
    use super::demo::*;
    use super::*;

    fn setup(mode: Mode) -> (Brain, Enterprise, Driver) {
        let mut b = Brain::new(BrainCfg { pretrain_episodes: 150, ..Default::default() }).unwrap();
        let e = build(&mut b).unwrap();
        let mut d = Driver::new(42);
        d.baseline(&mut b, &e, 5);
        b.set_mode(mode);
        (b, e, d)
    }

    #[test]
    fn baseline_traffic_produces_no_decisions_in_active_mode() {
        let (mut b, e, mut d) = setup(Mode::Active);
        for w in 5..8 {
            d.normal_window(&mut b, &e, w, false);
        }
        b.flush();
        assert!(b.decisions.is_empty(), "false positives on benign traffic: {:#?}", b.decisions.iter().map(|d| (&d.entity, &d.evidence)).collect::<Vec<_>>());
        assert_eq!(b.gw.active_postures(b.now).len(), 0);
    }

    #[test]
    fn honey_touch_contains_a_workload_and_blocks_its_next_reads() {
        let (mut b, e, mut d) = setup(Mode::Active);
        let t = 6 * 3600;
        let o = d.read(&mut b, t + 5, "svc-web", ATTACKER_ADDR, "app/legacy-db-admin", false);
        assert!(o.is_ok(), "the decoy read itself succeeds (that is how decoys work)");
        let after = d.read(&mut b, t + 20, "svc-web", ATTACKER_ADDR, "app/db-ro", false);
        assert!(matches!(after, Outcome::Blocked(_)), "{after:?}");
        let rec = b.decisions.iter().find(|r| r.honey).expect("honey decision");
        assert!(rec.iam_action.starts_with("Suspend") || rec.iam_action == "RevokeSession", "{rec:#?}");
        assert_eq!(rec.status, "Applied");
        let _ = e;
        assert!(b.gw.verify_journal(&b.gw.journal_entries()));
    }

    #[test]
    fn protected_identity_is_never_suspended_autonomously() {
        let (mut b, _e, mut d) = setup(Mode::Active);
        let t = 6 * 3600;
        d.read(&mut b, t, "root-admin", ATTACKER_ADDR, "app/legacy-db-admin", false);
        let rec = b.decisions.iter().find(|r| r.entity == "id:root-admin").expect("decision for admin");
        assert_eq!(rec.iam_action, "Escalate", "{rec:#?}");
        assert_eq!(rec.status, "AwaitingReview");
        assert_ne!(b.gw.posture("root-admin", t + 1).level, Level::Suspended);
    }

    #[test]
    fn shadow_mode_never_changes_posture() {
        let (mut b, _e, mut d) = setup(Mode::Shadow);
        let t = 6 * 3600;
        d.read(&mut b, t, "svc-web", ATTACKER_ADDR, "app/legacy-db-admin", false);
        assert!(b.decisions.iter().any(|r| r.honey && r.status == "Shadow"));
        assert!(b.gw.active_postures(t + 1).is_empty());
        assert!(d.read(&mut b, t + 10, "svc-web", ATTACKER_ADDR, "app/db-ro", false).is_ok());
    }

    #[test]
    fn circuit_breaker_caps_autonomous_suspensions() {
        let (mut b, _e, mut d) = setup(Mode::Active);
        let t = 6 * 3600;
        for (i, w) in ["svc-web", "svc-etl", "svc-backup", "svc-payments", "svc-legacy-admin"].iter().enumerate() {
            d.read(&mut b, t + i as u64 * 5, w, ATTACKER_ADDR, "app/legacy-db-admin", false);
        }
        let susp = b.decisions.iter().filter(|r| r.iam_action.starts_with("Suspend") && r.status == "Applied").count();
        assert!(susp <= b.cfg.breaker_cap, "suspensions {susp} exceed cap");
        assert!(b.decisions.iter().any(|r| r.shield.iter().any(|s| s.contains("circuit breaker"))), "breaker never engaged: {:#?}", b.decisions.iter().map(|r| (&r.entity, &r.iam_action, &r.status)).collect::<Vec<_>>());
    }

    #[test]
    fn human_dismissal_lifts_interim_posture_and_labels_benign() {
        let (mut b, _e, mut d) = setup(Mode::Active);
        let t = 6 * 3600;
        d.read(&mut b, t, "break-glass", "10.1.1.11", "app/legacy-db-admin", true);
        let id = b.pending_reviews().first().map(|r| r.id.clone()).expect("pending review");
        assert_eq!(b.gw.posture("break-glass", t + 1).level, Level::StepUp, "interim reversible step-up");
        b.review(&id, "analyst-1", false, None, "authorised audit of the decoy").unwrap();
        assert_eq!(b.gw.posture("break-glass", t + 2).level, Level::Normal);
        assert_eq!(b.decisions.iter().find(|r| r.id == id).unwrap().label, Some(false));
    }
}
