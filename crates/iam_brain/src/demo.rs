//! A reproducible synthetic enterprise (identities, devices, resources, rbao policies, secrets) and a
//! [`Driver`] that routes every simulated action through the real rbao gateway and then the brain.
//! Used by the tests, the server's `--demo` mode and the `iam_sim` red-team harness.
use crate::Brain;
use anyhow::Result;
use iam_core::*;
use iam_enforce::{GwError, Session};
use serde_json::json;
use std::collections::HashMap;

pub const ATTACKER_ADDR: &str = "198.51.100.7";

pub struct Enterprise {
    pub humans: Vec<(String, &'static str)>,
    pub workloads: Vec<String>,
    pub admins: Vec<String>,
    pub addr: HashMap<String, String>,
    pub resources_of: HashMap<String, Vec<String>>,
    pub datasets: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Outcome {
    Ok,
    /// Refused by the posture gate (Suspended / Constrained / StepUpRequired) or by rbao.
    Blocked(String),
}

impl Outcome {
    pub fn is_ok(&self) -> bool {
        matches!(self, Outcome::Ok)
    }
}

fn lcg(s: &mut u64) -> u64 {
    *s = s.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
    *s >> 33
}

/// Build the graph, rbao policies/secrets/roles and device bindings.
pub fn build(b: &mut Brain) -> Result<Enterprise> {
    let g = &mut b.graph;
    let humans: Vec<(String, &'static str)> = [("alice", "eng"), ("bob", "eng"), ("carol", "eng"), ("dave", "eng"), ("judy", "eng"), ("erin", "fin"), ("frank", "fin"), ("grace", "fin"), ("heidi", "ops"), ("ivan", "ops")]
        .iter()
        .map(|(n, t)| (n.to_string(), *t))
        .collect();
    let workloads: Vec<String> = ["svc-web", "svc-etl", "svc-backup", "svc-payments", "svc-legacy-admin"].iter().map(|s| s.to_string()).collect();
    let admins: Vec<String> = ["root-admin", "break-glass"].iter().map(|s| s.to_string()).collect();
    let datasets: Vec<String> = (0..24).map(|i| format!("data/ds{i:02}")).collect();

    for (n, _) in &humans {
        g.add_identity(n, IdKind::Human, Tier::T2, false, true)?;
    }
    for a in &admins {
        g.add_identity(a, IdKind::Human, Tier::T0, false, false)?;
    }
    g.add_identity("svc-web", IdKind::Workload, Tier::T2, false, false)?;
    g.add_identity("svc-etl", IdKind::Workload, Tier::T2, false, false)?;
    g.add_identity("svc-backup", IdKind::Service, Tier::T1, false, false)?;
    g.add_identity("svc-payments", IdKind::Workload, Tier::T1, false, false)?;
    g.add_identity("svc-legacy-admin", IdKind::Workload, Tier::T2, true, false)?; // decoy identity

    let res: &[(&str, f64, bool, bool)] = &[
        ("app/web-config", 0.3, false, false),
        ("app/db-ro", 0.5, false, false),
        ("app/cache", 0.2, false, false),
        ("app/api-keys", 0.6, false, false),
        ("app/legacy-db-admin", 0.9, false, true), // decoy secret
        ("ci/token", 0.5, false, false),
        ("eng/repo", 0.3, false, false),
        ("eng/wiki", 0.1, false, false),
        ("ops/monitoring", 0.2, false, false),
        ("ops/deploy-key", 0.7, false, false),
        ("fin/ledger", 0.7, false, false),
        ("fin/reports", 0.4, false, false),
        ("fin/payroll", 1.0, true, false),
        ("tier0/prod-vault-keys", 1.0, true, false),
        ("tier0/root-ca", 1.0, true, false),
    ];
    for (n, s, c, h) in res {
        g.add_resource(n, *s, *c, *h)?;
    }
    for d in &datasets {
        g.add_resource(d, 0.3, false, false)?;
    }
    let mut resources_of: HashMap<String, Vec<String>> = HashMap::new();
    resources_of.insert("eng".into(), vec!["eng/repo".into(), "eng/wiki".into(), "ci/token".into(), "app/web-config".into()]);
    resources_of.insert("fin".into(), vec!["fin/ledger".into(), "fin/reports".into(), "fin/payroll".into()]);
    resources_of.insert("ops".into(), vec!["ops/monitoring".into(), "ops/deploy-key".into(), "app/web-config".into(), "app/cache".into()]);
    resources_of.insert("svc-web".into(), vec!["app/web-config".into(), "app/db-ro".into(), "app/cache".into()]);
    resources_of.insert("svc-etl".into(), datasets.iter().cloned().chain(["app/db-ro".to_string()]).collect());
    resources_of.insert("svc-backup".into(), vec!["app/web-config".into(), "app/db-ro".into(), "app/cache".into(), "app/api-keys".into(), "fin/reports".into()]);
    resources_of.insert("svc-payments".into(), vec!["app/api-keys".into(), "fin/ledger".into(), "app/db-ro".into()]);

    // groups / roles / structural edges
    for grp in ["eng", "fin", "ops", "admins"] {
        let gk = g.add_group(grp)?;
        let rk = g.add_role(&format!("{grp}-role"))?;
        g.access(&gk, &rk, 1.0, "has_role")?;
        let targets: Vec<String> = if grp == "admins" { vec!["tier0/prod-vault-keys".into(), "tier0/root-ca".into(), "ops/deploy-key".into(), "fin/payroll".into()] } else { resources_of[grp].clone() };
        for t in &targets {
            g.access(&rk, &EntityRef::resource(t).key(), 1.0, "grants")?;
        }
        let members: Vec<String> = match grp {
            "admins" => admins.iter().map(|a| EntityRef::identity(a).key()).collect(),
            other => humans.iter().filter(|(_, t)| *t == other).map(|(n, _)| EntityRef::identity(n).key()).collect(),
        };
        g.member_of(&gk, &members)?;
    }
    for w in &workloads {
        let ik = EntityRef::identity(w).key();
        let rk = g.add_role(&format!("wl-{w}"))?;
        g.access(&ik, &rk, 1.0, "has_role")?;
        let mut targets = resources_of.get(w).cloned().unwrap_or_default();
        targets.push("app/legacy-db-admin".into());
        for t in &targets {
            g.access(&rk, &EntityRef::resource(t).key(), if t == "app/legacy-db-admin" { 2.0 } else { 1.0 }, "grants")?;
        }
    }

    // devices, addresses, long-lived sessions
    let mut addr = HashMap::new();
    for (i, (n, t)) in humans.iter().enumerate() {
        let dev = g.add_device(&format!("lt-{n}"), true)?;
        let ip = format!("10.1.0.{}", 10 + i);
        g.bind_addr(&dev, &ip, 0, 1_000_000_000)?;
        let rs: Vec<String> = resources_of[*t].iter().map(|r| EntityRef::resource(r).key()).collect();
        g.session(&EntityRef::identity(n).key(), &dev, &rs, 0, 1_000_000_000)?;
        addr.insert(n.clone(), ip);
    }
    for (i, a) in admins.iter().enumerate() {
        let dev = g.add_device(&format!("lt-{a}"), true)?;
        let ip = format!("10.1.1.{}", 10 + i);
        g.bind_addr(&dev, &ip, 0, 1_000_000_000)?;
        addr.insert(a.clone(), ip);
    }
    for (i, w) in workloads.iter().enumerate() {
        let dev = g.add_device(&format!("host-{w}"), true)?;
        let ip = format!("10.2.0.{}", 10 + i);
        g.bind_addr(&dev, &ip, 0, 1_000_000_000)?;
        let rs: Vec<String> = resources_of.get(w).cloned().unwrap_or_default().iter().map(|r| EntityRef::resource(r).key()).collect();
        g.session(&EntityRef::identity(w).key(), &dev, &rs, 0, 1_000_000_000)?;
        addr.insert(w.clone(), ip);
    }

    // rbao: policies, secrets, AppRoles (every identity authenticates through the vault)
    let gw = b.gw.clone();
    let both = |p: &str| format!(r#"path "secret/data/{p}" {{ capabilities = ["read","list"] }}"#);
    gw.put_policy("pol-eng", &[both("eng/*"), both("ci/*"), both("app/web-config")].join("\n")).map_err(|e| anyhow::anyhow!("{e}"))?;
    gw.put_policy("pol-fin", &[both("fin/*")].join("\n")).map_err(|e| anyhow::anyhow!("{e}"))?;
    gw.put_policy("pol-ops", &[both("ops/*"), both("app/web-config"), both("app/cache")].join("\n")).map_err(|e| anyhow::anyhow!("{e}"))?;
    gw.put_policy("pol-admin", &[both("tier0/*"), both("ops/*"), both("fin/*"), both("app/*")].join("\n")).map_err(|e| anyhow::anyhow!("{e}"))?;
    let scratch = r#"path "secret/data/scratch/*" { capabilities = ["create","read","update","delete","list"] }"#;
    gw.put_policy("pol-app", &[both("app/*"), scratch.to_string()].join("\n")).map_err(|e| anyhow::anyhow!("{e}"))?;
    gw.put_policy("pol-data", &[both("data/*"), both("app/db-ro"), scratch.to_string()].join("\n")).map_err(|e| anyhow::anyhow!("{e}"))?;
    gw.put_policy("pol-fin-svc", &[both("fin/ledger"), both("fin/reports")].join("\n")).map_err(|e| anyhow::anyhow!("{e}"))?;
    for (r, _, _, _) in res {
        gw.put_secret(r, json!({ "value": format!("secret::{r}") })).map_err(|e| anyhow::anyhow!("{e}"))?;
    }
    for d in &datasets {
        gw.put_secret(d, json!({ "value": format!("secret::{d}") })).map_err(|e| anyhow::anyhow!("{e}"))?;
    }
    for (n, t) in &humans {
        gw.provision(n, &[&format!("pol-{t}")]).map_err(|e| anyhow::anyhow!("{e}"))?;
    }
    for a in &admins {
        gw.provision(a, &["pol-admin"]).map_err(|e| anyhow::anyhow!("{e}"))?;
    }
    gw.provision("svc-web", &["pol-app"]).map_err(|e| anyhow::anyhow!("{e}"))?;
    gw.provision("svc-etl", &["pol-data"]).map_err(|e| anyhow::anyhow!("{e}"))?;
    gw.provision("svc-backup", &["pol-app", "pol-fin-svc"]).map_err(|e| anyhow::anyhow!("{e}"))?;
    gw.provision("svc-payments", &["pol-app", "pol-fin-svc"]).map_err(|e| anyhow::anyhow!("{e}"))?;
    gw.provision("svc-legacy-admin", &["pol-app"]).map_err(|e| anyhow::anyhow!("{e}"))?;

    Ok(Enterprise { humans, workloads, admins, addr, resources_of, datasets })
}

/// Routes actions through rbao (via the gateway), then reports the outcome to the brain.
pub struct Driver {
    pub sessions: HashMap<String, Session>,
    pub rng: u64,
    pub step_ups: u32,
    pub blocked: u32,
}

impl Driver {
    pub fn new(seed: u64) -> Self {
        Self { sessions: HashMap::new(), rng: seed, step_ups: 0, blocked: 0 }
    }

    pub fn rnd(&mut self) -> u64 {
        lcg(&mut self.rng)
    }

    /// Authenticate `identity` from `src` (new token), then log it as LoginOk + TokenMint.
    pub fn login(&mut self, b: &mut Brain, ts: u64, identity: &str, src: &str) -> Outcome {
        match b.gw.login(identity, src, ts) {
            Ok(s) => {
                self.sessions.insert(identity.to_string(), s);
                let dev = None;
                for kind in [EventKind::LoginOk, EventKind::TokenMint] {
                    b.ingest(AuthEvent { ts, identity: identity.to_string(), src_addr: src.to_string(), device: dev.clone(), resource: None, kind });
                }
                Outcome::Ok
            }
            Err(e) => {
                self.blocked += 1;
                Outcome::Blocked(e.to_string())
            }
        }
    }

    /// Read a secret as `identity`. `legit` actors complete step-up challenges; attackers cannot.
    pub fn read(&mut self, b: &mut Brain, ts: u64, identity: &str, src: &str, resource: &str, legit: bool) -> Outcome {
        if !self.sessions.contains_key(identity) {
            if let Outcome::Blocked(r) = self.login(b, ts, identity, src) {
                return Outcome::Blocked(r);
            }
        }
        let path = format!("secret/data/{resource}");
        for attempt in 0..2 {
            let tok = match self.sessions.get(identity) {
                Some(s) => s.token.clone(),
                None => return Outcome::Blocked("no session".into()),
            };
            match b.gw.authorize(&tok, Op::Read, &path, json!({}), src, ts) {
                Ok(_) => {
                    b.ingest(AuthEvent { ts, identity: identity.to_string(), src_addr: src.to_string(), device: None, resource: Some(resource.to_string()), kind: EventKind::SecretRead });
                    return Outcome::Ok;
                }
                Err(GwError::StepUpRequired) if legit && attempt == 0 => {
                    b.gw.complete_step_up(&tok, ts);
                    self.step_ups += 1;
                }
                Err(e) => {
                    self.blocked += 1;
                    if matches!(e, GwError::Suspended(_) | GwError::UnknownSession) {
                        self.sessions.remove(identity);
                    }
                    return Outcome::Blocked(e.to_string());
                }
            }
        }
        Outcome::Blocked("step-up failed".into())
    }

    /// A failed authentication (typo, bad password) from `src` against `identity`.
    pub fn fail(&mut self, b: &mut Brain, ts: u64, identity: &str, src: &str) {
        b.ingest(AuthEvent { ts, identity: identity.to_string(), src_addr: src.to_string(), device: None, resource: None, kind: EventKind::LoginFail });
    }

    /// Non-secret resource access (apps, repos): graph-visible only.
    pub fn access(&mut self, b: &mut Brain, ts: u64, identity: &str, src: &str, resource: &str) {
        b.ingest(AuthEvent { ts, identity: identity.to_string(), src_addr: src.to_string(), device: None, resource: Some(resource.to_string()), kind: EventKind::Access { write: false } });
    }

    /// `windows` hours of ordinary traffic, then close the baseline.
    pub fn baseline(&mut self, b: &mut Brain, e: &Enterprise, windows: u64) {
        for w in 0..windows {
            self.normal_window(b, e, w, true);
        }
        b.flush();
        b.end_learning();
    }

    /// One hour of normal activity starting at window `w`.
    pub fn normal_window(&mut self, b: &mut Brain, e: &Enterprise, w: u64, _learning: bool) {
        let base = w * b.cfg.window_secs;
        let mut t = base + 5;
        for (n, team) in &e.humans {
            let src = e.addr[n].clone();
            if w == 0 || self.rnd() % 3 == 0 {
                self.login(b, t, n, &src);
            }
            t += 7;
            // ordinary typo noise gives the fan-in lane a realistic population of sources
            if self.rnd() % 10 < 4 {
                self.fail(b, t, n, &src);
                if self.rnd() % 10 < 3 {
                    let other = e.humans[(self.rnd() as usize) % e.humans.len()].0.clone();
                    self.fail(b, t + 1, &other, &src);
                }
            }
            let rs = e.resources_of[*team].clone();
            for k in 0..(2 + self.rnd() % 2) as usize {
                let r = rs[(k + (self.rnd() % 3) as usize) % rs.len()].clone();
                self.access(b, t, n, &src, &r);
                t += 11;
            }
        }
        for wl in &e.workloads {
            if wl == "svc-legacy-admin" {
                continue; // nobody legitimately uses the decoy identity
            }
            let src = e.addr[wl].clone();
            if w == 0 {
                self.login(b, t, wl, &src);
            }
            for r in e.resources_of[wl].clone() {
                t += 3;
                self.read(b, t, wl, &src, &r, true);
            }
        }
    }
}
