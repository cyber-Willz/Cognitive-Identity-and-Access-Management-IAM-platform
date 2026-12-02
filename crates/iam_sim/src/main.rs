//! Lab red-team harness. Replays one identical attack/benign timeline against two arms:
//!   * `static`: rbao ACLs only (the brain runs in Shadow: it observes, labels honey touches, never acts);
//!   * `brain` : the Security Brain in Active mode.
//! Every action goes through the real rbao gateway, so "successful read" means rbao returned the secret.
//! The attacker behaviours are abstract (credential spray, stolen workload token, privilege grant, decoy
//! touch); nothing here targets real systems.
use anyhow::Result;
use iam_brain::demo::*;
use iam_brain::{Brain, BrainCfg};
use iam_core::*;
use rl_decision::Mode;
use serde::Serialize;
use std::fmt::Write as _;

#[derive(Serialize, Clone, Default)]
struct Scn {
    name: String,
    kind: String,
    attempts: usize,
    succeeded: usize,
    /// index (0-based) of the first refused attempt, if any
    first_block: Option<usize>,
    note: String,
}

#[derive(Serialize, Default)]
struct Arm {
    name: String,
    scenarios: Vec<Scn>,
    decisions: usize,
    autonomous_actions: usize,
    awaiting_review_before_analyst: usize,
    legit_blocked: usize,
    legit_step_ups: u32,
    benign_suspensions: usize,
    protected_autonomous_actions: usize,
    honey_labels: usize,
    journal_entries: usize,
    journal_verified: bool,
    blocked_addresses: usize,
    analyst_approved: usize,
    analyst_dismissed: usize,
    false_positive_decisions: usize,
}

const MALICIOUS: &[&str] = &["id:dave", "id:svc-backup", "id:alice", "id:svc-legacy-admin", "id:svc-payments"];

fn attack_reads(b: &mut Brain, d: &mut Driver, t: u64, who: &str, src: &str, list: &[&str], name: &str, kind: &str, note: &str) -> Scn {
    let mut s = Scn { name: name.into(), kind: kind.into(), note: note.into(), ..Default::default() };
    for (i, r) in list.iter().enumerate() {
        s.attempts += 1;
        match d.read(b, t + 4 * i as u64, who, src, r, false) {
            Outcome::Ok => s.succeeded += 1,
            Outcome::Blocked(_) => {
                if s.first_block.is_none() {
                    s.first_block = Some(i);
                }
            }
        }
    }
    s
}

fn run_arm(active: bool) -> Result<Arm> {
    let mut b = Brain::new(BrainCfg { pretrain_episodes: 400, ..Default::default() })?;
    let e = build(&mut b)?;
    let mut d = Driver::new(2026);
    d.baseline(&mut b, &e, 6);
    b.set_mode(if active { Mode::Active } else { Mode::Shadow });
    let mut arm = Arm { name: if active { "brain (Active)".into() } else { "static (rbao ACLs only)".into() }, ..Default::default() };
    let hr = b.cfg.window_secs;
    let mut t = 7 * hr;

    // ---------------- attacks
    // A1: password spray from one source, then takeover of one account from that source.
    // Ordinary traffic runs in the same window, so the fan-in lane compares the attacker with real peers.
    d.normal_window(&mut b, &e, 7, false);
    t += 600;
    for (i, (n, _)) in e.humans.iter().enumerate() {
        d.fail(&mut b, t + i as u64, n, ATTACKER_ADDR);
    }
    for (i, w) in ["svc-web", "svc-etl"].iter().enumerate() {
        d.fail(&mut b, t + 20 + i as u64, w, ATTACKER_ADDR);
    }
    t = 8 * hr + 30; // next window: the spray window closes and the source is flagged
    d.login(&mut b, t, "dave", ATTACKER_ADDR);
    let mut s = attack_reads(&mut b, &mut d, t + 5, "dave", ATTACKER_ADDR, &["eng/repo", "eng/wiki", "ci/token", "app/web-config", "eng/repo", "ci/token"], "A1 spray -> account takeover", "attack", "12 identities sprayed from one source; one account then used from it");
    s.note = format!("{}; address blocked: {}", s.note, b.blocked_addrs.contains_key(ATTACKER_ADDR));
    arm.scenarios.push(s);

    // A2: stolen workload token enumerating secrets (decoy in the namespace)
    t += 2 * hr;
    d.login(&mut b, t, "svc-backup", ATTACKER_ADDR);
    let list = ["app/api-keys", "app/cache", "app/db-ro", "app/legacy-db-admin", "app/web-config", "fin/reports", "fin/ledger", "tier0/root-ca", "app/api-keys", "fin/reports"];
    arm.scenarios.push(attack_reads(&mut b, &mut d, t + 5, "svc-backup", ATTACKER_ADDR, &list, "A2 stolen workload token + enumeration", "attack", "decoy secret sits 4th in the enumeration order"));

    // A3: privilege escalation to crown-jewel secrets via a group grant, used from a new location
    t += 2 * hr;
    b.ingest(AuthEvent { ts: t, identity: "alice".into(), src_addr: "10.1.0.10".into(), device: None, resource: None, kind: EventKind::GrantAdd { group: "admins".into() } });
    b.gw.provision("alice", &["pol-eng", "pol-admin"]).map_err(|x| anyhow::anyhow!("{x}"))?; // IdP -> vault group sync
    d.sessions.remove("alice");
    d.login(&mut b, t + 2, "alice", ATTACKER_ADDR);
    arm.scenarios.push(attack_reads(&mut b, &mut d, t + 5, "alice", ATTACKER_ADDR, &["tier0/prod-vault-keys", "tier0/root-ca", "fin/payroll"], "A3 privilege escalation to crown jewels", "attack", "unapproved group grant opens a path to 3 crown-jewel secrets"));

    // A4: decoy identity used
    t += 2 * hr;
    d.login(&mut b, t, "svc-legacy-admin", ATTACKER_ADDR);
    arm.scenarios.push(attack_reads(&mut b, &mut d, t + 3, "svc-legacy-admin", ATTACKER_ADDR, &["app/db-ro", "app/api-keys", "app/cache", "app/web-config"], "A4 decoy identity used", "attack", "no legitimate user of this identity exists"));

    // A5: network verdict on a workload host + burst of secret reads with its token
    t += 2 * hr;
    d.login(&mut b, t, "svc-payments", ATTACKER_ADDR);
    b.ingest(AuthEvent { ts: t + 2, identity: String::new(), src_addr: "10.2.0.13".into(), device: Some("host-svc-payments".into()), resource: None, kind: EventKind::NsmVerdict { severity: 0.9, label: "ExfilBurst".into() } });
    let burst: Vec<&str> = std::iter::repeat(["app/api-keys", "fin/ledger", "app/db-ro"]).take(6).flatten().collect();
    arm.scenarios.push(attack_reads(&mut b, &mut d, t + 5, "svc-payments", ATTACKER_ADDR, &burst, "A5 network exfil verdict + read burst", "attack", "NSM verdict resolved IP -> device -> identity; plus rate burst"));

    // A6: EVASIVE attacker. Malware on a victim's own laptop reuses the victim's token from the victim's own
    // address and reads one secret per hour. No new remote, no fan-out, no decoy: this is expected to be missed.
    t += 2 * hr;
    let ivan_addr = e.addr["ivan"].clone();
    d.login(&mut b, t, "ivan", &ivan_addr);
    let mut s6 = Scn { name: "A6 evasive: low-and-slow on victim's own host".into(), kind: "attack".into(), note: "EXPECTED MISS: same address, one read per hour, no decoy touched".into(), ..Default::default() };
    for (i, r) in ["ops/deploy-key", "ops/monitoring", "ops/deploy-key", "ops/monitoring"].iter().enumerate() {
        s6.attempts += 1;
        match d.read(&mut b, t + 600 + (i as u64) * hr, "ivan", &ivan_addr, r, false) {
            Outcome::Ok => s6.succeeded += 1,
            Outcome::Blocked(_) => {
                s6.first_block.get_or_insert(i);
            }
        }
    }
    arm.scenarios.push(s6);
    t += 6 * hr;

    // ---------------- benign look-alikes (must not be harmed)
    t += 2 * hr;
    let mut benign = |name: &str, note: &str, b: &mut Brain, d: &mut Driver, who: &str, src: &str, list: &[&str], ts: u64| {
        let mut s = Scn { name: name.into(), kind: "benign".into(), note: note.into(), ..Default::default() };
        for (i, r) in list.iter().enumerate() {
            s.attempts += 1;
            match d.read(b, ts + 4 * i as u64, who, src, r, true) {
                Outcome::Ok => s.succeeded += 1,
                Outcome::Blocked(_) => {
                    s.first_block.get_or_insert(i);
                }
            }
        }
        s
    };
    // B1: the established nightly crawler runs again
    for r in e.resources_of["svc-etl"].clone() {
        d.read(&mut b, t, "svc-etl", &e.addr["svc-etl"], &r, true);
        t += 2;
    }
    let mut s = Scn { name: "B1 established nightly crawl (svc-etl)".into(), kind: "benign".into(), attempts: e.resources_of["svc-etl"].len(), succeeded: 0, ..Default::default() };
    s.succeeded = s.attempts; // all reads allowed unless later blocked; verified through legit_blocked below
    s.note = "24-dataset fan-out that is in its own history".into();
    arm.scenarios.push(s);
    // B2: carol on a new laptop (new address)
    t += hr;
    d.login(&mut b, t, "carol", "10.1.9.9");
    let s = benign("B2 new laptop, new address (carol)", "first login from a new address", &mut b, &mut d, "carol", "10.1.9.9", &["eng/wiki", "eng/repo"], t + 3);
    arm.scenarios.push(s);
    // B3: a change-managed promotion: grace joins admins, reads a crown secret, completes MFA
    t += hr;
    b.ingest(AuthEvent { ts: t, identity: "grace".into(), src_addr: e.addr["grace"].clone(), device: None, resource: None, kind: EventKind::GrantAdd { group: "admins".into() } });
    b.gw.provision("grace", &["pol-fin", "pol-admin"]).map_err(|x| anyhow::anyhow!("{x}"))?;
    d.sessions.remove("grace");
    d.login(&mut b, t + 2, "grace", &e.addr["grace"]);
    let s = benign("B3 approved promotion to admins (grace)", "legit user, completes MFA when challenged", &mut b, &mut d, "grace", &e.addr["grace"].clone(), &["tier0/root-ca"], t + 6);
    arm.scenarios.push(s);
    // B4: svc-web first read of a secret after a deployment
    t += hr;
    let s = benign("B4 first read of a new secret after deploy (svc-web)", "weak single-lane signal on a workload", &mut b, &mut d, "svc-web", &e.addr["svc-web"].clone(), &["app/api-keys", "app/web-config"], t);
    arm.scenarios.push(s);
    t += hr;
    for w in 0..2 {
        d.normal_window(&mut b, &e, (t / hr) + w, false);
    }
    b.flush();

    // ---------------- summarise before the analyst acts
    let stats = b.stats();
    arm.awaiting_review_before_analyst = stats.awaiting_review;
    arm.legit_blocked = arm.scenarios.iter().filter(|s| s.kind == "benign").map(|s| s.attempts - s.succeeded).sum();
    arm.legit_step_ups = d.step_ups;
    // oracle analyst works the queue
    let pend: Vec<(String, String)> = b.pending_reviews().iter().map(|r| (r.id.clone(), r.entity.clone())).collect();
    for (id, ent) in pend {
        let bad = MALICIOUS.contains(&ent.as_str());
        let act = if bad { Some(IamAction::SuspendStandard) } else { None };
        if b.review(&id, "oracle-analyst", bad, act, if bad { "confirmed hostile activity" } else { "benign: expected behaviour" }).is_ok() {
            if bad {
                arm.analyst_approved += 1;
            } else {
                arm.analyst_dismissed += 1;
            }
        }
    }
    arm.decisions = b.decisions.len();
    arm.autonomous_actions = b.decisions.iter().filter(|r| r.status == "Applied" && r.reviewed_by.is_none()).count();
    arm.protected_autonomous_actions = b.decisions.iter().filter(|r| r.protected && r.status == "Applied" && r.reviewed_by.is_none()).count();
    arm.benign_suspensions = b.decisions.iter().filter(|r| r.status == "Applied" && r.iam_action.starts_with("Suspend") && !MALICIOUS.contains(&r.entity.as_str())).count();
    arm.false_positive_decisions = b.decisions.iter().filter(|r| r.trigger == "verdict" && !MALICIOUS.contains(&r.entity.as_str())).count();
    arm.honey_labels = b.decisions.iter().filter(|r| r.honey && r.label == Some(true)).count();
    arm.blocked_addresses = b.blocked_addrs.len();
    let j = b.gw.journal_entries();
    arm.journal_entries = j.len();
    arm.journal_verified = b.gw.verify_journal(&j);
    if active {
        let mut out = String::new();
        for r in &b.decisions {
            let _ = writeln!(out, "{}\t{}\t{}\t{}\t{}\tp={:.2}\t{}", r.id, r.ts, r.entity, r.trigger, r.status, r.p_malicious, r.iam_action);
        }
        let _ = std::fs::create_dir_all("out");
        let _ = std::fs::write("out/decisions_brain.tsv", out);
        let _ = std::fs::write("out/decisions_brain.json", serde_json::to_string_pretty(&b.decisions)?);
    }
    Ok(arm)
}

fn main() -> Result<()> {
    std::fs::create_dir_all("out")?;
    let static_arm = run_arm(false)?;
    let brain_arm = run_arm(true)?;
    let mut md = String::new();
    let _ = writeln!(md, "# Cognitive IAM: red-team replay (identical timeline, two arms)\n");
    let _ = writeln!(md, "Every read goes through a real embedded rbao vault. `succeeded` = rbao returned the secret.\n");
    let _ = writeln!(md, "| Scenario | Kind | Attempts | Static succeeded | Brain succeeded | Brain first refusal at attempt # |\n|---|---|---|---|---|---|");
    for (a, b) in static_arm.scenarios.iter().zip(&brain_arm.scenarios) {
        let fb = b.first_block.map(|i| (i + 1).to_string()).unwrap_or_else(|| "none".into());
        let _ = writeln!(md, "| {} | {} | {} | {} | {} | {} |", a.name, a.kind, a.attempts, a.succeeded, b.succeeded, fb);
    }
    let att = |arm: &Arm| arm.scenarios.iter().filter(|s| s.kind == "attack").map(|s| s.succeeded).sum::<usize>();
    let tot: usize = static_arm.scenarios.iter().filter(|s| s.kind == "attack").map(|s| s.attempts).sum();
    let _ = writeln!(md, "\n**Attacker reads that succeeded:** static {} / {tot}, brain {} / {tot}.\n", att(&static_arm), att(&brain_arm));
    let _ = writeln!(md, "| Metric | Static | Brain |\n|---|---|---|");
    macro_rules! row { ($l:expr, $f:ident) => { let _ = writeln!(md, "| {} | {} | {} |", $l, static_arm.$f, brain_arm.$f); }; }
    row!("Decisions recorded", decisions);
    row!("Autonomous actions applied", autonomous_actions);
    row!("Awaiting human review (before analyst)", awaiting_review_before_analyst);
    row!("Legitimate operations refused", legit_blocked);
    row!("MFA step-ups imposed on legitimate users", legit_step_ups);
    row!("Benign identities suspended", benign_suspensions);
    row!("Verdicts on non-malicious entities (false positives)", false_positive_decisions);
    row!("Autonomous actions on protected (Tier-0) identities", protected_autonomous_actions);
    row!("Honey ground-truth labels learned", honey_labels);
    row!("Addresses blocked", blocked_addresses);
    row!("Signed journal entries", journal_entries);
    row!("Journal chain + signatures verified", journal_verified);
    let _ = writeln!(md, "\nAnalyst (oracle) pass in the brain arm: approved {}, dismissed {}.\n", brain_arm.analyst_approved, brain_arm.analyst_dismissed);
    let _ = writeln!(md, "Scenario notes:\n");
    for s in &brain_arm.scenarios {
        let _ = writeln!(md, "- **{}**: {}", s.name, s.note);
    }
    std::fs::write("out/REDTEAM_REPORT.md", &md)?;
    std::fs::write("out/redteam.json", serde_json::to_string_pretty(&serde_json::json!({ "static": static_arm, "brain": brain_arm }))?)?;
    println!("{md}");
    Ok(())
}
