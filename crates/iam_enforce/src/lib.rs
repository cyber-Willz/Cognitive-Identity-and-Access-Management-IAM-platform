//! Enforcement plane: an embedded rbao vault is the credential/policy authority, and the [`Gateway`]
//! adds the *risk posture* check in front of it.
//!
//! Guarantees (all covered by tests):
//! * **monotonic restriction** — a posture can only rise (StepUp < Constrained < Suspended) or have its expiry
//!   extended by the brain; only [`Gateway::lift`], a human operation, lowers it;
//! * **fail static** — if no posture is set, rbao's ACLs decide exactly as before;
//! * **rotate on suspend** — suspension destroys the identity's AppRole secret-id and revokes its tokens; a
//!   fresh secret-id is issued only once the suspension has lapsed or a human lifted it;
//! * **signed, hash-chained decision journal** — every enforcement is signed with rbao Transit (ed25519).
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use iam_core::*;
use parking_lot::Mutex;
use rbao_core::audit::MemSink;
use rbao_core::storage::InMemBackend;
use rbao_core::types::{Operation, Request};
use rbao_core::{Config, Error as VErr, Vault};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Arc;

#[derive(Debug, thiserror::Error)]
pub enum GwError {
    #[error("suspended by the Security Brain until {0:?}")]
    Suspended(Option<u64>),
    #[error("step-up authentication required")]
    StepUpRequired,
    #[error("operation not allowed while the identity is constrained")]
    Constrained,
    #[error("unknown session")]
    UnknownSession,
    #[error("vault: {0}")]
    Vault(String),
}

impl From<VErr> for GwError {
    fn from(e: VErr) -> Self {
        GwError::Vault(e.to_string())
    }
}

#[derive(Clone, Debug)]
pub struct Session {
    pub identity: String,
    pub token: String,
    pub accessor: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JournalEntry {
    pub seq: u64,
    pub ts: u64,
    pub identity: String,
    pub action: String,
    pub decision: String,
    pub reason: String,
    pub prev: String,
    pub hash: String,
    pub signature: String,
}

#[derive(Clone, Debug, Default)]
pub struct Applied {
    pub posture: Option<Posture>,
    pub revoked_tokens: usize,
    pub destroyed_secret_ids: usize,
}

struct RoleRec {
    role_id: String,
    secret_id: Option<String>,
    secret_accessor: Option<String>,
    policies: Vec<String>,
}

#[derive(Default)]
struct State {
    roles: HashMap<String, RoleRec>,
    sessions: HashMap<String, Session>,
    posture: HashMap<String, (Posture, u64)>,
    stepped: HashMap<String, u64>,
    journal: Vec<JournalEntry>,
}

pub struct Gateway {
    vault: Arc<Vault>,
    root: String,
    brain: String,
    st: Mutex<State>,
    pub sensitive_prefixes: Vec<String>,
    pub audit: Arc<MemSink>,
}

const BRAIN_POLICY: &str = r#"
path "auth/token/revoke-accessor" { capabilities = ["update"] }
path "auth/approle/role/+/secret-id/destroy" { capabilities = ["update"] }
path "transit/sign/brain-decisions" { capabilities = ["update"] }
path "transit/verify/brain-decisions" { capabilities = ["update"] }
"#;

impl Gateway {
    /// Dev bootstrap: in-memory storage, single unseal share. Production wires a durable backend.
    pub fn new() -> Result<Gateway, GwError> {
        let v = Vault::new(Arc::new(InMemBackend::new()), Config::default());
        let audit = Arc::new(MemSink::default());
        let init = v.init(1, 1)?;
        v.unseal_share(&init.shares[0])?;
        let root = init.root_token;
        let call = |op, path: &str, body: Value| v.handle(Request::new(op, path).with_token(&root).with_data(body));
        call(Operation::Write, "sys/policies/acl/brain", json!({ "policy": BRAIN_POLICY }))?;
        call(Operation::Write, "sys/mounts/transit", json!({ "type": "transit" }))?;
        call(Operation::Write, "transit/keys/brain-decisions", json!({ "type": "ed25519" }))?;
        let brain = call(Operation::Write, "auth/token/create", json!({ "policies": ["brain"], "ttl": "720h" }))?.auth.ok_or_else(|| GwError::Vault("no auth".into()))?.client_token;
        Ok(Gateway {
            vault: v,
            root,
            brain,
            st: Mutex::new(State::default()),
            sensitive_prefixes: vec!["secret/data/tier0/".into(), "sys/".into(), "transit/".into(), "auth/".into()],
            audit,
        })
    }

    fn root_call(&self, op: Operation, path: &str, body: Value) -> Result<rbao_core::types::Response, GwError> {
        Ok(self.vault.handle(Request::new(op, path).with_token(&self.root).with_data(body))?)
    }
    fn brain_call(&self, op: Operation, path: &str, body: Value) -> Result<rbao_core::types::Response, GwError> {
        Ok(self.vault.handle(Request::new(op, path).with_token(&self.brain).with_data(body))?)
    }

    pub fn put_policy(&self, name: &str, hcl: &str) -> Result<(), GwError> {
        self.root_call(Operation::Write, &format!("sys/policies/acl/{name}"), json!({ "policy": hcl }))?;
        Ok(())
    }

    pub fn put_secret(&self, path: &str, data: Value) -> Result<(), GwError> {
        self.root_call(Operation::Write, &format!("secret/data/{path}"), json!({ "data": data }))?;
        Ok(())
    }

    /// Create the AppRole behind an identity and issue its first secret-id.
    pub fn provision(&self, identity: &str, policies: &[&str]) -> Result<(), GwError> {
        self.root_call(Operation::Write, &format!("auth/approle/role/{identity}"), json!({ "token_policies": policies, "token_ttl": "1h" }))?;
        let role_id = self.root_call(Operation::Read, &format!("auth/approle/role/{identity}/role-id"), json!({}))?.data.unwrap_or_default()["role_id"].as_str().unwrap_or_default().to_string();
        let mut rec = RoleRec { role_id, secret_id: None, secret_accessor: None, policies: policies.iter().map(|s| s.to_string()).collect() };
        self.issue_secret_id(identity, &mut rec)?;
        self.st.lock().roles.insert(identity.to_string(), rec);
        Ok(())
    }

    fn issue_secret_id(&self, identity: &str, rec: &mut RoleRec) -> Result<(), GwError> {
        let d = self.root_call(Operation::Write, &format!("auth/approle/role/{identity}/secret-id"), json!({}))?.data.unwrap_or_default();
        rec.secret_id = d["secret_id"].as_str().map(String::from);
        rec.secret_accessor = d["secret_id_accessor"].as_str().map(String::from);
        Ok(())
    }

    pub fn posture(&self, identity: &str, now: u64) -> Posture {
        let mut st = self.st.lock();
        match st.posture.get(identity) {
            Some((p, _)) if p.until.map(|u| u > now).unwrap_or(true) => p.clone(),
            Some(_) => {
                st.posture.remove(identity);
                Posture::default()
            }
            None => Posture::default(),
        }
    }

    pub fn login(&self, identity: &str, remote: &str, now: u64) -> Result<Session, GwError> {
        let p = self.posture(identity, now);
        if p.level == Level::Suspended {
            return Err(GwError::Suspended(p.until));
        }
        let (role_id, secret_id) = {
            let mut st = self.st.lock();
            let rec = st.roles.get_mut(identity).ok_or(GwError::UnknownSession)?;
            if rec.secret_id.is_none() {
                // rotate-on-suspend: the old secret-id was destroyed; issue a fresh one now that the hold has lapsed
                let mut tmp = RoleRec { role_id: rec.role_id.clone(), secret_id: None, secret_accessor: None, policies: rec.policies.clone() };
                drop(st);
                self.issue_secret_id(identity, &mut tmp)?;
                let mut st2 = self.st.lock();
                let r = st2.roles.get_mut(identity).ok_or(GwError::UnknownSession)?;
                r.secret_id = tmp.secret_id;
                r.secret_accessor = tmp.secret_accessor;
                (r.role_id.clone(), r.secret_id.clone().unwrap_or_default())
            } else {
                (rec.role_id.clone(), rec.secret_id.clone().unwrap_or_default())
            }
        };
        let resp = self.vault.handle(Request::new(Operation::Write, "auth/approle/login").with_remote(remote).with_data(json!({ "role_id": role_id, "secret_id": secret_id })))?;
        let a = resp.auth.ok_or_else(|| GwError::Vault("no auth".into()))?;
        let s = Session { identity: identity.to_string(), token: a.client_token.clone(), accessor: a.accessor };
        self.st.lock().sessions.insert(a.client_token, s.clone());
        Ok(s)
    }

    /// Simulates a completed MFA / re-auth challenge for this session.
    pub fn complete_step_up(&self, token: &str, now: u64) {
        self.st.lock().stepped.insert(token.to_string(), now);
    }

    /// Policy decision + enforcement point. The posture check only ever *removes* capability; rbao's ACL
    /// still has the final say on everything that passes.
    pub fn authorize(&self, token: &str, op: Op, path: &str, data: Value, remote: &str, now: u64) -> Result<Value, GwError> {
        let sess = self.st.lock().sessions.get(token).cloned().ok_or(GwError::UnknownSession)?;
        let p = self.posture(&sess.identity, now);
        match p.level {
            Level::Normal => {}
            Level::StepUp => {
                let st = self.st.lock();
                let since = st.posture.get(&sess.identity).map(|(_, t)| *t).unwrap_or(0);
                if st.stepped.get(token).map(|t| *t >= since).unwrap_or(false) {
                    // satisfied
                } else {
                    return Err(GwError::StepUpRequired);
                }
            }
            Level::Constrained => {
                let sensitive = self.sensitive_prefixes.iter().any(|s| path.starts_with(s.as_str()));
                if !matches!(op, Op::Read | Op::List) || sensitive {
                    return Err(GwError::Constrained);
                }
            }
            Level::Suspended => return Err(GwError::Suspended(p.until)),
        }
        let vop = match op {
            Op::Read => Operation::Read,
            Op::List => Operation::List,
            Op::Write => Operation::Write,
            Op::Delete => Operation::Delete,
        };
        let r = self.vault.handle(Request::new(vop, path).with_token(token).with_remote(remote).with_data(data))?;
        Ok(r.data.unwrap_or(Value::Null))
    }

    /// Apply a decision. Raises posture monotonically; revokes tokens / destroys secret-ids as required.
    pub fn apply(&self, action: IamAction, identity: &str, now: u64, decision: &str, reason: &str) -> Result<Applied, GwError> {
        let mut out = Applied::default();
        if action == IamAction::Escalate {
            self.journal(now, identity, action, decision, reason)?;
            return Ok(out);
        }
        let until = now + action.duration_secs();
        {
            let mut st = self.st.lock();
            let new = Posture { level: action.level(), until: Some(until), reason: reason.to_string(), decision: decision.to_string() };
            let replace = match st.posture.get(identity) {
                Some((cur, _)) if cur.until.map(|u| u > now).unwrap_or(true) => {
                    if new.level > cur.level {
                        Some(new)
                    } else if new.level == cur.level && cur.until.map(|u| u < until).unwrap_or(false) {
                        Some(Posture { until: Some(until), ..cur.clone() })
                    } else {
                        None // never lower, never shorten
                    }
                }
                _ => Some(new),
            };
            if let Some(p) = replace {
                st.posture.insert(identity.to_string(), (p, now));
            }
            out.posture = st.posture.get(identity).map(|(p, _)| p.clone());
        }
        if action.revokes_sessions() {
            let toks: Vec<Session> = {
                let st = self.st.lock();
                st.sessions.values().filter(|s| s.identity == identity).cloned().collect()
            };
            for s in toks {
                if self.brain_call(Operation::Write, "auth/token/revoke-accessor", json!({ "accessor": s.accessor })).is_ok() {
                    out.revoked_tokens += 1;
                }
                self.st.lock().sessions.remove(&s.token);
            }
        }
        if action.is_suspend() {
            let sid = {
                let mut st = self.st.lock();
                st.roles.get_mut(identity).and_then(|r| {
                    r.secret_accessor = None;
                    r.secret_id.take()
                })
            };
            if let Some(sid) = sid {
                if self.brain_call(Operation::Write, &format!("auth/approle/role/{identity}/secret-id/destroy"), json!({ "secret_id": sid })).is_ok() {
                    out.destroyed_secret_ids += 1;
                }
            }
        }
        self.journal(now, identity, action, decision, reason)?;
        Ok(out)
    }

    /// Human-only: lower a posture early. Journaled with the operator's name.
    pub fn lift(&self, identity: &str, operator: &str, now: u64) -> Result<(), GwError> {
        self.st.lock().posture.remove(identity);
        self.journal_raw(now, identity, "Lift", "human", &format!("lifted by {operator}"))
    }

    fn journal(&self, ts: u64, identity: &str, action: IamAction, decision: &str, reason: &str) -> Result<(), GwError> {
        self.journal_raw(ts, identity, action.name(), decision, reason)
    }

    fn journal_raw(&self, ts: u64, identity: &str, action: &str, decision: &str, reason: &str) -> Result<(), GwError> {
        let (seq, prev) = {
            let st = self.st.lock();
            (st.journal.len() as u64, st.journal.last().map(|j| j.hash.clone()).unwrap_or_else(|| "genesis".into()))
        };
        let body = json!({ "seq": seq, "ts": ts, "identity": identity, "action": action, "decision": decision, "reason": reason, "prev": prev });
        let hash = hex::encode(Sha256::digest(body.to_string().as_bytes()));
        let sig = self.brain_call(Operation::Write, "transit/sign/brain-decisions", json!({ "input": B64.encode(&hash) }))?.data.unwrap_or_default()["signature"].as_str().unwrap_or_default().to_string();
        self.st.lock().journal.push(JournalEntry { seq, ts, identity: identity.into(), action: action.into(), decision: decision.into(), reason: reason.into(), prev, hash, signature: sig });
        Ok(())
    }

    pub fn journal_entries(&self) -> Vec<JournalEntry> {
        self.st.lock().journal.clone()
    }

    /// Recompute the hash chain and verify every Transit signature.
    pub fn verify_journal(&self, entries: &[JournalEntry]) -> bool {
        let mut prev = "genesis".to_string();
        for (i, e) in entries.iter().enumerate() {
            let body = json!({ "seq": e.seq, "ts": e.ts, "identity": e.identity, "action": e.action, "decision": e.decision, "reason": e.reason, "prev": e.prev });
            let h = hex::encode(Sha256::digest(body.to_string().as_bytes()));
            if e.seq != i as u64 || e.prev != prev || e.hash != h {
                return false;
            }
            let ok = self
                .brain_call(Operation::Write, "transit/verify/brain-decisions", json!({ "input": B64.encode(&h), "signature": e.signature }))
                .ok()
                .and_then(|r| r.data)
                .map(|d| d["valid"] == true)
                .unwrap_or(false);
            if !ok {
                return false;
            }
            prev = h;
        }
        true
    }

    pub fn active_postures(&self, now: u64) -> Vec<(String, Posture)> {
        let st = self.st.lock();
        let mut v: Vec<_> = st.posture.iter().filter(|(_, (p, _))| p.until.map(|u| u > now).unwrap_or(true)).map(|(k, (p, _))| (k.clone(), p.clone())).collect();
        v.sort_by(|a, b| a.0.cmp(&b.0));
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gw() -> Gateway {
        let g = Gateway::new().unwrap();
        g.put_policy("app", r#"path "secret/data/app/*" { capabilities = ["create","read","update","list"] }"#).unwrap();
        g.put_secret("app/db", json!({"pw": "hunter2"})).unwrap();
        g.put_secret("tier0/keys", json!({"k": "x"})).unwrap();
        g.provision("svc-web", &["app"]).unwrap();
        g
    }

    #[test]
    fn static_policy_still_decides_without_a_posture() {
        let g = gw();
        let s = g.login("svc-web", "10.0.0.5", 100).unwrap();
        let r = g.authorize(&s.token, Op::Read, "secret/data/app/db", json!({}), "10.0.0.5", 101).unwrap();
        assert_eq!(r["data"]["pw"], "hunter2");
        assert!(g.authorize(&s.token, Op::Read, "secret/data/tier0/keys", json!({}), "10.0.0.5", 102).is_err(), "rbao ACL denies outside policy");
    }

    #[test]
    fn stepup_then_constrained_then_suspended_only_ever_go_up() {
        let g = gw();
        let s = g.login("svc-web", "10.0.0.5", 100).unwrap();
        g.apply(IamAction::StepUp, "svc-web", 110, "d1", "risk").unwrap();
        assert!(matches!(g.authorize(&s.token, Op::Read, "secret/data/app/db", json!({}), "10.0.0.5", 111), Err(GwError::StepUpRequired)));
        g.complete_step_up(&s.token, 112);
        assert!(g.authorize(&s.token, Op::Read, "secret/data/app/db", json!({}), "10.0.0.5", 113).is_ok());
        g.apply(IamAction::Constrain, "svc-web", 120, "d2", "risk").unwrap();
        assert!(g.authorize(&s.token, Op::Read, "secret/data/app/db", json!({}), "10.0.0.5", 121).is_ok(), "reads stay allowed");
        assert!(matches!(g.authorize(&s.token, Op::Write, "secret/data/app/db", json!({"data":{"pw":"z"}}), "10.0.0.5", 122), Err(GwError::Constrained)));
        // a weaker action afterwards must not lower the posture
        g.apply(IamAction::StepUp, "svc-web", 130, "d3", "again").unwrap();
        assert_eq!(g.posture("svc-web", 131).level, Level::Constrained);
        g.apply(IamAction::SuspendStandard, "svc-web", 140, "d4", "corroborated").unwrap();
        assert_eq!(g.posture("svc-web", 141).level, Level::Suspended);
        g.apply(IamAction::SuspendShort, "svc-web", 150, "d5", "shorter").unwrap();
        assert_eq!(g.posture("svc-web", 151).until, Some(140 + 7200), "never shortened");
    }

    #[test]
    fn suspension_revokes_tokens_destroys_secret_id_and_rotates_on_expiry() {
        let g = gw();
        let s = g.login("svc-web", "10.0.0.5", 100).unwrap();
        let a = g.apply(IamAction::SuspendShort, "svc-web", 200, "d1", "honey touch").unwrap();
        assert_eq!(a.revoked_tokens, 1);
        assert_eq!(a.destroyed_secret_ids, 1);
        assert!(g.authorize(&s.token, Op::Read, "secret/data/app/db", json!({}), "10.0.0.5", 201).is_err());
        assert!(matches!(g.login("svc-web", "10.0.0.5", 300), Err(GwError::Suspended(_))));
        let s2 = g.login("svc-web", "10.0.0.5", 200 + 901).expect("hold lapsed: fresh secret-id issued");
        assert_ne!(s2.token, s.token);
        assert!(g.authorize(&s2.token, Op::Read, "secret/data/app/db", json!({}), "10.0.0.5", 1_200).is_ok());
    }

    #[test]
    fn journal_is_signed_chained_and_tamper_evident() {
        let g = gw();
        g.login("svc-web", "10.0.0.5", 100).unwrap();
        g.apply(IamAction::StepUp, "svc-web", 110, "d1", "r1").unwrap();
        g.apply(IamAction::Escalate, "svc-web", 120, "d2", "r2").unwrap();
        let mut j = g.journal_entries();
        assert_eq!(j.len(), 2);
        assert!(g.verify_journal(&j));
        j[0].reason = "edited".into();
        assert!(!g.verify_journal(&j));
    }

    #[test]
    fn human_lift_is_the_only_way_down() {
        let g = gw();
        g.apply(IamAction::Constrain, "svc-web", 100, "d1", "r").unwrap();
        g.lift("svc-web", "analyst-1", 150).unwrap();
        assert_eq!(g.posture("svc-web", 151).level, Level::Normal);
        assert!(g.journal_entries().iter().any(|e| e.action == "Lift" && e.reason.contains("analyst-1")));
    }
}
