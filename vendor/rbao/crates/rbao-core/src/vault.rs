//! The vault: lifecycle (init / seal / unseal), request pipeline
//! (authenticate -> audit -> authorize -> route -> audit) and the built-in
//! `sys/`, `auth/token/` and `auth/userpass/` endpoints.
use crate::approle::AppRole;
use crate::audit::AuditBroker;
use crate::ceremony::Ceremony;
use crate::barrier::{Barrier, View};
use crate::engines::{self, bool_field, int_field, str_field, Engine};
use crate::error::{bad, Error, Result};
use crate::metrics::Metrics;
use crate::policy::{self, Acl, Policy};
use crate::storage::Backend;
use crate::token::{CreateParams, TokenEntry, TokenStore};
use crate::types::{AuthResponse, Operation, Request, Response};
use crate::userpass::{self, Userpass};
use crate::wrapping::WrapStore;
use crate::util::{now, parse_duration, rfc3339, rfc3339_now_nanos, str_list, uuid};
use parking_lot::{Mutex, RwLock};
use rbao_crypto::{aead, shamir, Key32};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use zeroize::Zeroizing;

/// Legacy (v0.1) storage keys, still read so existing stores keep working.
const SEAL_CONFIG: &str = "core/seal-config";
const ROOT_KEY: &str = "core/root-key";
/// Current single-record format: the seal configuration and the wrapped root key
/// live in ONE atomically-replaced entry, so a rekey can never leave the two
/// out of step.
const SEAL_RECORD: &str = "core/seal";

#[derive(Clone)]
pub enum SealMode {
    /// Operator-held Shamir shares.
    Shamir,
    /// Auto-unseal from a 32-byte key supplied at startup (file/env/KMS-fetched).
    Static(Key32),
}

#[derive(Clone)]
pub struct Config {
    pub default_ttl: i64,
    pub max_ttl: i64,
    pub seal: SealMode,
}

impl Default for Config {
    fn default() -> Self {
        Config { default_ttl: 32 * 86400, max_ttl: 32 * 86400, seal: SealMode::Shamir }
    }
}

#[derive(Serialize, Deserialize, Clone)]
pub struct SealConfig {
    pub shares: u8,
    pub threshold: u8,
    pub mode: String,
}

/// The root key, AEAD-wrapped under the unseal key, plus how that key is held.
#[derive(Serialize, Deserialize, Clone)]
pub struct SealRecord {
    pub config: SealConfig,
    /// hex of `aead::seal(unseal_key, ROOT_KEY, root_key)`
    pub wrapped_root: String,
}

pub struct InitResult {
    pub root_token: String,
    /// Hex-encoded Shamir shares (empty with static seal).
    pub shares: Vec<String>,
    pub threshold: u8,
}

#[derive(Debug, Clone, Serialize)]
pub struct SealStatus {
    pub initialized: bool,
    pub sealed: bool,
    pub t: u8,
    pub n: u8,
    pub progress: usize,
    pub version: &'static str,
}

#[derive(Serialize, Deserialize, Clone)]
struct MountDisk {
    kind: String,
    uuid: String,
    description: String,
}

pub(crate) struct Mount {
    disk: MountDisk,
    engine: Arc<dyn Engine>,
}

pub(crate) struct Unsealed {
    pub(crate) tokens: TokenStore,
    pub(crate) userpass: Userpass,
    pub(crate) approle: AppRole,
    pub(crate) wraps: WrapStore,
    pub(crate) mounts: RwLock<BTreeMap<String, Arc<Mount>>>,
    pub(crate) policies: RwLock<HashMap<String, Arc<Policy>>>,
    pub(crate) policy_view: View,
    pub(crate) mount_view: View,
}

pub struct Vault {
    pub(crate) barrier: Arc<Barrier>,
    pub(crate) cfg: Config,
    progress: Mutex<Vec<Vec<u8>>>,
    state: RwLock<Option<Arc<Unsealed>>>,
    audit: Arc<AuditBroker>,
    pub(crate) ceremony: Mutex<Option<Ceremony>>,
    pub(crate) rollbacks: Mutex<HashMap<String, crate::ceremony::Rollback>>,
    pub(crate) metrics: crate::metrics::Metrics,
}

pub fn normalize_path(p: &str) -> Result<String> {
    let p = p.strip_prefix('/').unwrap_or(p);
    if p.is_empty() || p.len() > 1024 || p.chars().any(|c| c.is_control()) {
        return bad("invalid path");
    }
    let body = p.strip_suffix('/').unwrap_or(p);
    for seg in body.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return bad("invalid path");
        }
    }
    Ok(p.to_string())
}

fn valid_policy_name(n: &str) -> Result<()> {
    if n.is_empty() || n.len() > 64 || !n.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_') {
        return bad("policy name must be 1-64 chars of [a-z0-9_-]");
    }
    Ok(())
}

impl Vault {
    pub fn new(backend: Arc<dyn Backend>, cfg: Config) -> Arc<Vault> {
        Arc::new(Vault {
            barrier: Arc::new(Barrier::new(backend)),
            cfg,
            progress: Mutex::new(Vec::new()),
            state: RwLock::new(None),
            audit: Arc::new(AuditBroker::default()),
            ceremony: Mutex::new(None),
            rollbacks: Mutex::new(HashMap::new()),
            metrics: Default::default(),
        })
    }

    pub fn audit(&self) -> &Arc<AuditBroker> {
        &self.audit
    }

    // ------------------------------------------------------------ lifecycle

    pub fn initialized(&self) -> Result<bool> {
        self.barrier.initialized()
    }
    pub fn is_sealed(&self) -> bool {
        self.state.read().is_none()
    }

    pub fn seal_status(&self) -> Result<SealStatus> {
        let initialized = self.initialized()?;
        let (t, n) = if initialized { self.seal_config()?.map(|c| (c.threshold, c.shares)).unwrap_or((0, 0)) } else { (0, 0) };
        Ok(SealStatus { initialized, sealed: self.is_sealed(), t, n, progress: self.progress.lock().len(), version: env!("CARGO_PKG_VERSION") })
    }

    fn seal_config(&self) -> Result<Option<SealConfig>> {
        Ok(self.read_seal()?.map(|r| r.config))
    }

    /// Read the seal record, falling back to the legacy two-key layout.
    pub(crate) fn read_seal(&self) -> Result<Option<SealRecord>> {
        let be = self.barrier.backend();
        if let Some(b) = be.get(SEAL_RECORD)? {
            return Ok(Some(serde_json::from_slice(&b)?));
        }
        let (Some(cfg), Some(blob)) = (be.get(SEAL_CONFIG)?, be.get(ROOT_KEY)?) else { return Ok(None) };
        Ok(Some(SealRecord { config: serde_json::from_slice(&cfg)?, wrapped_root: hex::encode(blob) }))
    }

    pub(crate) fn write_seal(&self, r: &SealRecord) -> Result<()> {
        self.barrier.backend().put(SEAL_RECORD, &serde_json::to_vec(r)?)
    }

    /// Initialize a fresh vault. The vault is left sealed; with Shamir sealing
    /// the caller must distribute the returned shares.
    pub fn init(&self, shares: u8, threshold: u8) -> Result<InitResult> {
        if self.initialized()? {
            return Err(Error::AlreadyInitialized);
        }
        let (unseal_key, share_hex, shares, threshold, mode) = match &self.cfg.seal {
            SealMode::Static(k) => (k.clone(), vec![], 0u8, 0u8, "static"),
            SealMode::Shamir => {
                if shares == 0 || threshold == 0 || threshold > shares {
                    return bad("require 1 <= secret_threshold <= secret_shares <= 255");
                }
                let uk = Key32::generate()?;
                let sh: Vec<String> = if shares == 1 && threshold == 1 {
                    vec![hex::encode(uk.as_bytes())]
                } else {
                    shamir::split(uk.as_bytes(), shares as usize, threshold as usize)?.iter().map(hex::encode).collect()
                };
                (uk, sh, shares, threshold, "shamir")
            }
        };
        let root = Key32::generate()?;
        let be = self.barrier.backend();
        let _ = be;
        self.write_seal(&SealRecord {
            config: SealConfig { shares, threshold, mode: mode.into() },
            wrapped_root: hex::encode(aead::seal(&unseal_key, ROOT_KEY.as_bytes(), root.as_bytes())?),
        })?;
        self.barrier.initialize(&root)?;
        self.barrier.unseal(&root)?;
        let st = self.post_unseal(true)?;
        let (tok, _) = st.tokens.create(
            CreateParams { policies: vec!["root".into()], display_name: "root".into(), ttl: Some(0), allow_eternal: true, path: "sys/init".into(), ..Default::default() },
            None,
        )?;
        self.seal();
        Ok(InitResult { root_token: tok, shares: share_hex, threshold })
    }

    /// Submit one Shamir share. Returns status; unseals when quorum is reached.
    pub fn unseal_share(&self, share_hex: &str) -> Result<SealStatus> {
        if !self.initialized()? {
            return Err(Error::NotInitialized);
        }
        if !self.is_sealed() {
            return self.seal_status();
        }
        let cfg = self.seal_config()?.ok_or(Error::NotInitialized)?;
        if cfg.mode != "shamir" {
            return bad("this vault uses auto-unseal; no shares are accepted");
        }
        let share = Zeroizing::new(hex::decode(share_hex.trim()).map_err(|_| Error::BadRequest("share must be hex".into()))?);
        if share.len() < 2 || share.len() > 128 {
            return bad("malformed share");
        }
        let mut prog = self.progress.lock();
        if let Some(first) = prog.first() {
            if first.len() != share.len() {
                prog.clear();
                return bad("share length mismatch; unseal progress reset");
            }
        }
        if !prog.iter().any(|s| s.last() == share.last()) {
            prog.push(share.to_vec());
        }
        if prog.len() < cfg.threshold as usize {
            drop(prog);
            return self.seal_status();
        }
        let shares: Vec<Vec<u8>> = std::mem::take(&mut *prog);
        drop(prog);
        let key_bytes = if cfg.threshold == 1 { Zeroizing::new(shares[0].clone()) } else { Zeroizing::new(shamir::combine(&shares).map_err(|_| Error::InvalidKey)?) };
        let mut shares = shares;
        for s in shares.iter_mut() {
            zeroize::Zeroize::zeroize(s);
        }
        let uk = Key32::from_slice(&key_bytes).map_err(|_| Error::InvalidKey)?;
        self.unseal_with(&uk)?;
        self.seal_status()
    }

    /// Auto-unseal using the configured static key.
    pub fn auto_unseal(&self) -> Result<()> {
        let SealMode::Static(k) = &self.cfg.seal else { return bad("not configured for auto-unseal") };
        if !self.initialized()? || !self.is_sealed() {
            return Ok(());
        }
        self.unseal_with(&k.clone())
    }

    fn unseal_with(&self, unseal_key: &Key32) -> Result<()> {
        let rec = self.read_seal()?.ok_or(Error::NotInitialized)?;
        let blob = hex::decode(&rec.wrapped_root).map_err(|_| Error::Internal("corrupt seal record".into()))?;
        let root_bytes = Zeroizing::new(aead::open(unseal_key, ROOT_KEY.as_bytes(), &blob).map_err(|_| Error::InvalidKey)?);
        let root = Key32::from_slice(&root_bytes).map_err(|_| Error::InvalidKey)?;
        self.barrier.unseal(&root)?;
        match self.post_unseal(false) {
            Ok(_) => Ok(()),
            Err(e) => {
                self.barrier.seal();
                Err(e)
            }
        }
    }

    pub fn seal(&self) {
        *self.state.write() = None;
        self.barrier.seal();
        self.audit.set_salt(None);
        self.progress.lock().clear();
    }

    fn post_unseal(&self, first: bool) -> Result<Arc<Unsealed>> {
        let barrier = self.barrier.clone();
        // Audit salt.
        let salt = match barrier.get("sys/audit/salt")? {
            Some(s) => s,
            None => {
                let s = rbao_crypto::random_bytes(32)?;
                barrier.put("sys/audit/salt", &s)?;
                s
            }
        };
        self.audit.set_salt(Some(salt));
        let policy_view = View::new(barrier.clone(), "sys/policy");
        if policy_view.get("default")?.is_none() {
            policy_view.put("default", policy::DEFAULT_POLICY.as_bytes())?;
        }
        let mount_view = View::new(barrier.clone(), "sys/mounts-table");
        let mut disk: BTreeMap<String, MountDisk> = mount_view.get_json("table")?.unwrap_or_default();
        if disk.is_empty() && first {
            disk.insert("secret/".into(), MountDisk { kind: "kv".into(), uuid: uuid(), description: "key/value secret storage".into() });
            mount_view.put_json("table", &disk)?;
        }
        let mut mounts = BTreeMap::new();
        for (p, m) in disk {
            let engine: Arc<dyn Engine> = Arc::from(engines::new_engine(&m.kind)?);
            mounts.insert(p, Arc::new(Mount { disk: m, engine }));
        }
        let st = Arc::new(Unsealed {
            tokens: TokenStore::new(barrier.clone(), self.cfg.default_ttl, self.cfg.max_ttl),
            userpass: Userpass::new(barrier.clone())?,
            approle: AppRole::new(barrier.clone()),
            wraps: WrapStore::new(barrier.clone()),
            mounts: RwLock::new(mounts),
            policies: RwLock::new(HashMap::new()),
            policy_view,
            mount_view,
        });
        *self.state.write() = Some(st.clone());
        Ok(st)
    }

    /// Periodic maintenance (call about once a minute).
    pub fn sweep(&self) -> Result<usize> {
        match self.state.read().clone() {
            Some(st) => Ok(st.tokens.sweep_expired()? + st.wraps.sweep()? + st.approle.tidy()?),
            None => Ok(0),
        }
    }

    // ------------------------------------------------------------- pipeline

    fn state(&self) -> Result<Arc<Unsealed>> {
        self.state.read().clone().ok_or(Error::Sealed)
    }

    /// Paths reachable without a client token: logins, wrapping-token redemption
    /// (the wrapping token is the credential) and share-driven root generation
    /// (the unseal shares are the credential).
    fn is_unauthenticated(path: &str) -> bool {
        path.starts_with("auth/userpass/login/")
            || path == "auth/approle/login"
            || matches!(path.trim_end_matches('/'), "sys/wrapping/unwrap" | "sys/wrapping/lookup" | "sys/wrapping/rewrap")
            || path.starts_with("sys/generate-root")
    }

    pub fn handle(&self, mut req: Request) -> Result<Response> {
        Metrics::inc(&self.metrics.requests);
        let r = self.handle_inner(&mut req);
        match &r {
            Err(Error::PermissionDenied) => Metrics::inc(&self.metrics.permission_denied),
            Err(Error::Unauthenticated) => Metrics::inc(&self.metrics.unauthenticated),
            Err(Error::AuditFailed) => Metrics::inc(&self.metrics.audit_failures),
            Err(Error::Storage(_) | Error::Internal(_)) => Metrics::inc(&self.metrics.errors),
            _ => {}
        }
        r
    }

    fn handle_inner(&self, req: &mut Request) -> Result<Response> {
        req.path = normalize_path(&req.path)?;
        let st = self.state()?;
        let request_id = uuid();
        req.id = request_id.clone();

        let entry = if Self::is_unauthenticated(&req.path) {
            None
        } else {
            let tok = req.token.as_deref().ok_or(Error::Unauthenticated)?;
            Some(st.tokens.authenticate_from(tok, req.remote_addr.as_deref())?)
        };

        // 1. audit the request *before* doing anything (fail closed).
        self.audit_request(&request_id, entry.as_ref(), req)?;

        // 2. authorize + execute (+ wrap), then audit the outcome.
        let routed = self.authorize_and_route(&st, entry.as_ref(), req);
        // Remember any credential minted by this request *before* wrapping hides it.
        let minted = routed.as_ref().ok().and_then(|r| r.auth.as_ref().map(|a| a.client_token.clone()));
        let result = routed.and_then(|r| self.maybe_wrap(&st, req, r));
        let wrapped = result.as_ref().ok().and_then(|r| r.wrap_info.as_ref().map(|w| w.token.clone()));
        let result = result.map(|mut r| {
            r.request_id = request_id.clone();
            r
        });

        // 3. audit the response; if it cannot be recorded, withhold it and undo its effects.
        let audited = self.audit_response(&request_id, entry.as_ref(), req, &result);
        let rollback = self.rollbacks.lock().remove(&request_id);
        if audited.is_err() {
            if let Some(t) = minted {
                let _ = st.tokens.revoke(&t); // don't leak an unaudited credential
            }
            if let Some(w) = wrapped {
                let _ = st.wraps.discard(&w);
            }
            match rollback {
                Some(crate::ceremony::Rollback::RestoreSeal(rec)) => {
                    let _ = self.write_seal(&rec);
                }
                Some(crate::ceremony::Rollback::RevokeToken(t)) => {
                    let _ = st.tokens.revoke(&t);
                }
                None => {}
            }
            return Err(Error::AuditFailed);
        }
        result
    }

    fn audit_actor(&self, e: Option<&TokenEntry>) -> Value {
        match e {
            Some(e) => json!({"accessor": self.audit.hash_str(&e.accessor), "display_name": e.display_name, "policies": e.policies}),
            None => Value::Null,
        }
    }

    fn audit_request(&self, id: &str, e: Option<&TokenEntry>, req: &Request) -> Result<()> {
        if !self.audit.enabled() {
            return Ok(());
        }
        let mut m = Map::new();
        m.insert("time".into(), json!(rfc3339_now_nanos()));
        m.insert("type".into(), json!("request"));
        m.insert("request_id".into(), json!(id));
        m.insert("auth".into(), self.audit_actor(e));
        m.insert(
            "request".into(),
            json!({"operation": req.op.as_str(), "path": req.path, "remote_address": req.remote_addr, "data": self.audit.hash_value(&Value::Object(req.data.clone()))}),
        );
        self.audit.log(m)
    }

    fn audit_response(&self, id: &str, e: Option<&TokenEntry>, req: &Request, res: &Result<Response>) -> Result<()> {
        if !self.audit.enabled() {
            return Ok(());
        }
        let mut m = Map::new();
        m.insert("time".into(), json!(rfc3339_now_nanos()));
        m.insert("type".into(), json!("response"));
        m.insert("request_id".into(), json!(id));
        m.insert("auth".into(), self.audit_actor(e));
        m.insert("request".into(), json!({"operation": req.op.as_str(), "path": req.path}));
        let resp = match res {
            Ok(r) => json!({
                "data": r.data.as_ref().map(|d| self.audit.hash_value(d)),
                "auth": r.auth.as_ref().map(|a| json!({"client_token": self.audit.hash_str(&a.client_token), "accessor": self.audit.hash_str(&a.accessor), "policies": a.policies})),
                "wrap_info": r.wrap_info.as_ref().map(|w| json!({"token": self.audit.hash_str(&w.token), "accessor": self.audit.hash_str(&w.accessor), "ttl": w.ttl, "creation_path": w.creation_path})),
            }),
            Err(err) => json!({"error": err.to_string()}),
        };
        m.insert("response".into(), resp);
        self.audit.log(m)
    }

    fn policy_get(&self, st: &Unsealed, name: &str) -> Result<Option<Arc<Policy>>> {
        if let Some(p) = st.policies.read().get(name) {
            return Ok(Some(p.clone()));
        }
        let Some(raw) = st.policy_view.get(name)? else { return Ok(None) };
        let text = String::from_utf8(raw).map_err(|_| Error::Internal("corrupt policy".into()))?;
        let p = Arc::new(Policy::parse(name, &text)?);
        st.policies.write().insert(name.to_string(), p.clone());
        Ok(Some(p))
    }

    fn acl_for(&self, st: &Unsealed, e: &TokenEntry) -> Result<Acl> {
        let mut pols = Vec::new();
        for n in &e.policies {
            if n == "root" {
                continue;
            }
            if let Some(p) = self.policy_get(st, n)? {
                pols.push(p);
            }
        }
        Ok(Acl::new(e.is_root(), pols))
    }

    fn find_mount(&self, st: &Unsealed, path: &str) -> Option<(Arc<Mount>, String)> {
        let mounts = st.mounts.read();
        let mut best: Option<(&String, &Arc<Mount>)> = None;
        for (mp, m) in mounts.iter() {
            if (path.starts_with(mp.as_str()) || format!("{path}/") == *mp) && best.is_none_or(|(b, _)| mp.len() > b.len()) {
                best = Some((mp, m));
            }
        }
        best.map(|(mp, m)| (m.clone(), path.get(mp.len()..).unwrap_or("").to_string()))
    }

    fn view_for(&self, m: &Mount) -> View {
        View::new(self.barrier.clone(), format!("logical/{}", m.disk.uuid))
    }

    fn resolve_op(&self, st: &Unsealed, req: &Request) -> Result<Operation> {
        if req.op != Operation::Write {
            return Ok(req.op);
        }
        let p = req.path.as_str();
        let exists: Option<bool> = if let Some(n) = p.strip_prefix("sys/policies/acl/") {
            Some(st.policy_view.get(n)?.is_some() || n == "root")
        } else if let Some(n) = p.strip_prefix("auth/userpass/users/") {
            Some(st.userpass.exists(n)?)
        } else if let Some(n) = p.strip_prefix("auth/approle/role/").filter(|n| !n.contains('/')) {
            Some(st.approle.role_exists(n)?)
        } else if let Some(n) = p.strip_prefix("sys/mounts/") {
            Some(st.mounts.read().contains_key(&format!("{}/", n.trim_end_matches('/'))))
        } else if p.starts_with("sys/") || p.starts_with("auth/") {
            None
        } else if let Some((m, rest)) = self.find_mount(st, p) {
            m.engine.exists(&self.view_for(&m), &rest)?
        } else {
            None
        };
        Ok(match exists {
            Some(true) => Operation::Update,
            Some(false) => Operation::Create,
            None => Operation::Write,
        })
    }

    fn authorize_and_route(&self, st: &Arc<Unsealed>, entry: Option<&TokenEntry>, req: &mut Request) -> Result<Response> {
        let mut acl = None;
        if let Some(e) = entry {
            let a = self.acl_for(st, e)?;
            let op = self.resolve_op(st, req)?;
            if req.path == "sys/wrapping/wrap" && req.wrap_ttl.is_none() {
                req.wrap_ttl = Some(300);
            }
            if !a.check(&req.path, op, &req.data, req.wrap_ttl) {
                return Err(Error::PermissionDenied);
            }
            req.op = op;
            acl = Some(a);
        }
        let path = req.path.clone();
        if path.starts_with("sys/") {
            return self.sys(st, entry, acl.as_ref(), req);
        }
        if let Some(rest) = path.strip_prefix("auth/token/") {
            return self.token_endpoints(st, entry.ok_or(Error::Unauthenticated)?, acl.as_ref().expect("acl"), rest, req);
        }
        if let Some(rest) = path.strip_prefix("auth/userpass/") {
            return self.userpass_endpoints(st, entry, rest, req);
        }
        if let Some(rest) = path.strip_prefix("auth/approle/") {
            return self.approle_endpoints(st, entry, rest, req);
        }
        if path == "cubbyhole" || path.starts_with("cubbyhole/") {
            return self.cubbyhole_endpoints(st, entry.ok_or(Error::Unauthenticated)?, path.strip_prefix("cubbyhole/").unwrap_or(""), req);
        }
        let (m, rest) = self.find_mount(st, &path).ok_or_else(|| Error::NotFound("no handler for route".into()))?;
        m.engine.handle(&self.view_for(&m), req.op, &rest, &req.data)
    }

    // -------------------------------------------------------- auth/token/*

    pub(crate) fn token_response(&self, tok: String, e: &TokenEntry) -> Response {
        let lease = e.expire_time.map(|x| (x - now()).max(0)).unwrap_or(0);
        Response {
            auth: Some(AuthResponse {
                client_token: tok,
                accessor: e.accessor.clone(),
                policies: e.policies.clone(),
                token_policies: e.policies.clone(),
                metadata: e.meta.clone(),
                lease_duration: lease,
                renewable: e.renewable,
                orphan: e.orphan,
                num_uses: e.num_uses,
            }),
            lease_duration: lease,
            renewable: e.renewable,
            ..Default::default()
        }
    }

    fn lookup_json(e: &TokenEntry) -> Value {
        json!({
            "accessor": e.accessor, "policies": e.policies, "display_name": e.display_name, "meta": e.meta,
            "creation_time": e.creation_time, "creation_time_rfc3339": rfc3339(e.creation_time),
            "ttl": e.expire_time.map(|x| (x - now()).max(0)).unwrap_or(0),
            "expire_time": e.expire_time.map(rfc3339), "explicit_max_ttl": e.explicit_max_ttl,
            "renewable": e.renewable, "num_uses": e.num_uses, "orphan": e.orphan, "path": e.path,
        })
    }

    fn token_endpoints(&self, st: &Unsealed, me: &TokenEntry, acl: &Acl, rest: &str, req: &Request) -> Result<Response> {
        let d = &req.data;
        let my_tok = req.token.clone().unwrap_or_default();
        match (rest, req.op) {
            ("create", Operation::Write | Operation::Create | Operation::Update) => {
                let requested = str_list(d, "policies")?;
                let no_default = bool_field(d, "no_default_policy")?.unwrap_or(false);
                let mut pols = match requested {
                    Some(p) => p,
                    None => me.policies.clone(),
                };
                for p in &pols {
                    valid_policy_name_or_root(p)?;
                }
                if !me.is_root() {
                    for p in &pols {
                        if !me.policies.contains(p) && p != "default" {
                            return Err(Error::PermissionDenied); // no privilege escalation
                        }
                    }
                }
                if !no_default && !pols.iter().any(|p| p == "default") {
                    pols.push("default".into());
                }
                pols.sort();
                pols.dedup();
                let orphan = bool_field(d, "no_parent")?.unwrap_or(false);
                if orphan && !me.is_root() && !acl.capabilities("auth/token/create").contains(&"sudo") {
                    return Err(Error::PermissionDenied);
                }
                let ttl = d.get("ttl").map(parse_duration).transpose()?;
                let mut meta = BTreeMap::new();
                if let Some(Value::Object(m)) = d.get("meta") {
                    for (k, v) in m {
                        meta.insert(k.clone(), v.as_str().unwrap_or_default().to_string());
                    }
                }
                let bound_cidrs = str_list(d, "bound_cidrs")?.unwrap_or_default();
                crate::util::parse_cidr_list(&bound_cidrs)?;
                let p = CreateParams {
                    bound_cidrs,
                    policies: pols,
                    display_name: format!("token-{}", str_field(d, "display_name")?.unwrap_or("")).trim_end_matches('-').to_string(),
                    meta,
                    ttl,
                    explicit_max_ttl: d.get("explicit_max_ttl").map(parse_duration).transpose()?.unwrap_or(0),
                    renewable: bool_field(d, "renewable")?.unwrap_or(true),
                    num_uses: int_field(d, "num_uses")?.unwrap_or(0).max(0),
                    orphan,
                    path: "auth/token/create".into(),
                    allow_eternal: false,
                };
                let (tok, e) = st.tokens.create(p, Some(me))?;
                Ok(self.token_response(tok, &e))
            }
            ("lookup-self", Operation::Read) => Ok(Response::data(Self::lookup_json(&st.tokens.lookup(&my_tok).or_else(|_| Ok::<_, Error>(me.clone()))?))),
            ("lookup", Operation::Write | Operation::Create | Operation::Update) => {
                let t = str_field(d, "token")?.ok_or_else(|| Error::BadRequest("'token' is required".into()))?;
                Ok(Response::data(Self::lookup_json(&st.tokens.lookup(t)?)))
            }
            ("lookup-accessor", Operation::Write | Operation::Create | Operation::Update) => {
                let a = str_field(d, "accessor")?.ok_or_else(|| Error::BadRequest("'accessor' is required".into()))?;
                Ok(Response::data(Self::lookup_json(&st.tokens.lookup_accessor(a)?)))
            }
            ("renew-self", Operation::Write | Operation::Create | Operation::Update) => {
                let inc = d.get("increment").map(parse_duration).transpose()?;
                let e = st.tokens.renew(&my_tok, inc)?;
                Ok(self.token_response(my_tok, &e))
            }
            ("revoke-self", Operation::Write | Operation::Create | Operation::Update) => {
                st.tokens.revoke(&my_tok)?;
                Ok(Response::empty())
            }
            ("revoke", Operation::Write | Operation::Create | Operation::Update) => {
                let t = str_field(d, "token")?.ok_or_else(|| Error::BadRequest("'token' is required".into()))?;
                st.tokens.revoke(t)?;
                Ok(Response::empty())
            }
            ("revoke-accessor", Operation::Write | Operation::Create | Operation::Update) => {
                let a = str_field(d, "accessor")?.ok_or_else(|| Error::BadRequest("'accessor' is required".into()))?;
                st.tokens.revoke_accessor(a)?;
                Ok(Response::empty())
            }
            ("accessors" | "accessors/", Operation::List) => Ok(Response::data(json!({"keys": st.tokens.list_accessors()?}))),
            _ => Err(Error::NotFound("unsupported path".into())),
        }
    }

    // ---------------------------------------------------- auth/userpass/*

    fn userpass_endpoints(&self, st: &Unsealed, caller: Option<&TokenEntry>, rest: &str, req: &Request) -> Result<Response> {
        let d = &req.data;
        let write = matches!(req.op, Operation::Write | Operation::Create | Operation::Update);
        if let Some(name) = rest.strip_prefix("login/") {
            if !write {
                return Err(Error::NotFound("unsupported path".into()));
            }
            let pass = str_field(d, "password")?.ok_or_else(|| Error::BadRequest("'password' is required".into()))?;
            let u = st.userpass.login(name, pass).inspect_err(|_| Metrics::inc(&self.metrics.login_failures))?;
            let mut pols = u.policies.clone();
            pols.push("default".into());
            pols.sort();
            pols.dedup();
            let uname = userpass::valid_username(name)?;
            let (tok, e) = st.tokens.create(
                CreateParams {
                    policies: pols,
                    display_name: format!("userpass-{uname}"),
                    ttl: if u.ttl > 0 { Some(u.ttl) } else { None },
                    renewable: true,
                    orphan: true,
                    path: format!("auth/userpass/login/{uname}"),
                    meta: BTreeMap::from([("username".to_string(), uname)]),
                    ..Default::default()
                },
                None,
            )?;
            return Ok(self.token_response(tok, &e));
        }
        match (rest, req.op) {
            ("users" | "users/", Operation::List) => Ok(Response::data(json!({"keys": st.userpass.list()?}))),
            (r, _) if r.starts_with("users/") => {
                let name = &r["users/".len()..];
                match req.op {
                    _ if write => {
                        let pols = str_list(d, "policies")?.unwrap_or_default();
                        for p in &pols {
                            valid_policy_name_or_root(p)?;
                            if p == "root" && !caller.is_some_and(|c| c.is_root()) {
                                return Err(Error::PermissionDenied); // no minting root via userpass
                            }
                        }
                        let ttl = d.get("ttl").map(parse_duration).transpose()?.unwrap_or(0);
                        st.userpass.put(name, str_field(d, "password")?, pols, ttl)?;
                        Ok(Response::empty())
                    }
                    Operation::Read => {
                        let u = st.userpass.get(name)?.ok_or_else(|| Error::NotFound("user not found".into()))?;
                        Ok(Response::data(json!({"policies": u.policies, "ttl": u.ttl})))
                    }
                    Operation::Delete => {
                        st.userpass.delete(name)?;
                        Ok(Response::empty())
                    }
                    _ => Err(Error::NotFound("unsupported path".into())),
                }
            }
            _ => Err(Error::NotFound("unsupported path".into())),
        }
    }

    // ---------------------------------------------------------------- sys/*

    fn sys(&self, st: &Arc<Unsealed>, entry: Option<&TokenEntry>, acl: Option<&Acl>, req: &Request) -> Result<Response> {
        let rest = req.path.strip_prefix("sys/").unwrap_or("");
        let d = &req.data;
        let write = matches!(req.op, Operation::Write | Operation::Create | Operation::Update);
        match rest {
            "seal" if write => {
                self.seal();
                Ok(Response::empty())
            }
            "rotate" if write => {
                let term = self.barrier.rotate()?;
                Ok(Response::data(json!({"term": term})))
            }
            "rewrap" if write => Ok(Response::data(json!({"rewrapped": self.barrier.rewrap_all()?}))),
            "key-status" if req.op == Operation::Read => {
                let k = self.barrier.active_key_info()?;
                Ok(Response::data(json!({"term": k.term, "install_time": rfc3339(k.install_time)})))
            }
            r if r.starts_with("wrapping/") => self.wrapping_endpoints(st, &r["wrapping/".len()..], req),
            r if r.starts_with("rekey/") || r.starts_with("generate-root/") => self.ceremony_endpoints(st, r, req),
            "metrics" if req.op == Operation::Read => Ok(Response::data(self.metrics.snapshot())),
            "audit" if req.op == Operation::Read => Ok(Response::data(json!({"devices": self.audit.sink_names()}))),
            "capabilities-self" if write => {
                let acl = acl.ok_or(Error::Unauthenticated)?;
                let _ = entry;
                let paths: Vec<String> = match (str_list(d, "paths")?, str_field(d, "path")?) {
                    (Some(p), _) if !p.is_empty() => p,
                    (_, Some(p)) => vec![p.to_string()],
                    _ => return bad("'paths' is required"),
                };
                let mut out = Map::new();
                for p in &paths {
                    let np = normalize_path(p)?;
                    out.insert(p.clone(), json!(acl.capabilities(&np)));
                }
                let first = out.values().next().cloned().unwrap_or(Value::Null);
                out.insert("capabilities".into(), first);
                Ok(Response::data(Value::Object(out)))
            }
            "policies/acl" | "policies/acl/" if req.op == Operation::List => {
                let mut keys = st.policy_view.list("")?;
                keys.push("root".into());
                keys.sort();
                Ok(Response::data(json!({"keys": keys})))
            }
            "mounts" if req.op == Operation::Read => {
                let m: Map<String, Value> = st
                    .mounts
                    .read()
                    .iter()
                    .map(|(p, m)| (p.clone(), json!({"type": m.disk.kind, "description": m.disk.description, "uuid": m.disk.uuid})))
                    .collect();
                Ok(Response::data(Value::Object(m)))
            }
            r if r.starts_with("policies/acl/") => {
                let name = &r["policies/acl/".len()..];
                valid_policy_name(name)?;
                match req.op {
                    _ if write => {
                        if name == "root" {
                            return bad("the root policy cannot be modified");
                        }
                        let text = str_field(d, "policy")?.ok_or_else(|| Error::BadRequest("'policy' is required".into()))?;
                        Policy::parse(name, text)?; // validate before persisting
                        st.policy_view.put(name, text.as_bytes())?;
                        st.policies.write().clear();
                        Ok(Response::empty())
                    }
                    Operation::Read => {
                        if name == "root" {
                            return Ok(Response::data(json!({"name": "root", "policy": ""})));
                        }
                        let raw = st.policy_view.get(name)?.ok_or_else(|| Error::NotFound("policy not found".into()))?;
                        Ok(Response::data(json!({"name": name, "policy": String::from_utf8_lossy(&raw)})))
                    }
                    Operation::Delete => {
                        if name == "root" || name == "default" {
                            return bad("this policy cannot be deleted");
                        }
                        st.policy_view.delete(name)?;
                        st.policies.write().clear();
                        Ok(Response::empty())
                    }
                    _ => Err(Error::NotFound("unsupported path".into())),
                }
            }
            r if r.starts_with("mounts/") => {
                let raw = r["mounts/".len()..].trim_end_matches('/');
                let mp = self.valid_mount_path(raw)?;
                match req.op {
                    _ if write => {
                        let kind = str_field(d, "type")?.ok_or_else(|| Error::BadRequest("'type' is required".into()))?;
                        let engine: Arc<dyn Engine> = Arc::from(engines::new_engine(kind)?);
                        let mut mounts = st.mounts.write();
                        if mounts.keys().any(|k| k.starts_with(&mp) || mp.starts_with(k.as_str())) {
                            return bad("path is already in use or overlaps an existing mount");
                        }
                        let disk = MountDisk { kind: engine.kind().to_string(), uuid: uuid(), description: str_field(d, "description")?.unwrap_or("").to_string() };
                        mounts.insert(mp.clone(), Arc::new(Mount { disk, engine }));
                        let table: BTreeMap<String, MountDisk> = mounts.iter().map(|(k, v)| (k.clone(), v.disk.clone())).collect();
                        if let Err(e) = st.mount_view.put_json("table", &table) {
                            mounts.remove(&mp);
                            return Err(e);
                        }
                        Ok(Response::empty())
                    }
                    Operation::Delete => {
                        let mut mounts = st.mounts.write();
                        let m = mounts.get(&mp).cloned().ok_or_else(|| Error::NotFound("no such mount".into()))?;
                        let mut next = mounts.clone();
                        next.remove(&mp);
                        let table: BTreeMap<String, MountDisk> = next.iter().map(|(k, v)| (k.clone(), v.disk.clone())).collect();
                        st.mount_view.put_json("table", &table)?; // unreference, then wipe data
                        *mounts = next;
                        self.view_for(&m).delete_all()?;
                        Ok(Response::empty())
                    }
                    Operation::Read => {
                        let mounts = st.mounts.read();
                        let m = mounts.get(&mp).ok_or_else(|| Error::NotFound("no such mount".into()))?;
                        Ok(Response::data(json!({"type": m.disk.kind, "description": m.disk.description, "uuid": m.disk.uuid})))
                    }
                    _ => Err(Error::NotFound("unsupported path".into())),
                }
            }
            _ => Err(Error::NotFound("unsupported path".into())),
        }
    }

    fn valid_mount_path(&self, raw: &str) -> Result<String> {
        let norm = normalize_path(raw)?;
        let first = norm.split('/').next().unwrap_or("");
        if matches!(first, "sys" | "auth" | "cubbyhole" | "identity") {
            return bad("path is reserved");
        }
        if !norm.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_-/".contains(&b)) {
            return bad("mount path may contain only [a-z0-9_-/]");
        }
        Ok(format!("{}/", norm.trim_end_matches('/')))
    }
}

fn valid_policy_name_or_root(n: &str) -> Result<()> {
    if n == "root" {
        return Ok(());
    }
    valid_policy_name(n)
}
