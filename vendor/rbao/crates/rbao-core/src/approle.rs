//! AppRole: machine authentication with a two-part credential.
//!
//! A *role* carries policies and token settings and has a stable, non-secret
//! `role_id`. Workloads additionally present a `secret_id`: a high-entropy
//! secret that is generated per workload (ideally delivered through response
//! wrapping), can expire, can be use-limited, and can be bound to networks.
//!
//! Design notes:
//! * `secret_id`s are 256-bit random values; only their SHA-256 is stored.
//! * Every failure at login yields the same `permission denied`; nothing reveals
//!   whether the role, the secret, the network binding or an expiry failed.
//! * Use counts and CIDR bindings are evaluated *before* a use is consumed.
//! * Roles may not carry the `root` policy.
use crate::barrier::{Barrier, View};
use crate::error::{bad, Error, Result};
use crate::util::{ip_allowed, now, parse_cidr_list, parse_duration, str_list, uuid, Cidr};
use base64::Engine as _;
use parking_lot::Mutex;
use rbao_crypto::{random_bytes, sha256_hex};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::sync::Arc;

const MAX_ROLES: usize = 10_000;
const MAX_SECRET_IDS_PER_ROLE: usize = 100_000;

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Role {
    /// Internal storage id (never exposed).
    id: String,
    pub name: String,
    pub role_id: String,
    pub token_policies: Vec<String>,
    pub token_ttl: i64,
    pub token_max_ttl: i64,
    pub token_num_uses: i64,
    pub secret_id_ttl: i64,
    pub secret_id_num_uses: i64,
    pub bind_secret_id: bool,
    pub secret_id_bound_cidrs: Vec<String>,
    pub token_bound_cidrs: Vec<String>,
    pub created: i64,
}

#[derive(Serialize, Deserialize, Clone)]
struct SecretId {
    accessor: String,
    created: i64,
    expire: Option<i64>,
    /// 0 = unlimited.
    uses_left: i64,
    metadata: BTreeMap<String, String>,
    cidrs: Vec<String>,
}

pub struct AppRole {
    view: View,
    lock: Mutex<()>,
}

pub fn valid_role_name(n: &str) -> Result<&str> {
    if n.is_empty() || n.len() > 64 || !n.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b)) {
        return bad("role name must be 1-64 chars of [A-Za-z0-9_.-]");
    }
    Ok(n)
}

fn valid_role_id(n: &str) -> Result<()> {
    if n.len() < 8 || n.len() > 128 || !n.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b)) {
        return bad("role_id must be 8-128 chars of [A-Za-z0-9_.-]");
    }
    Ok(())
}

fn valid_policy(p: &str) -> Result<()> {
    if p == "root" {
        return bad("the root policy cannot be assigned to an AppRole");
    }
    if p.is_empty() || p.len() > 64 || !p.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_') {
        return bad("policy name must be 1-64 chars of [a-z0-9_-]");
    }
    Ok(())
}

fn sid_hash(secret: &str) -> String {
    sha256_hex(secret.as_bytes())
}

fn opt_dur(d: &Map<String, Value>, k: &str) -> Result<Option<i64>> {
    d.get(k).filter(|v| !v.is_null()).map(crate::util::parse_duration).transpose()
}

fn opt_int(d: &Map<String, Value>, k: &str) -> Result<Option<i64>> {
    match d.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n.as_i64().filter(|x| *x >= 0).map(Some).ok_or_else(|| Error::BadRequest(format!("'{k}' must be a non-negative integer"))),
        Some(Value::String(s)) => s.parse::<i64>().ok().filter(|x| *x >= 0).map(Some).ok_or_else(|| Error::BadRequest(format!("'{k}' must be a non-negative integer"))),
        Some(_) => bad(format!("'{k}' must be a non-negative integer")),
    }
}

impl AppRole {
    pub fn new(barrier: Arc<Barrier>) -> Self {
        Self { view: View::new(barrier, "sys/approle"), lock: Mutex::new(()) }
    }

    fn load_role(&self, name: &str) -> Result<Option<Role>> {
        self.view.get_json(&format!("role/{}", valid_role_name(name)?))
    }

    fn need_role(&self, name: &str) -> Result<Role> {
        self.load_role(name)?.ok_or_else(|| Error::NotFound("role not found".into()))
    }

    pub fn role_exists(&self, name: &str) -> Result<bool> {
        Ok(self.load_role(name)?.is_some())
    }

    pub fn list_roles(&self) -> Result<Vec<String>> {
        self.view.list("role/")
    }

    /// Create or update a role from request fields (absent fields keep their value on update).
    pub fn put_role(&self, name: &str, d: &Map<String, Value>) -> Result<()> {
        valid_role_name(name)?;
        let _g = self.lock.lock();
        let existing = self.load_role(name)?;
        if existing.is_none() && self.view.list("role/")?.len() >= MAX_ROLES {
            return bad("too many roles");
        }
        let mut r = existing.clone().unwrap_or_else(|| Role {
            id: uuid(),
            name: name.to_string(),
            role_id: uuid(),
            token_policies: vec![],
            token_ttl: 0,
            token_max_ttl: 0,
            token_num_uses: 0,
            secret_id_ttl: 0,
            secret_id_num_uses: 0,
            bind_secret_id: true,
            secret_id_bound_cidrs: vec![],
            token_bound_cidrs: vec![],
            created: now(),
        });
        let pols = match str_list(d, "token_policies")? {
            Some(p) => Some(p),
            None => str_list(d, "policies")?,
        };
        if let Some(p) = pols {
            for x in &p {
                valid_policy(x)?;
            }
            r.token_policies = p;
        }
        if let Some(v) = opt_dur(d, "token_ttl")? {
            r.token_ttl = v;
        }
        if let Some(v) = opt_dur(d, "token_max_ttl")? {
            r.token_max_ttl = v;
        }
        if let Some(v) = opt_int(d, "token_num_uses")? {
            r.token_num_uses = v;
        }
        if let Some(v) = opt_dur(d, "secret_id_ttl")? {
            r.secret_id_ttl = v;
        }
        if let Some(v) = opt_int(d, "secret_id_num_uses")? {
            r.secret_id_num_uses = v;
        }
        match d.get("bind_secret_id") {
            None | Some(Value::Null) => {}
            Some(Value::Bool(b)) => r.bind_secret_id = *b,
            Some(_) => return bad("'bind_secret_id' must be a boolean"),
        }
        if let Some(c) = str_list(d, "secret_id_bound_cidrs")? {
            parse_cidr_list(&c)?;
            r.secret_id_bound_cidrs = c;
        }
        if let Some(c) = str_list(d, "token_bound_cidrs")? {
            parse_cidr_list(&c)?;
            r.token_bound_cidrs = c;
        }
        if !r.bind_secret_id && r.secret_id_bound_cidrs.is_empty() && r.token_bound_cidrs.is_empty() {
            return bad("bind_secret_id=false requires secret_id_bound_cidrs or token_bound_cidrs");
        }
        if r.token_max_ttl > 0 && r.token_ttl > r.token_max_ttl {
            return bad("token_ttl must not exceed token_max_ttl");
        }
        if existing.is_none() {
            self.view.put(&format!("roleid/{}", r.role_id), r.name.as_bytes())?;
        }
        self.view.put_json(&format!("role/{name}"), &r)
    }

    pub fn get_role(&self, name: &str) -> Result<Value> {
        let r = self.need_role(name)?;
        Ok(json!({
            "token_policies": r.token_policies, "policies": r.token_policies,
            "token_ttl": r.token_ttl, "token_max_ttl": r.token_max_ttl, "token_num_uses": r.token_num_uses,
            "secret_id_ttl": r.secret_id_ttl, "secret_id_num_uses": r.secret_id_num_uses,
            "bind_secret_id": r.bind_secret_id,
            "secret_id_bound_cidrs": r.secret_id_bound_cidrs, "token_bound_cidrs": r.token_bound_cidrs,
        }))
    }

    pub fn delete_role(&self, name: &str) -> Result<()> {
        let _g = self.lock.lock();
        let Some(r) = self.load_role(name)? else { return Ok(()) };
        self.view.delete(&format!("role/{name}"))?; // unreference first: logins stop immediately
        self.view.delete(&format!("roleid/{}", r.role_id))?;
        for sub in ["sid", "sacc"] {
            View::new_child(&self.view, &format!("{sub}/{}", r.id)).delete_all()?;
        }
        Ok(())
    }

    pub fn role_id(&self, name: &str) -> Result<String> {
        Ok(self.need_role(name)?.role_id)
    }

    pub fn set_role_id(&self, name: &str, new_id: &str) -> Result<()> {
        valid_role_id(new_id)?;
        let _g = self.lock.lock();
        let mut r = self.need_role(name)?;
        if r.role_id == new_id {
            return Ok(());
        }
        if self.view.get(&format!("roleid/{new_id}"))?.is_some() {
            return bad("role_id is already in use");
        }
        self.view.put(&format!("roleid/{new_id}"), r.name.as_bytes())?;
        self.view.delete(&format!("roleid/{}", r.role_id))?;
        r.role_id = new_id.to_string();
        self.view.put_json(&format!("role/{name}"), &r)
    }

    /// Mint a new secret_id. Returns `(secret_id, accessor, ttl_seconds)`.
    pub fn new_secret_id(&self, name: &str, d: &Map<String, Value>) -> Result<(String, String, i64)> {
        let _g = self.lock.lock();
        let r = self.need_role(name)?;
        if !r.bind_secret_id {
            return bad("this role does not use secret_ids (bind_secret_id=false)");
        }
        let mut metadata = BTreeMap::new();
        match d.get("metadata") {
            None | Some(Value::Null) => {}
            Some(Value::Object(m)) => {
                if m.len() > 32 {
                    return bad("too many metadata keys (max 32)");
                }
                for (k, v) in m {
                    metadata.insert(k.clone(), v.as_str().ok_or_else(|| Error::BadRequest("metadata values must be strings".into()))?.to_string());
                }
            }
            Some(_) => return bad("'metadata' must be an object"),
        }
        let cidrs = str_list(d, "cidr_list")?.unwrap_or_default();
        parse_cidr_list(&cidrs)?;
        if !r.secret_id_bound_cidrs.is_empty() {
            let role_nets: Vec<Cidr> = r.secret_id_bound_cidrs.iter().filter_map(|c| Cidr::parse(c).ok()).collect();
            for c in &cidrs {
                let c = Cidr::parse(c)?;
                if !role_nets.iter().any(|n| c.is_subset_of(n)) {
                    return bad("cidr_list must be a subset of the role's secret_id_bound_cidrs");
                }
            }
        }
        if self.view.list(&format!("sid/{}/", r.id))?.len() >= MAX_SECRET_IDS_PER_ROLE {
            return bad("too many outstanding secret_ids for this role; destroy or let some expire");
        }
        let secret = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(random_bytes(32)?);
        let accessor = hex::encode(random_bytes(16)?);
        let t = now();
        let e = SecretId {
            accessor: accessor.clone(),
            created: t,
            expire: (r.secret_id_ttl > 0).then(|| t + r.secret_id_ttl),
            uses_left: r.secret_id_num_uses,
            metadata,
            cidrs,
        };
        let h = sid_hash(&secret);
        self.view.put_json(&format!("sid/{}/{h}", r.id), &e)?;
        self.view.put(&format!("sacc/{}/{accessor}", r.id), h.as_bytes())?;
        Ok((secret, accessor, r.secret_id_ttl))
    }

    fn sid_json(e: &SecretId) -> Value {
        json!({
            "secret_id_accessor": e.accessor, "creation_time": crate::util::rfc3339(e.created),
            "expiration_time": e.expire.map(crate::util::rfc3339), "secret_id_num_uses": e.uses_left,
            "metadata": e.metadata, "cidr_list": e.cidrs,
        })
    }

    pub fn lookup_secret_id(&self, name: &str, secret: &str) -> Result<Value> {
        let r = self.need_role(name)?;
        let e: SecretId = self.view.get_json(&format!("sid/{}/{}", r.id, sid_hash(secret)))?.ok_or_else(|| Error::NotFound("secret_id not found".into()))?;
        Ok(Self::sid_json(&e))
    }

    fn hash_for_accessor(&self, r: &Role, accessor: &str) -> Result<String> {
        if accessor.len() != 32 || !accessor.bytes().all(|b| b.is_ascii_hexdigit()) {
            return bad("invalid accessor");
        }
        let h = self.view.get(&format!("sacc/{}/{accessor}", r.id))?.ok_or_else(|| Error::NotFound("secret_id accessor not found".into()))?;
        String::from_utf8(h).map_err(|_| Error::Internal("corrupt accessor".into()))
    }

    pub fn lookup_accessor(&self, name: &str, accessor: &str) -> Result<Value> {
        let r = self.need_role(name)?;
        let h = self.hash_for_accessor(&r, accessor)?;
        let e: SecretId = self.view.get_json(&format!("sid/{}/{h}", r.id))?.ok_or_else(|| Error::NotFound("secret_id not found".into()))?;
        Ok(Self::sid_json(&e))
    }

    fn destroy_hash(&self, r: &Role, h: &str) -> Result<()> {
        if let Some(e) = self.view.get_json::<SecretId>(&format!("sid/{}/{h}", r.id))? {
            self.view.delete(&format!("sid/{}/{h}", r.id))?;
            self.view.delete(&format!("sacc/{}/{}", r.id, e.accessor))?;
        }
        Ok(())
    }

    pub fn destroy_secret_id(&self, name: &str, secret: &str) -> Result<()> {
        let _g = self.lock.lock();
        let r = self.need_role(name)?;
        self.destroy_hash(&r, &sid_hash(secret))
    }

    pub fn destroy_accessor(&self, name: &str, accessor: &str) -> Result<()> {
        let _g = self.lock.lock();
        let r = self.need_role(name)?;
        let h = self.hash_for_accessor(&r, accessor)?;
        self.destroy_hash(&r, &h)
    }

    pub fn list_accessors(&self, name: &str) -> Result<Vec<String>> {
        let r = self.need_role(name)?;
        self.view.list(&format!("sacc/{}/", r.id))
    }

    /// Validate a login. All failures are `PermissionDenied`.
    pub fn login(&self, role_id: &str, secret_id: Option<&str>, remote: Option<&str>) -> Result<Role> {
        let deny = Error::PermissionDenied;
        if valid_role_id(role_id).is_err() {
            return Err(deny);
        }
        let _g = self.lock.lock();
        let name = self.view.get(&format!("roleid/{role_id}"))?.and_then(|b| String::from_utf8(b).ok()).ok_or(Error::PermissionDenied)?;
        let role = self.load_role(&name)?.ok_or(Error::PermissionDenied)?;
        if !ip_allowed(&role.secret_id_bound_cidrs, remote) {
            return Err(deny);
        }
        if role.bind_secret_id {
            let secret = secret_id.filter(|s| !s.is_empty() && s.len() <= 256).ok_or(Error::PermissionDenied)?;
            let h = sid_hash(secret);
            let key = format!("sid/{}/{h}", role.id);
            let mut e: SecretId = self.view.get_json(&key)?.ok_or(Error::PermissionDenied)?;
            if e.expire.is_some_and(|x| x <= now()) {
                self.destroy_hash(&role, &h)?;
                return Err(deny);
            }
            if !ip_allowed(&e.cidrs, remote) {
                return Err(deny);
            }
            if e.uses_left > 0 {
                if e.uses_left == 1 {
                    self.destroy_hash(&role, &h)?;
                } else {
                    e.uses_left -= 1;
                    self.view.put_json(&key, &e)?;
                }
            }
        }
        Ok(role)
    }

    /// Remove expired secret_ids. Returns how many were removed.
    pub fn tidy(&self) -> Result<usize> {
        let _g = self.lock.lock();
        let t = now();
        let mut n = 0;
        for name in self.view.list("role/")? {
            let Some(r) = self.load_role(&name)? else { continue };
            for h in self.view.list(&format!("sid/{}/", r.id))? {
                if let Some(e) = self.view.get_json::<SecretId>(&format!("sid/{}/{h}", r.id))? {
                    if e.expire.is_some_and(|x| x <= t) {
                        self.destroy_hash(&r, &h)?;
                        n += 1;
                    }
                }
            }
        }
        Ok(n)
    }
}

/// Parse the optional `ttl`-style overrides used by login responses.
pub fn token_ttl_params(r: &Role) -> (Option<i64>, i64) {
    ((r.token_ttl > 0).then_some(r.token_ttl), r.token_max_ttl)
}

#[allow(dead_code)]
fn _assert_parse_duration_linked() {
    let _ = parse_duration;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::InMemBackend;
    use rbao_crypto::Key32;

    fn ar() -> AppRole {
        let b = Arc::new(Barrier::new(Arc::new(InMemBackend::new())));
        let root = Key32::generate().unwrap();
        b.initialize(&root).unwrap();
        b.unseal(&root).unwrap();
        AppRole::new(b)
    }

    fn m(v: Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    #[test]
    fn role_crud_and_validation() {
        let a = ar();
        a.put_role("web", &m(json!({"policies": ["app"], "token_ttl": "1h", "secret_id_ttl": "10m"}))).unwrap();
        let r = a.get_role("web").unwrap();
        assert_eq!(r["token_policies"], json!(["app"]));
        assert_eq!(r["token_ttl"], 3600);
        a.put_role("web", &m(json!({"token_num_uses": 5}))).unwrap();
        assert_eq!(a.get_role("web").unwrap()["token_policies"], json!(["app"]), "update keeps unspecified fields");
        assert_eq!(a.list_roles().unwrap(), vec!["web"]);
        assert!(a.put_role("bad name", &Map::new()).is_err());
        assert!(a.put_role("r", &m(json!({"policies": ["root"]}))).is_err(), "root cannot be assigned");
        assert!(a.put_role("r", &m(json!({"token_ttl": "2h", "token_max_ttl": "1h"}))).is_err());
        assert!(a.put_role("r", &m(json!({"bind_secret_id": false}))).is_err(), "unbound roles need a network binding");
        assert!(a.put_role("r", &m(json!({"bind_secret_id": false, "token_bound_cidrs": ["10.0.0.0/8"]}))).is_ok());
        a.delete_role("web").unwrap();
        assert!(a.get_role("web").is_err());
        a.delete_role("web").unwrap();
    }

    #[test]
    fn login_flow_and_secret_id_use_limits() {
        let a = ar();
        a.put_role("w", &m(json!({"policies": ["p"], "secret_id_num_uses": 2}))).unwrap();
        let rid = a.role_id("w").unwrap();
        let (sid, acc, _) = a.new_secret_id("w", &Map::new()).unwrap();
        assert_eq!(a.list_accessors("w").unwrap(), vec![acc.clone()]);
        assert_eq!(a.lookup_accessor("w", &acc).unwrap()["secret_id_num_uses"], 2);
        assert!(a.login(&rid, Some(&sid), None).is_ok());
        assert!(a.login(&rid, Some(&sid), None).is_ok());
        assert!(matches!(a.login(&rid, Some(&sid), None), Err(Error::PermissionDenied)), "third use refused");
        assert!(a.list_accessors("w").unwrap().is_empty(), "spent secret_id is gone");
        // Every flavour of failure is the same error.
        for (r, s) in [(rid.as_str(), Some("nope")), (rid.as_str(), None), ("unknown-role-id", Some("x")), ("x", Some("y"))] {
            assert!(matches!(a.login(r, s, None), Err(Error::PermissionDenied)));
        }
    }

    #[test]
    fn expiry_cidr_and_destroy() {
        let a = ar();
        a.put_role("w", &m(json!({"secret_id_bound_cidrs": ["10.0.0.0/8"]}))).unwrap();
        let rid = a.role_id("w").unwrap();
        let (sid, acc, _) = a.new_secret_id("w", &m(json!({"cidr_list": ["10.1.0.0/16"], "metadata": {"host": "a"}}))).unwrap();
        assert!(a.login(&rid, Some(&sid), Some("192.168.1.1")).is_err(), "outside role cidr");
        assert!(a.login(&rid, Some(&sid), Some("10.2.0.1")).is_err(), "outside secret_id cidr");
        assert!(a.login(&rid, Some(&sid), None).is_err(), "unknown peer cannot satisfy a binding");
        assert!(a.login(&rid, Some(&sid), Some("10.1.2.3")).is_ok());
        assert!(a.new_secret_id("w", &m(json!({"cidr_list": ["192.168.0.0/16"]}))).is_err(), "must be a subset of the role binding");
        a.destroy_accessor("w", &acc).unwrap();
        assert!(a.login(&rid, Some(&sid), Some("10.1.2.3")).is_err());
        assert!(a.lookup_accessor("w", "zz").is_err());

        let b = ar();
        b.put_role("e", &m(json!({"secret_id_ttl": 1}))).unwrap();
        let rid = b.role_id("e").unwrap();
        let (sid, _, _) = b.new_secret_id("e", &Map::new()).unwrap();
        let key = format!("sid/{}/{}", b.need_role("e").unwrap().id, sid_hash(&sid));
        let mut e: SecretId = b.view.get_json(&key).unwrap().unwrap();
        e.expire = Some(now() - 1);
        b.view.put_json(&key, &e).unwrap();
        assert!(b.login(&rid, Some(&sid), None).is_err());
        let (sid2, _, _) = b.new_secret_id("e", &Map::new()).unwrap();
        let key2 = format!("sid/{}/{}", b.need_role("e").unwrap().id, sid_hash(&sid2));
        let mut e2: SecretId = b.view.get_json(&key2).unwrap().unwrap();
        e2.expire = Some(now() - 1);
        b.view.put_json(&key2, &e2).unwrap();
        assert_eq!(b.tidy().unwrap(), 1);
    }

    #[test]
    fn unbound_role_logs_in_by_network_alone_and_role_id_is_settable() {
        let a = ar();
        a.put_role("n", &m(json!({"bind_secret_id": false, "secret_id_bound_cidrs": ["10.0.0.0/8"]}))).unwrap();
        let rid = a.role_id("n").unwrap();
        assert!(a.login(&rid, None, Some("10.0.0.7")).is_ok());
        assert!(a.login(&rid, None, Some("11.0.0.7")).is_err());
        assert!(a.new_secret_id("n", &Map::new()).is_err());
        a.set_role_id("n", "my-stable-role-id").unwrap();
        assert!(a.login(&rid, None, Some("10.0.0.7")).is_err(), "old role_id stops working");
        assert!(a.login("my-stable-role-id", None, Some("10.0.0.7")).is_ok());
        assert!(a.set_role_id("n", "short").is_err());
    }

    #[test]
    fn deleting_a_role_removes_its_secret_ids() {
        let a = ar();
        a.put_role("w", &Map::new()).unwrap();
        let rid = a.role_id("w").unwrap();
        let (sid, _, _) = a.new_secret_id("w", &Map::new()).unwrap();
        a.delete_role("w").unwrap();
        assert!(a.login(&rid, Some(&sid), None).is_err());
        a.put_role("w", &Map::new()).unwrap();
        assert!(a.list_accessors("w").unwrap().is_empty(), "no secret_ids resurrect under a recreated role");
    }
}
