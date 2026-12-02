//! Token store. Tokens are 256-bit random bearer secrets; only their SHA-256
//! is stored (inside the barrier), so a storage or backup leak yields no
//! usable credentials. Expiry is indexed by time for O(expired) sweeping.
use crate::barrier::{Barrier, View};
use crate::error::{Error, Result};
use crate::util::now;
use base64::Engine as _;
use parking_lot::Mutex;
use rbao_crypto::{random_bytes, sha256_hex};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;

pub const TOKEN_PREFIX: &str = "rbao.";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenEntry {
    pub accessor: String,
    pub id_hash: String,
    pub parent: Option<String>,
    pub policies: Vec<String>,
    pub display_name: String,
    pub meta: BTreeMap<String, String>,
    pub creation_time: i64,
    pub ttl: i64,
    /// Unix seconds; None = never expires (root-issued only).
    pub expire_time: Option<i64>,
    pub explicit_max_ttl: i64,
    pub renewable: bool,
    pub num_uses: i64,
    pub orphan: bool,
    pub path: String,
    /// If non-empty the token only works from these networks.
    #[serde(default)]
    pub bound_cidrs: Vec<String>,
}

impl TokenEntry {
    pub fn is_root(&self) -> bool {
        self.policies.iter().any(|p| p == "root")
    }
}

#[derive(Debug, Default, Clone)]
pub struct CreateParams {
    pub policies: Vec<String>,
    pub display_name: String,
    pub meta: BTreeMap<String, String>,
    pub ttl: Option<i64>,
    pub explicit_max_ttl: i64,
    pub renewable: bool,
    pub num_uses: i64,
    pub orphan: bool,
    pub path: String,
    pub bound_cidrs: Vec<String>,
    /// Only the initial root token is issued with this set.
    pub allow_eternal: bool,
}

pub struct TokenStore {
    barrier: Arc<Barrier>,
    view: View,
    lock: Mutex<()>,
    pub default_ttl: i64,
    pub max_ttl: i64,
}

fn hash_token(t: &str) -> String {
    sha256_hex(t.as_bytes())
}

fn exp_key(ts: i64, hash: &str) -> String {
    format!("exp/{ts:012}/{hash}")
}

impl TokenStore {
    pub fn new(barrier: Arc<Barrier>, default_ttl: i64, max_ttl: i64) -> Self {
        Self { view: View::new(barrier.clone(), "sys/token"), barrier, lock: Mutex::new(()), default_ttl, max_ttl }
    }

    fn load(&self, hash: &str) -> Result<Option<TokenEntry>> {
        self.view.get_json(&format!("id/{hash}"))
    }

    fn store(&self, e: &TokenEntry) -> Result<()> {
        self.view.put_json(&format!("id/{}", e.id_hash), e)
    }

    /// Create a token. `parent` is the creating token (None = orphan/login).
    pub fn create(&self, p: CreateParams, parent: Option<&TokenEntry>) -> Result<(String, TokenEntry)> {
        let _g = self.lock.lock();
        let secret = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(random_bytes(32)?);
        let token = format!("{TOKEN_PREFIX}{secret}");
        let id_hash = hash_token(&token);
        let accessor = hex::encode(random_bytes(16)?);
        let t0 = now();

        let root_issuer = p.allow_eternal || parent.map(|x| x.is_root()).unwrap_or(false);
        let mut ttl = p.ttl.unwrap_or(self.default_ttl);
        if ttl < 0 {
            return Err(Error::BadRequest("ttl must not be negative".into()));
        }
        let mut expire = None;
        if ttl == 0 {
            if root_issuer {
                expire = None; // explicit non-expiring token, root only
            } else {
                ttl = self.default_ttl;
            }
        }
        if ttl > self.max_ttl && !(root_issuer && p.ttl == Some(0)) {
            ttl = self.max_ttl;
        }
        if ttl > 0 {
            expire = Some(t0 + ttl);
        }
        if p.explicit_max_ttl > 0 {
            let cap = t0 + p.explicit_max_ttl;
            expire = Some(expire.map_or(cap, |e| e.min(cap)));
        }
        // A child never outlives its parent.
        if let Some(pe) = parent.and_then(|x| x.expire_time) {
            expire = Some(expire.map_or(pe, |e| e.min(pe)));
        }
        let orphan = p.orphan || parent.is_none();
        let entry = TokenEntry {
            accessor: accessor.clone(),
            id_hash: id_hash.clone(),
            parent: if orphan { None } else { parent.map(|x| x.id_hash.clone()) },
            policies: p.policies,
            display_name: p.display_name,
            meta: p.meta,
            creation_time: t0,
            ttl: expire.map(|e| e - t0).unwrap_or(0),
            expire_time: expire,
            explicit_max_ttl: p.explicit_max_ttl,
            renewable: p.renewable,
            num_uses: p.num_uses,
            orphan,
            path: p.path,
            bound_cidrs: p.bound_cidrs,
        };
        self.store(&entry)?;
        self.view.put(&format!("accessor/{accessor}"), id_hash.as_bytes())?;
        if let Some(par) = &entry.parent {
            self.view.put(&format!("parent/{par}/{id_hash}"), b"1")?;
        }
        if let Some(e) = entry.expire_time {
            self.view.put(&exp_key(e, &id_hash), b"1")?;
        }
        Ok((token, entry))
    }

    /// Validate a presented token and account for a use. Expired tokens are
    /// revoked on sight. A limited-use token is revoked as it spends its last use.
    pub fn authenticate(&self, token: &str) -> Result<TokenEntry> {
        self.authenticate_from(token, None)
    }

    /// As [`authenticate`](Self::authenticate), additionally enforcing the
    /// token's CIDR binding against `remote`. The binding is checked *before* a
    /// use is spent, so a stolen limited-use token cannot be burned by an
    /// attacker outside the allowed network.
    pub fn authenticate_from(&self, token: &str, remote: Option<&str>) -> Result<TokenEntry> {
        if !token.starts_with(TOKEN_PREFIX) || token.len() > 256 {
            return Err(Error::Unauthenticated);
        }
        let hash = hash_token(token);
        let _g = self.lock.lock();
        let mut e = self.load(&hash)?.ok_or(Error::Unauthenticated)?;
        if e.expire_time.is_some_and(|x| x <= now()) {
            self.revoke_locked(&hash)?;
            return Err(Error::Unauthenticated);
        }
        if !crate::util::ip_allowed(&e.bound_cidrs, remote) {
            return Err(Error::PermissionDenied);
        }
        if e.num_uses > 0 {
            if e.num_uses == 1 {
                self.revoke_locked(&hash)?;
            } else {
                e.num_uses -= 1;
                self.store(&e)?;
            }
        }
        Ok(e)
    }

    /// Look up without consuming a use (self-lookup, admin lookup).
    pub fn lookup(&self, token: &str) -> Result<TokenEntry> {
        let _g = self.lock.lock();
        let e = self.load(&hash_token(token))?.ok_or(Error::NotFound("token not found".into()))?;
        if e.expire_time.is_some_and(|x| x <= now()) {
            return Err(Error::NotFound("token not found".into()));
        }
        Ok(e)
    }

    pub fn lookup_accessor(&self, accessor: &str) -> Result<TokenEntry> {
        if !accessor.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::BadRequest("invalid accessor".into()));
        }
        let _g = self.lock.lock();
        let h = self.view.get(&format!("accessor/{accessor}"))?.ok_or(Error::NotFound("accessor not found".into()))?;
        let h = String::from_utf8(h).map_err(|_| Error::Internal("corrupt accessor".into()))?;
        self.load(&h)?.ok_or(Error::NotFound("token not found".into()))
    }

    /// Storage view of a token's private cubbyhole.
    pub fn cubbyhole(&self, id_hash: &str) -> View {
        View::new(self.barrier.clone(), format!("sys/cubbyhole/{id_hash}"))
    }

    pub fn list_accessors(&self) -> Result<Vec<String>> {
        self.view.list("accessor/")
    }

    pub fn renew(&self, token: &str, increment: Option<i64>) -> Result<TokenEntry> {
        let hash = hash_token(token);
        let _g = self.lock.lock();
        let mut e = self.load(&hash)?.ok_or(Error::Unauthenticated)?;
        if !e.renewable {
            return Err(Error::BadRequest("token is not renewable".into()));
        }
        let Some(old_exp) = e.expire_time else {
            return Err(Error::BadRequest("token does not expire".into()));
        };
        let t = now();
        let inc = increment.filter(|i| *i > 0).unwrap_or(if e.ttl > 0 { e.ttl } else { self.default_ttl }).min(self.max_ttl);
        let mut new_exp = t + inc;
        if e.explicit_max_ttl > 0 {
            new_exp = new_exp.min(e.creation_time + e.explicit_max_ttl);
        }
        if let Some(p) = &e.parent {
            if let Some(pe) = self.load(p)?.and_then(|x| x.expire_time) {
                new_exp = new_exp.min(pe);
            }
        }
        if new_exp > old_exp {
            self.view.delete(&exp_key(old_exp, &hash))?;
            e.expire_time = Some(new_exp);
            e.ttl = new_exp - t;
            self.store(&e)?;
            self.view.put(&exp_key(new_exp, &hash), b"1")?;
        }
        Ok(e)
    }

    pub fn revoke(&self, token: &str) -> Result<()> {
        let _g = self.lock.lock();
        self.revoke_locked(&hash_token(token))
    }

    pub fn revoke_accessor(&self, accessor: &str) -> Result<()> {
        let e = self.lookup_accessor(accessor)?;
        let _g = self.lock.lock();
        self.revoke_locked(&e.id_hash)
    }

    /// Revoke a token and its whole descendant tree (children first).
    fn revoke_locked(&self, root_hash: &str) -> Result<()> {
        let mut order = vec![root_hash.to_string()];
        let mut seen: std::collections::HashSet<String> = order.iter().cloned().collect();
        let mut i = 0;
        while i < order.len() {
            let h = order[i].clone();
            for c in self.view.list(&format!("parent/{h}/"))? {
                if seen.insert(c.clone()) {
                    order.push(c);
                }
            }
            i += 1;
        }
        for h in order.iter().rev() {
            if let Some(e) = self.load(h)? {
                if let Some(x) = e.expire_time {
                    self.view.delete(&exp_key(x, h))?;
                }
                if let Some(p) = &e.parent {
                    self.view.delete(&format!("parent/{p}/{h}"))?;
                }
                self.view.delete(&format!("accessor/{}", e.accessor))?;
                self.view.delete(&format!("id/{h}"))?;
                // A token's cubbyhole never outlives it.
                View::new(self.barrier.clone(), format!("sys/cubbyhole/{h}")).delete_all()?;
            }
        }
        Ok(())
    }

    /// Revoke everything whose expiry has passed. Returns the number revoked.
    pub fn sweep_expired(&self) -> Result<usize> {
        let t = now();
        let mut n = 0;
        for bucket in self.view.list("exp/")? {
            let ts: i64 = bucket.trim_end_matches('/').parse().unwrap_or(i64::MAX);
            if ts > t {
                break; // buckets are sorted ascending
            }
            for h in self.view.list(&format!("exp/{}", bucket))? {
                let _g = self.lock.lock();
                // Re-check under lock: it may have been renewed meanwhile.
                match self.load(&h)? {
                    Some(e) if e.expire_time.is_some_and(|x| x <= t) => {
                        self.revoke_locked(&h)?;
                        n += 1;
                    }
                    Some(_) => {}
                    None => self.view.delete(&format!("exp/{bucket}{h}"))?,
                }
            }
        }
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::InMemBackend;
    use rbao_crypto::Key32;

    fn store() -> (Arc<InMemBackend>, TokenStore) {
        let be = Arc::new(InMemBackend::new());
        let b = Arc::new(Barrier::new(be.clone()));
        let root = Key32::generate().unwrap();
        b.initialize(&root).unwrap();
        b.unseal(&root).unwrap();
        (be, TokenStore::new(b, 3600, 86400))
    }

    fn params(pol: &[&str]) -> CreateParams {
        CreateParams { policies: pol.iter().map(|s| s.to_string()).collect(), renewable: true, ..Default::default() }
    }

    #[test]
    fn create_authenticate_revoke() {
        let (be, ts) = store();
        let (tok, e) = ts.create(params(&["default"]), None).unwrap();
        assert!(tok.starts_with("rbao."));
        assert_eq!(ts.authenticate(&tok).unwrap().accessor, e.accessor);
        ts.revoke(&tok).unwrap();
        assert!(matches!(ts.authenticate(&tok), Err(Error::Unauthenticated)));
        assert!(matches!(ts.authenticate("rbao.nope"), Err(Error::Unauthenticated)));
        assert!(matches!(ts.authenticate("garbage"), Err(Error::Unauthenticated)));
        let _ = be;
    }

    #[test]
    fn tree_revocation() {
        let (_, ts) = store();
        let (a, ae) = ts.create(params(&["x"]), None).unwrap();
        let (b, be_) = ts.create(params(&["x"]), Some(&ae)).unwrap();
        let (c, _) = ts.create(params(&["x"]), Some(&be_)).unwrap();
        let (orphan, _) = ts.create(CreateParams { orphan: true, ..params(&["x"]) }, Some(&ae)).unwrap();
        ts.revoke(&a).unwrap();
        for t in [&a, &b, &c] {
            assert!(ts.authenticate(t).is_err());
        }
        assert!(ts.authenticate(&orphan).is_ok());
    }

    #[test]
    fn use_limits() {
        let (_, ts) = store();
        let (t, _) = ts.create(CreateParams { num_uses: 2, ..params(&["x"]) }, None).unwrap();
        assert!(ts.authenticate(&t).is_ok());
        assert!(ts.authenticate(&t).is_ok());
        assert!(ts.authenticate(&t).is_err());
    }

    #[test]
    fn child_ttl_capped_by_parent_and_non_root_cannot_make_eternal() {
        let (_, ts) = store();
        let (_, parent) = ts.create(CreateParams { ttl: Some(100), ..params(&["x"]) }, None).unwrap();
        let (_, child) = ts.create(CreateParams { ttl: Some(5000), ..params(&["x"]) }, Some(&parent)).unwrap();
        assert!(child.expire_time.unwrap() <= parent.expire_time.unwrap());
        let (_, c2) = ts.create(CreateParams { ttl: Some(0), ..params(&["x"]) }, Some(&parent)).unwrap();
        assert!(c2.expire_time.is_some());
        let (_, root) = ts.create(CreateParams { ttl: Some(0), ..params(&["root"]) }, None).unwrap();
        assert!(root.expire_time.is_some(), "an orphan creator is not a root issuer, so no eternal token");
    }

    #[test]
    fn expiry_and_sweep() {
        let (_, ts) = store();
        let (t, e) = ts.create(CreateParams { ttl: Some(1), ..params(&["x"]) }, None).unwrap();
        // Force expiry by rewriting the entry into the past.
        let mut old = e.clone();
        ts.view.delete(&exp_key(e.expire_time.unwrap(), &e.id_hash)).unwrap();
        old.expire_time = Some(now() - 5);
        ts.store(&old).unwrap();
        ts.view.put(&exp_key(now() - 5, &e.id_hash), b"1").unwrap();
        assert_eq!(ts.sweep_expired().unwrap(), 1);
        assert!(ts.authenticate(&t).is_err());
        assert!(ts.list_accessors().unwrap().is_empty());
    }

    #[test]
    fn renew_respects_max_ttl() {
        let (_, ts) = store();
        let (t, e) = ts.create(CreateParams { ttl: Some(60), explicit_max_ttl: 120, ..params(&["x"]) }, None).unwrap();
        let r = ts.renew(&t, Some(10_000)).unwrap();
        assert!(r.expire_time.unwrap() <= e.creation_time + 120);
        let (t2, _) = ts.create(CreateParams { renewable: false, ..params(&["x"]) }, None).unwrap();
        assert!(ts.renew(&t2, None).is_err());
    }

    #[test]
    fn accessor_lookup_and_revoke() {
        let (_, ts) = store();
        let (t, e) = ts.create(params(&["x"]), None).unwrap();
        assert_eq!(ts.lookup_accessor(&e.accessor).unwrap().id_hash, e.id_hash);
        ts.revoke_accessor(&e.accessor).unwrap();
        assert!(ts.authenticate(&t).is_err());
        assert!(ts.lookup_accessor("zz").is_err());
    }
}
