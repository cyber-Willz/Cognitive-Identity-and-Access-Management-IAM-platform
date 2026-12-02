//! Response wrapping ("cubbyhole-style" secret delivery).
//!
//! A response can be sealed into a single-use *wrapping token* instead of being
//! returned to the caller. The wrapping token is handed to the real consumer,
//! who redeems it exactly once via `sys/wrapping/unwrap`. This lets an
//! orchestrator provision a secret (or an AppRole `secret_id`) without ever
//! seeing it, and makes interception detectable: if someone else redeems the
//! token first, the legitimate consumer's unwrap fails.
//!
//! Properties:
//! * Wrapping tokens use their own prefix (`rbaow.`) and are *not* client
//!   tokens: they cannot authenticate any request.
//! * Only the SHA-256 of the token is stored; the payload sits inside the barrier.
//! * Redemption deletes the entry *before* the payload is returned (burn on read).
//! * Entries are indexed by expiry and swept like tokens.
use crate::barrier::{Barrier, View};
use crate::error::{Error, Result};
use crate::types::WrapInfo;
use crate::util::{now, rfc3339};
use base64::Engine as _;
use parking_lot::Mutex;
use rbao_crypto::{random_bytes, sha256_hex};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::Arc;

pub const WRAP_PREFIX: &str = "rbaow.";

#[derive(Serialize, Deserialize, Clone)]
struct WrapEntry {
    accessor: String,
    created: i64,
    expire: i64,
    ttl: i64,
    creation_path: String,
    payload: Value,
}

#[derive(Debug, Clone)]
pub struct WrapLookup {
    pub creation_time: i64,
    pub creation_ttl: i64,
    pub creation_path: String,
}

pub struct WrapStore {
    view: View,
    lock: Mutex<()>,
}

fn hash(token: &str) -> String {
    sha256_hex(token.as_bytes())
}

fn exp_key(ts: i64, h: &str) -> String {
    format!("exp/{ts:012}/{h}")
}

fn check_format(token: &str) -> Result<()> {
    if !token.starts_with(WRAP_PREFIX) || token.len() > 128 {
        return Err(Error::BadRequest("wrapping token is not valid or does not exist".into()));
    }
    Ok(())
}

fn invalid() -> Error {
    Error::BadRequest("wrapping token is not valid or does not exist".into())
}

impl WrapStore {
    pub fn new(barrier: Arc<Barrier>) -> Self {
        Self { view: View::new(barrier, "sys/wrap"), lock: Mutex::new(()) }
    }

    /// Seal `payload` into a new single-use wrapping token valid for `ttl` seconds.
    pub fn wrap(&self, payload: Value, ttl: i64, creation_path: &str) -> Result<(String, WrapInfo)> {
        let _g = self.lock.lock();
        let secret = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(random_bytes(32)?);
        let token = format!("{WRAP_PREFIX}{secret}");
        let h = hash(&token);
        let t = now();
        let accessor = hex::encode(random_bytes(16)?);
        let entry = WrapEntry { accessor: accessor.clone(), created: t, expire: t + ttl, ttl, creation_path: creation_path.to_string(), payload };
        self.view.put_json(&format!("id/{h}"), &entry)?;
        self.view.put(&exp_key(entry.expire, &h), b"1")?;
        let info = WrapInfo { token: token.clone(), accessor, ttl, creation_time: rfc3339(t), creation_path: creation_path.to_string() };
        Ok((token, info))
    }

    fn load_live(&self, h: &str) -> Result<Option<WrapEntry>> {
        let Some(e) = self.view.get_json::<WrapEntry>(&format!("id/{h}"))? else { return Ok(None) };
        if e.expire <= now() {
            self.drop_entry(h, &e)?;
            return Ok(None);
        }
        Ok(Some(e))
    }

    fn drop_entry(&self, h: &str, e: &WrapEntry) -> Result<()> {
        self.view.delete(&format!("id/{h}"))?;
        self.view.delete(&exp_key(e.expire, h))
    }

    /// Redeem a wrapping token. The entry is destroyed before the payload is returned.
    pub fn unwrap(&self, token: &str) -> Result<Value> {
        check_format(token)?;
        let h = hash(token);
        let _g = self.lock.lock();
        let e = self.load_live(&h)?.ok_or_else(invalid)?;
        self.drop_entry(&h, &e)?;
        Ok(e.payload)
    }

    /// Inspect a wrapping token without consuming it.
    pub fn lookup(&self, token: &str) -> Result<WrapLookup> {
        check_format(token)?;
        let _g = self.lock.lock();
        let e = self.load_live(&hash(token))?.ok_or_else(invalid)?;
        Ok(WrapLookup { creation_time: e.created, creation_ttl: e.ttl, creation_path: e.creation_path })
    }

    /// Destroy a wrapping token (used to roll back when a response cannot be audited).
    pub fn discard(&self, token: &str) -> Result<()> {
        let h = hash(token);
        let _g = self.lock.lock();
        if let Some(e) = self.view.get_json::<WrapEntry>(&format!("id/{h}"))? {
            self.drop_entry(&h, &e)?;
        }
        Ok(())
    }

    pub fn sweep(&self) -> Result<usize> {
        let t = now();
        let mut n = 0;
        for bucket in self.view.list("exp/")? {
            let ts: i64 = bucket.trim_end_matches('/').parse().unwrap_or(i64::MAX);
            if ts > t {
                break;
            }
            for h in self.view.list(&format!("exp/{bucket}"))? {
                let _g = self.lock.lock();
                match self.view.get_json::<WrapEntry>(&format!("id/{h}"))? {
                    Some(e) => {
                        self.drop_entry(&h, &e)?;
                        n += 1;
                    }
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
    use serde_json::json;

    fn store() -> WrapStore {
        let be = Arc::new(InMemBackend::new());
        let b = Arc::new(Barrier::new(be));
        let root = Key32::generate().unwrap();
        b.initialize(&root).unwrap();
        b.unseal(&root).unwrap();
        WrapStore::new(b)
    }

    #[test]
    fn single_use_burn_on_read() {
        let s = store();
        let (t, info) = s.wrap(json!({"data": {"k": "v"}}), 60, "secret/data/x").unwrap();
        assert!(t.starts_with(WRAP_PREFIX) && info.ttl == 60 && info.creation_path == "secret/data/x");
        let l = s.lookup(&t).unwrap();
        assert_eq!(l.creation_ttl, 60);
        assert_eq!(s.lookup(&t).unwrap().creation_path, "secret/data/x", "lookup does not consume");
        assert_eq!(s.unwrap(&t).unwrap()["data"]["k"], "v");
        assert!(s.unwrap(&t).is_err(), "second redemption fails");
        assert!(s.lookup(&t).is_err());
    }

    #[test]
    fn rejects_foreign_and_malformed_tokens() {
        let s = store();
        for bad in ["", "rbao.abc", "rbaow.", "rbaow.nope", &"rbaow.".repeat(40)] {
            assert!(s.unwrap(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn expiry_and_sweep() {
        let s = store();
        let (t, _) = s.wrap(json!({"a": 1}), 60, "p").unwrap();
        let h = hash(&t);
        // Age the entry.
        let mut e: WrapEntry = s.view.get_json(&format!("id/{h}")).unwrap().unwrap();
        s.view.delete(&exp_key(e.expire, &h)).unwrap();
        e.expire = now() - 1;
        s.view.put_json(&format!("id/{h}"), &e).unwrap();
        s.view.put(&exp_key(e.expire, &h), b"1").unwrap();
        assert_eq!(s.sweep().unwrap(), 1);
        assert!(s.unwrap(&t).is_err());
        // Expiry is also enforced on access without waiting for the sweeper.
        let (t2, _) = s.wrap(json!({"a": 1}), 60, "p").unwrap();
        let h2 = hash(&t2);
        let mut e2: WrapEntry = s.view.get_json(&format!("id/{h2}")).unwrap().unwrap();
        e2.expire = now() - 1;
        s.view.put_json(&format!("id/{h2}"), &e2).unwrap();
        assert!(s.unwrap(&t2).is_err());
    }

    #[test]
    fn discard_removes() {
        let s = store();
        let (t, _) = s.wrap(json!(1), 60, "p").unwrap();
        s.discard(&t).unwrap();
        assert!(s.unwrap(&t).is_err());
        s.discard("rbaow.never-existed").unwrap();
    }
}
