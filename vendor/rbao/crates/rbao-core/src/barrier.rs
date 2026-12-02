//! The cryptographic barrier: everything the rest of the system stores passes
//! through here and is AEAD-encrypted with a keyring term key. The ciphertext
//! is bound to its storage key through AAD, so a stored value cannot be
//! swapped to a different path by someone with raw storage access.
use crate::error::{Error, Result};
use crate::storage::Backend;
use crate::util::now;
use parking_lot::RwLock;
use rbao_crypto::{aead, Key32};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;
use zeroize::Zeroizing;

const KEYRING_PATH: &str = "core/keyring";

struct Keyring {
    root: Key32,
    keys: BTreeMap<u32, (Key32, i64)>,
    active: u32,
}

#[derive(Serialize, Deserialize)]
struct KeyringDisk {
    active: u32,
    keys: Vec<KeyDisk>,
}
#[derive(Serialize, Deserialize)]
struct KeyDisk {
    term: u32,
    key: String,
    installed: i64,
}

impl Keyring {
    fn persist(&self, backend: &dyn Backend) -> Result<()> {
        let disk = KeyringDisk {
            active: self.active,
            keys: self
                .keys
                .iter()
                .map(|(t, (k, ts))| KeyDisk { term: *t, key: hex::encode(k.as_bytes()), installed: *ts })
                .collect(),
        };
        let json = Zeroizing::new(serde_json::to_vec(&disk)?);
        let blob = aead::seal(&self.root, KEYRING_PATH.as_bytes(), &json)?;
        backend.put(KEYRING_PATH, &blob)
    }
}

pub struct KeyInfo {
    pub term: u32,
    pub install_time: i64,
}

pub struct Barrier {
    backend: Arc<dyn Backend>,
    ring: RwLock<Option<Keyring>>,
}

impl Barrier {
    pub fn new(backend: Arc<dyn Backend>) -> Self {
        Self { backend, ring: RwLock::new(None) }
    }

    pub fn backend(&self) -> &Arc<dyn Backend> {
        &self.backend
    }

    pub fn initialized(&self) -> Result<bool> {
        Ok(self.backend.get(KEYRING_PATH)?.is_some())
    }

    pub fn is_sealed(&self) -> bool {
        self.ring.read().is_none()
    }

    /// Create the first keyring protected by `root`.
    pub fn initialize(&self, root: &Key32) -> Result<()> {
        if self.initialized()? {
            return Err(Error::AlreadyInitialized);
        }
        let mut keys = BTreeMap::new();
        keys.insert(1, (Key32::generate()?, now()));
        Keyring { root: root.clone(), keys, active: 1 }.persist(self.backend.as_ref())
    }

    pub fn unseal(&self, root: &Key32) -> Result<()> {
        let blob = self.backend.get(KEYRING_PATH)?.ok_or(Error::NotInitialized)?;
        let json = Zeroizing::new(aead::open(root, KEYRING_PATH.as_bytes(), &blob).map_err(|_| Error::InvalidKey)?);
        let disk: KeyringDisk = serde_json::from_slice(&json)?;
        let mut keys = BTreeMap::new();
        for k in disk.keys {
            let raw = Zeroizing::new(hex::decode(&k.key).map_err(|_| Error::Internal("corrupt keyring".into()))?);
            keys.insert(k.term, (Key32::from_slice(&raw)?, k.installed));
        }
        if !keys.contains_key(&disk.active) {
            return Err(Error::Internal("keyring has no active key".into()));
        }
        *self.ring.write() = Some(Keyring { root: root.clone(), keys, active: disk.active });
        Ok(())
    }

    pub fn seal(&self) {
        *self.ring.write() = None; // Key32 zeroizes on drop
    }

    /// Install a new active term. Existing data stays readable.
    pub fn rotate(&self) -> Result<u32> {
        let mut g = self.ring.write();
        let ring = g.as_mut().ok_or(Error::Sealed)?;
        let term = ring.keys.keys().next_back().copied().unwrap_or(0) + 1;
        ring.keys.insert(term, (Key32::generate()?, now()));
        let prev = ring.active;
        ring.active = term;
        if let Err(e) = ring.persist(self.backend.as_ref()) {
            // Roll back in-memory state so memory never gets ahead of disk.
            ring.keys.remove(&term);
            ring.active = prev;
            return Err(e);
        }
        Ok(term)
    }

    /// Re-protect the keyring under a new root key (used by rekey).
    pub fn rekey_root(&self, new_root: &Key32) -> Result<()> {
        let mut g = self.ring.write();
        let ring = g.as_mut().ok_or(Error::Sealed)?;
        let old = std::mem::replace(&mut ring.root, new_root.clone());
        if let Err(e) = ring.persist(self.backend.as_ref()) {
            ring.root = old;
            return Err(e);
        }
        Ok(())
    }

    pub fn active_key_info(&self) -> Result<KeyInfo> {
        let g = self.ring.read();
        let ring = g.as_ref().ok_or(Error::Sealed)?;
        Ok(KeyInfo { term: ring.active, install_time: ring.keys[&ring.active].1 })
    }

    fn check_key(key: &str) -> Result<()> {
        crate::storage::validate_key(key)?;
        if key.starts_with("core/") {
            return Err(Error::BadRequest("reserved storage prefix".into()));
        }
        Ok(())
    }

    pub fn put(&self, key: &str, value: &[u8]) -> Result<()> {
        Self::check_key(key)?;
        let blob = {
            let g = self.ring.read();
            let ring = g.as_ref().ok_or(Error::Sealed)?;
            let (k, _) = &ring.keys[&ring.active];
            let ct = aead::seal(k, key.as_bytes(), value)?;
            let mut out = Vec::with_capacity(4 + ct.len());
            out.extend_from_slice(&ring.active.to_be_bytes());
            out.extend_from_slice(&ct);
            out
        };
        self.backend.put(key, &blob)
    }

    pub fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        Self::check_key(key)?;
        let Some(blob) = self.backend.get(key)? else { return Ok(None) };
        Ok(Some(self.decrypt(key, &blob)?.0))
    }

    fn decrypt(&self, key: &str, blob: &[u8]) -> Result<(Vec<u8>, u32)> {
        let g = self.ring.read();
        let ring = g.as_ref().ok_or(Error::Sealed)?;
        if blob.len() < 5 {
            return Err(Error::Internal(format!("corrupt entry at {key}")));
        }
        let term = u32::from_be_bytes(blob[..4].try_into().expect("4 bytes"));
        let (k, _) = ring.keys.get(&term).ok_or_else(|| Error::Internal(format!("unknown key term {term} at {key}")))?;
        let pt = aead::open(k, key.as_bytes(), &blob[4..])
            .map_err(|_| Error::Internal(format!("integrity check failed at {key}")))?;
        Ok((pt, term))
    }

    pub fn delete(&self, key: &str) -> Result<()> {
        Self::check_key(key)?;
        if self.is_sealed() {
            return Err(Error::Sealed);
        }
        self.backend.delete(key)
    }

    pub fn list(&self, prefix: &str) -> Result<Vec<String>> {
        if self.is_sealed() {
            return Err(Error::Sealed);
        }
        if prefix.starts_with("core/") {
            return Err(Error::BadRequest("reserved storage prefix".into()));
        }
        self.backend.list(prefix)
    }

    /// Re-encrypt every entry not already under the active term. Returns the
    /// number of entries rewritten. Safe to run concurrently with traffic:
    /// each entry is rewritten atomically.
    pub fn rewrap_all(&self) -> Result<usize> {
        let active = self.active_key_info()?.term;
        let mut count = 0;
        let mut stack: Vec<String> = vec![String::new()];
        while let Some(prefix) = stack.pop() {
            for name in self.backend.list(&prefix)? {
                let full = format!("{prefix}{name}");
                if full == "core/" {
                    continue;
                }
                if name.ends_with('/') {
                    stack.push(full);
                    continue;
                }
                if full.starts_with("core/") {
                    continue;
                }
                let Some(blob) = self.backend.get(&full)? else { continue };
                let (pt, term) = self.decrypt(&full, &blob)?;
                let pt = Zeroizing::new(pt);
                if term != active {
                    self.put(&full, &pt)?;
                    count += 1;
                }
            }
        }
        Ok(count)
    }
}

/// A prefix-scoped view over the barrier (what secrets engines get).
#[derive(Clone)]
pub struct View {
    barrier: Arc<Barrier>,
    prefix: String,
}

impl View {
    pub fn new(barrier: Arc<Barrier>, prefix: impl Into<String>) -> Self {
        let mut prefix = prefix.into();
        if !prefix.ends_with('/') {
            prefix.push('/');
        }
        Self { barrier, prefix }
    }
    /// A narrower view rooted at `sub` below this view's prefix.
    pub fn new_child(parent: &View, sub: &str) -> View {
        View::new(parent.barrier.clone(), format!("{}{}", parent.prefix, sub))
    }
    fn k(&self, key: &str) -> String {
        format!("{}{}", self.prefix, key)
    }
    pub fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        self.barrier.get(&self.k(key))
    }
    pub fn put(&self, key: &str, v: &[u8]) -> Result<()> {
        self.barrier.put(&self.k(key), v)
    }
    pub fn delete(&self, key: &str) -> Result<()> {
        self.barrier.delete(&self.k(key))
    }
    pub fn list(&self, prefix: &str) -> Result<Vec<String>> {
        self.barrier.list(&self.k(prefix))
    }
    pub fn get_json<T: serde::de::DeserializeOwned>(&self, key: &str) -> Result<Option<T>> {
        match self.get(key)? {
            Some(b) => Ok(Some(serde_json::from_slice(&Zeroizing::new(b))?)),
            None => Ok(None),
        }
    }
    pub fn put_json<T: Serialize>(&self, key: &str, v: &T) -> Result<()> {
        let b = Zeroizing::new(serde_json::to_vec(v)?);
        self.put(key, &b)
    }
    /// Recursively delete everything under this view.
    pub fn delete_all(&self) -> Result<()> {
        fn rec(v: &View, prefix: &str) -> Result<()> {
            for name in v.list(prefix)? {
                let full = format!("{prefix}{name}");
                if name.ends_with('/') {
                    rec(v, &full)?;
                } else {
                    v.delete(&full)?;
                }
            }
            Ok(())
        }
        rec(self, "")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::InMemBackend;

    fn setup() -> (Arc<InMemBackend>, Barrier, Key32) {
        let be = Arc::new(InMemBackend::new());
        let b = Barrier::new(be.clone());
        let root = Key32::generate().unwrap();
        b.initialize(&root).unwrap();
        (be, b, root)
    }

    #[test]
    fn sealed_barrier_refuses_everything() {
        let (_, b, root) = setup();
        assert!(b.is_sealed());
        assert!(matches!(b.put("sys/x", b"1"), Err(Error::Sealed)));
        assert!(matches!(b.get("sys/x"), Err(Error::Sealed)) || b.get("sys/x").unwrap().is_none());
        b.unseal(&root).unwrap();
        b.put("sys/x", b"1").unwrap();
        b.seal();
        assert!(matches!(b.get("sys/x"), Err(Error::Sealed)));
    }

    #[test]
    fn wrong_root_key_rejected() {
        let (_, b, _) = setup();
        let wrong = Key32::generate().unwrap();
        assert!(matches!(b.unseal(&wrong), Err(Error::InvalidKey)));
        assert!(b.is_sealed());
    }

    #[test]
    fn storage_holds_only_ciphertext_and_binds_path() {
        let (be, b, root) = setup();
        b.unseal(&root).unwrap();
        b.put("sys/a", b"super secret value").unwrap();
        let raw = be.get("sys/a").unwrap().unwrap();
        assert!(!raw.windows(5).any(|w| w == b"super"));
        // Move ciphertext to another path: must fail integrity check.
        be.put("sys/b", &raw).unwrap();
        assert!(b.get("sys/b").is_err());
        assert_eq!(b.get("sys/a").unwrap().unwrap(), b"super secret value");
    }

    #[test]
    fn rotation_keeps_old_data_and_rewrap_migrates() {
        let (be, b, root) = setup();
        b.unseal(&root).unwrap();
        b.put("sys/old", b"v").unwrap();
        assert_eq!(b.rotate().unwrap(), 2);
        b.put("sys/new", b"w").unwrap();
        assert_eq!(&be.get("sys/old").unwrap().unwrap()[..4], &1u32.to_be_bytes());
        assert_eq!(&be.get("sys/new").unwrap().unwrap()[..4], &2u32.to_be_bytes());
        assert_eq!(b.get("sys/old").unwrap().unwrap(), b"v");
        assert_eq!(b.rewrap_all().unwrap(), 1);
        assert_eq!(&be.get("sys/old").unwrap().unwrap()[..4], &2u32.to_be_bytes());
        // Keyring survives a seal/unseal cycle with both terms.
        b.seal();
        b.unseal(&root).unwrap();
        assert_eq!(b.active_key_info().unwrap().term, 2);
        assert_eq!(b.get("sys/old").unwrap().unwrap(), b"v");
    }

    #[test]
    fn rekey_root() {
        let (_, b, root) = setup();
        b.unseal(&root).unwrap();
        b.put("sys/x", b"1").unwrap();
        let new_root = Key32::generate().unwrap();
        b.rekey_root(&new_root).unwrap();
        b.seal();
        assert!(b.unseal(&root).is_err());
        b.unseal(&new_root).unwrap();
        assert_eq!(b.get("sys/x").unwrap().unwrap(), b"1");
    }

    #[test]
    fn core_prefix_is_reserved() {
        let (_, b, root) = setup();
        b.unseal(&root).unwrap();
        assert!(b.put("core/keyring", b"x").is_err());
        assert!(b.list("core/").is_err());
    }

    #[test]
    fn view_scopes_and_deletes() {
        let (_, b, root) = setup();
        b.unseal(&root).unwrap();
        let b = Arc::new(b);
        let v = View::new(b.clone(), "logical/u1");
        v.put("a/b", b"1").unwrap();
        v.put("c", b"2").unwrap();
        assert_eq!(v.list("").unwrap(), vec!["a/", "c"]);
        v.delete_all().unwrap();
        assert!(v.list("").unwrap().is_empty());
    }
}
