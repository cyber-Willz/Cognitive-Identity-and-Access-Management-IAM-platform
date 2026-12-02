//! Physical storage backends. Backends only ever see ciphertext (the barrier
//! sits above them) except for the few `core/*` bootstrap keys, which are
//! themselves AEAD-sealed by the seal layer.
use crate::error::{Error, Result};
use parking_lot::{Mutex, RwLock};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

pub trait Backend: Send + Sync {
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>>;
    fn put(&self, key: &str, value: &[u8]) -> Result<()>;
    fn delete(&self, key: &str) -> Result<()>;
    /// One-level listing under `prefix` (which is "" or ends with '/'),
    /// sorted; sub-directories carry a trailing '/'.
    fn list(&self, prefix: &str) -> Result<Vec<String>>;
}

pub fn validate_key(key: &str) -> Result<()> {
    if key.is_empty() || key.len() > 1024 || key.starts_with('/') || key.ends_with('/') {
        return Err(Error::BadRequest("invalid storage key".into()));
    }
    for seg in key.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg.contains('\0') {
            return Err(Error::BadRequest("invalid storage key segment".into()));
        }
    }
    Ok(())
}

fn validate_prefix(prefix: &str) -> Result<()> {
    if prefix.is_empty() {
        return Ok(());
    }
    if !prefix.ends_with('/') {
        return Err(Error::BadRequest("list prefix must end with '/'".into()));
    }
    validate_key(prefix.trim_end_matches('/'))
}

/// In-memory backend (tests, dev mode).
#[derive(Default)]
pub struct InMemBackend {
    map: Mutex<BTreeMap<String, Vec<u8>>>,
}

impl InMemBackend {
    pub fn new() -> Self {
        Self::default()
    }
}

impl Backend for InMemBackend {
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        validate_key(key)?;
        Ok(self.map.lock().get(key).cloned())
    }
    fn put(&self, key: &str, value: &[u8]) -> Result<()> {
        validate_key(key)?;
        self.map.lock().insert(key.to_string(), value.to_vec());
        Ok(())
    }
    fn delete(&self, key: &str) -> Result<()> {
        validate_key(key)?;
        self.map.lock().remove(key);
        Ok(())
    }
    fn list(&self, prefix: &str) -> Result<Vec<String>> {
        validate_prefix(prefix)?;
        let map = self.map.lock();
        let mut out = BTreeSet::new();
        for k in map.range(prefix.to_string()..) {
            let Some(rest) = k.0.strip_prefix(prefix) else { break };
            match rest.find('/') {
                Some(i) => out.insert(rest[..=i].to_string()),
                None => out.insert(rest.to_string()),
            };
        }
        Ok(out.into_iter().collect())
    }
}

/// Crash-safe filesystem backend.
///
/// Layout: each key segment is percent-escaped into a directory name; the leaf
/// is `<escaped>.val`. Because `.` is always escaped inside names, a leaf can
/// never collide with a directory, so `a` and `a/b` coexist. Writes go to a
/// temp file, are fsynced, atomically renamed, and the directory is fsynced.
pub struct FileBackend {
    root: PathBuf,
    lock: RwLock<()>,
    fold: bool,
}

const FORMAT_MARKER: &str = ".rbao-store-format";

const LEAF_EXT: &str = ".val";

/// `fold`: also escape upper-case letters so that keys differing only by case
/// can never alias the same file on a case-insensitive filesystem (macOS,
/// Windows). New stores always fold; legacy stores (no format marker) do not,
/// to keep their existing file names valid.
fn esc(seg: &str, fold: bool) -> Result<String> {
    let mut out = String::with_capacity(seg.len());
    for b in seg.bytes() {
        match b {
            b'A'..=b'Z' if !fold => out.push(b as char),
            b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    if out.len() + LEAF_EXT.len() > 250 {
        return Err(Error::BadRequest("storage key segment too long".into()));
    }
    Ok(out)
}

fn unesc(name: &str) -> Option<String> {
    let bytes = name.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let h = name.get(i + 1..i + 3)?;
            out.push(u8::from_str_radix(h, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

impl FileBackend {
    pub fn open(root: impl Into<PathBuf>) -> Result<Self> {
        let root = root.into();
        fs::create_dir_all(&root)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700))?;
        }
        let marker = root.join(FORMAT_MARKER);
        let fold = if marker.exists() {
            fs::read_to_string(&marker)?.trim() == "2"
        } else if fs::read_dir(&root)?.next().is_none() {
            fs::write(&marker, "2\n")?;
            true
        } else {
            // Pre-existing store from before the marker: keep its naming, but say so if it is at risk.
            let probe = root.join(".case-probe");
            let _ = fs::write(&probe, b"");
            if root.join(".CASE-PROBE").exists() {
                eprintln!("rbao: WARNING: legacy store on a case-insensitive filesystem; keys differing only by case may collide. Migrate to a fresh store via the API.");
            }
            let _ = fs::remove_file(&probe);
            false
        };
        Ok(Self { root, lock: RwLock::new(()), fold })
    }

    fn dir_for(&self, segs: &[&str]) -> Result<PathBuf> {
        let mut p = self.root.clone();
        for s in segs {
            p.push(esc(s, self.fold)?);
        }
        Ok(p)
    }

    fn leaf(&self, key: &str) -> Result<PathBuf> {
        let segs: Vec<&str> = key.split('/').collect();
        let (last, dirs) = segs.split_last().expect("validated non-empty");
        let mut p = self.dir_for(dirs)?;
        p.push(format!("{}{LEAF_EXT}", esc(last, self.fold)?));
        Ok(p)
    }

    fn prune_empty_dirs(&self, mut dir: PathBuf) {
        while dir != self.root && dir.starts_with(&self.root) {
            if fs::remove_dir(&dir).is_err() {
                break; // not empty (or gone)
            }
            if !dir.pop() {
                break;
            }
        }
    }
}

fn fsync_dir(dir: &Path) {
    #[cfg(unix)]
    if let Ok(d) = fs::File::open(dir) {
        let _ = d.sync_all();
    }
    #[cfg(not(unix))]
    let _ = dir;
}

impl Backend for FileBackend {
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        validate_key(key)?;
        let _g = self.lock.read();
        match fs::read(self.leaf(key)?) {
            Ok(b) => Ok(Some(b)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn put(&self, key: &str, value: &[u8]) -> Result<()> {
        validate_key(key)?;
        let _g = self.lock.write();
        let path = self.leaf(key)?;
        let dir = path.parent().expect("leaf has parent").to_path_buf();
        fs::create_dir_all(&dir)?;
        let mut tmp_id = [0u8; 8];
        rbao_crypto::fill_random(&mut tmp_id)?;
        let tmp = dir.join(format!(".tmp-{}", hex::encode(tmp_id)));
        {
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(&tmp)?;
            f.write_all(value)?;
            f.sync_all()?;
        }
        if let Err(e) = fs::rename(&tmp, &path) {
            let _ = fs::remove_file(&tmp);
            return Err(e.into());
        }
        fsync_dir(&dir);
        Ok(())
    }

    fn delete(&self, key: &str) -> Result<()> {
        validate_key(key)?;
        let _g = self.lock.write();
        let path = self.leaf(key)?;
        match fs::remove_file(&path) {
            Ok(()) => {
                if let Some(d) = path.parent() {
                    fsync_dir(d);
                    self.prune_empty_dirs(d.to_path_buf());
                }
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>> {
        validate_prefix(prefix)?;
        let _g = self.lock.read();
        let segs: Vec<&str> = if prefix.is_empty() { vec![] } else { prefix.trim_end_matches('/').split('/').collect() };
        let dir = self.dir_for(&segs)?;
        let rd = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
            Err(e) => return Err(e.into()),
        };
        let mut out = BTreeSet::new();
        for ent in rd {
            let ent = ent?;
            let name = ent.file_name().to_string_lossy().into_owned();
            if name.starts_with(".tmp-") || name == FORMAT_MARKER {
                continue;
            }
            if ent.file_type()?.is_dir() {
                if let Some(n) = unesc(&name) {
                    out.insert(format!("{n}/"));
                }
            } else if let Some(stem) = name.strip_suffix(LEAF_EXT) {
                if let Some(n) = unesc(stem) {
                    out.insert(n);
                }
            }
        }
        Ok(out.into_iter().collect())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub fn exercise(b: &dyn Backend) {
        assert_eq!(b.get("a/b").unwrap(), None);
        b.put("a/b", b"1").unwrap();
        b.put("a", b"leaf-and-dir").unwrap();
        b.put("a/c/d", b"2").unwrap();
        b.put("w e!/ird.name", b"3").unwrap();
        assert_eq!(b.get("a/b").unwrap().unwrap(), b"1");
        assert_eq!(b.get("a").unwrap().unwrap(), b"leaf-and-dir");
        assert_eq!(b.list("").unwrap(), vec!["a", "a/", "w e!/"]);
        assert_eq!(b.list("a/").unwrap(), vec!["b", "c/"]);
        assert_eq!(b.list("w e!/").unwrap(), vec!["ird.name"]);
        b.put("a/b", b"updated").unwrap();
        assert_eq!(b.get("a/b").unwrap().unwrap(), b"updated");
        b.delete("a/c/d").unwrap();
        b.delete("a/c/d").unwrap(); // idempotent
        assert_eq!(b.list("a/").unwrap(), vec!["b"]);
        assert!(b.put("../x", b"").is_err());
        assert!(b.put("a//b", b"").is_err());
        assert!(b.put("/a", b"").is_err());
        assert!(b.list("a").is_err());
    }

    #[test]
    fn inmem() {
        exercise(&InMemBackend::new());
    }

    #[test]
    fn new_stores_never_alias_keys_that_differ_by_case() {
        let dir = std::env::temp_dir().join(format!("rbao-case-{}", hex::encode(rbao_crypto::random_bytes(6).unwrap())));
        let b = FileBackend::open(&dir).unwrap();
        b.put("kv/Secret", b"upper").unwrap();
        b.put("kv/secret", b"lower").unwrap();
        assert_eq!(b.get("kv/Secret").unwrap().unwrap(), b"upper");
        assert_eq!(b.list("kv/").unwrap(), vec!["Secret", "secret"]);
        // On disk, no file or directory name differs from another only by case.
        let names: Vec<String> = fs::read_dir(dir.join("kv")).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().to_lowercase()).collect();
        let uniq: BTreeSet<_> = names.iter().collect();
        assert_eq!(names.len(), uniq.len());
        // Legacy layout (no marker, existing data) keeps its names.
        let legacy = std::env::temp_dir().join(format!("rbao-legacy-{}", hex::encode(rbao_crypto::random_bytes(6).unwrap())));
        fs::create_dir_all(legacy.join("kv")).unwrap();
        fs::write(legacy.join("kv").join("Old.val"), b"legacy").unwrap();
        let l = FileBackend::open(&legacy).unwrap();
        assert_eq!(l.get("kv/Old").unwrap().unwrap(), b"legacy");
        let _ = fs::remove_dir_all(dir);
        let _ = fs::remove_dir_all(legacy);
    }

    #[test]
    fn file() {
        let dir = std::env::temp_dir().join(format!("rbao-test-{}", hex::encode(rbao_crypto::random_bytes(6).unwrap())));
        exercise(&FileBackend::open(&dir).unwrap());
        // Re-open: data persisted.
        let b = FileBackend::open(&dir).unwrap();
        assert_eq!(b.get("a/b").unwrap().unwrap(), b"updated");
        let _ = fs::remove_dir_all(dir);
    }
}
