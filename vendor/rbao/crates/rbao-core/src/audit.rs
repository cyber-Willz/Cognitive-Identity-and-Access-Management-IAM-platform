//! Tamper-evident, fail-closed audit logging.
//!
//! * Every scalar leaf under `data` (strings, numbers, bools) is replaced by
//!   `hmac-sha256:<hex>` keyed with a per-installation salt held in the
//!   barrier, so logs can be correlated but never reveal secrets. (Numbers are
//!   hashed too - a PIN is a secret.)
//! * File entries form a hash chain: each carries `seq` and `prev`
//!   (SHA-256 of the previous line). Deleting or editing a line is detected by
//!   [`verify_chain`].
//! * If audit devices are configured and none can durably record an entry the
//!   request is refused.
use crate::error::{Error, Result};
use parking_lot::{Mutex, RwLock};
use rbao_crypto::{hmac_sha256, sha256_hex};
use serde_json::{json, Map, Value};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub trait AuditSink: Send + Sync {
    fn name(&self) -> String;
    /// `entry` has no seq/prev yet; the sink chains and persists it.
    fn write(&self, entry: Map<String, Value>) -> Result<()>;
}

struct Chain {
    seq: u64,
    prev: String,
}

pub struct FileSink {
    path: PathBuf,
    inner: Mutex<(File, Chain)>,
}

impl FileSink {
    pub fn open(path: impl Into<PathBuf>) -> Result<Self> {
        let path = path.into();
        let mut opts = OpenOptions::new();
        opts.create(true).append(true).read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&path)?;
        let chain = Self::resume(&mut f)?;
        Ok(Self { path, inner: Mutex::new((f, chain)) })
    }

    fn resume(f: &mut File) -> Result<Chain> {
        let len = f.metadata()?.len();
        if len == 0 {
            return Ok(Chain { seq: 0, prev: "genesis".into() });
        }
        let start = len.saturating_sub(1 << 20);
        f.seek(SeekFrom::Start(start))?;
        let mut buf = String::new();
        f.read_to_string(&mut buf).map_err(|_| Error::Storage("audit log tail is not utf-8".into()))?;
        let last = buf.lines().rev().find(|l| !l.trim().is_empty()).ok_or_else(|| Error::Storage("audit log tail unreadable".into()))?;
        let v: Value = serde_json::from_str(last).map_err(|_| Error::Storage("audit log tail corrupt".into()))?;
        Ok(Chain { seq: v["seq"].as_u64().unwrap_or(0), prev: sha256_hex(last.as_bytes()) })
    }
}

impl AuditSink for FileSink {
    fn name(&self) -> String {
        format!("file:{}", self.path.display())
    }
    fn write(&self, mut entry: Map<String, Value>) -> Result<()> {
        let mut g = self.inner.lock();
        let (file, chain) = &mut *g;
        entry.insert("seq".into(), json!(chain.seq + 1));
        entry.insert("prev".into(), json!(chain.prev));
        let line = serde_json::to_string(&Value::Object(entry))?;
        file.write_all(line.as_bytes())?;
        file.write_all(b"\n")?;
        file.sync_data()?;
        chain.seq += 1;
        chain.prev = sha256_hex(line.as_bytes());
        Ok(())
    }
}

/// In-memory sink for tests; `fail` simulates a broken device.
#[derive(Default)]
pub struct MemSink {
    pub lines: Mutex<Vec<Value>>,
    pub fail: std::sync::atomic::AtomicBool,
}
impl AuditSink for MemSink {
    fn name(&self) -> String {
        "mem".into()
    }
    fn write(&self, entry: Map<String, Value>) -> Result<()> {
        if self.fail.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(Error::Storage("simulated audit failure".into()));
        }
        self.lines.lock().push(Value::Object(entry));
        Ok(())
    }
}

#[derive(Default)]
pub struct AuditBroker {
    sinks: RwLock<Vec<Arc<dyn AuditSink>>>,
    salt: RwLock<Option<Vec<u8>>>,
}

impl AuditBroker {
    pub fn add_sink(&self, s: Arc<dyn AuditSink>) {
        self.sinks.write().push(s);
    }
    pub fn sink_names(&self) -> Vec<String> {
        self.sinks.read().iter().map(|s| s.name()).collect()
    }
    pub fn set_salt(&self, salt: Option<Vec<u8>>) {
        *self.salt.write() = salt;
    }
    pub fn enabled(&self) -> bool {
        !self.sinks.read().is_empty()
    }

    pub fn hash_value(&self, v: &Value) -> Value {
        let salt = self.salt.read();
        let Some(salt) = salt.as_ref() else { return Value::String("<unsalted>".into()) };
        hash_leaves(salt, v)
    }

    pub fn hash_str(&self, s: &str) -> String {
        let salt = self.salt.read();
        match salt.as_ref() {
            Some(k) => format!("hmac-sha256:{}", hex::encode(hmac_sha256(k, s.as_bytes()))),
            None => "<unsalted>".into(),
        }
    }

    pub fn log(&self, entry: Map<String, Value>) -> Result<()> {
        let sinks = self.sinks.read();
        if sinks.is_empty() {
            return Ok(());
        }
        let mut ok = false;
        for s in sinks.iter() {
            match s.write(entry.clone()) {
                Ok(()) => ok = true,
                Err(e) => tracing_warn(&s.name(), &e),
            }
        }
        if ok {
            Ok(())
        } else {
            Err(Error::AuditFailed)
        }
    }
}

fn tracing_warn(name: &str, e: &Error) {
    eprintln!("rbao: audit sink {name} failed: {e:?}");
}

fn hash_leaves(salt: &[u8], v: &Value) -> Value {
    match v {
        Value::Object(m) => Value::Object(m.iter().map(|(k, x)| (k.clone(), hash_leaves(salt, x))).collect()),
        Value::Array(a) => Value::Array(a.iter().map(|x| hash_leaves(salt, x)).collect()),
        Value::Null => Value::Null,
        other => {
            let repr = match other {
                Value::String(s) => s.clone(),
                o => o.to_string(),
            };
            Value::String(format!("hmac-sha256:{}", hex::encode(hmac_sha256(salt, repr.as_bytes()))))
        }
    }
}

/// Verify an audit file's hash chain. Returns the number of entries.
pub fn verify_chain(path: &Path) -> std::result::Result<u64, String> {
    let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    let mut prev = "genesis".to_string();
    let mut expect_seq: Option<u64> = None;
    let mut n = 0;
    for (i, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let v: Value = serde_json::from_str(line).map_err(|_| format!("line {}: not valid JSON", i + 1))?;
        let seq = v["seq"].as_u64().ok_or(format!("line {}: missing seq", i + 1))?;
        if let Some(e) = expect_seq {
            if seq != e {
                return Err(format!("line {}: sequence gap (expected {e}, got {seq}) - entries removed?", i + 1));
            }
            if v["prev"].as_str() != Some(prev.as_str()) {
                return Err(format!("line {}: hash chain broken - an earlier entry was modified", i + 1));
            }
        } else if seq == 1 && v["prev"].as_str() != Some("genesis") {
            return Err(format!("line {}: first entry has wrong anchor", i + 1));
        }
        expect_seq = Some(seq + 1);
        prev = sha256_hex(line.as_bytes());
        n += 1;
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashing_covers_all_scalars() {
        let b = AuditBroker::default();
        b.set_salt(Some(vec![7; 32]));
        let h = b.hash_value(&json!({"pw":"hunter2","pin":1234,"n":{"x":[true,"y"]},"z":null}));
        let s = h.to_string();
        assert!(!s.contains("hunter2") && !s.contains("1234"));
        assert!(s.contains("hmac-sha256:"));
        assert_eq!(h["z"], Value::Null);
        assert_eq!(b.hash_value(&json!("a")), b.hash_value(&json!("a")));
    }

    #[test]
    fn chain_detects_tamper_and_deletion() {
        let dir = std::env::temp_dir().join(format!("rbao-audit-{}", hex::encode(rbao_crypto::random_bytes(6).unwrap())));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("a.log");
        {
            let s = FileSink::open(&p).unwrap();
            for i in 0..4 {
                let mut m = Map::new();
                m.insert("i".into(), json!(i));
                s.write(m).unwrap();
            }
        }
        assert_eq!(verify_chain(&p).unwrap(), 4);
        // Reopen resumes the chain.
        {
            let s = FileSink::open(&p).unwrap();
            let mut m = Map::new();
            m.insert("i".into(), json!(4));
            s.write(m).unwrap();
        }
        assert_eq!(verify_chain(&p).unwrap(), 5);
        let text = std::fs::read_to_string(&p).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        // Delete a middle line.
        let del: Vec<&str> = lines.iter().enumerate().filter(|(i, _)| *i != 2).map(|(_, l)| *l).collect();
        std::fs::write(&p, del.join("\n") + "\n").unwrap();
        assert!(verify_chain(&p).is_err());
        // Modify a line.
        let mut m: Vec<String> = lines.iter().map(|s| s.to_string()).collect();
        m[1] = m[1].replace("\"i\":1", "\"i\":9");
        std::fs::write(&p, m.join("\n") + "\n").unwrap();
        assert!(verify_chain(&p).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn fail_closed_semantics() {
        let b = AuditBroker::default();
        assert!(b.log(Map::new()).is_ok(), "no sinks configured: nothing to fail");
        let bad = Arc::new(MemSink::default());
        bad.fail.store(true, std::sync::atomic::Ordering::SeqCst);
        b.add_sink(bad.clone());
        assert!(matches!(b.log(Map::new()), Err(Error::AuditFailed)));
        b.add_sink(Arc::new(MemSink::default()));
        assert!(b.log(Map::new()).is_ok(), "one healthy device is enough");
    }
}
