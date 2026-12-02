//! Versioned key/value engine (API-compatible with KV v2).
//!
//! Crash safety: a version blob is written *before* the metadata that
//! references it, so a crash can leave an unreferenced blob but never a
//! metadata pointer to a missing version.
use super::{bool_field, int_field, Engine};
use crate::barrier::View;
use crate::error::{bad, Error, Result};
use crate::types::{Operation, Response};
use crate::util::{now, rfc3339};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

const MAX_VALUE: usize = 512 * 1024;
const MAX_KEY: usize = 512;

#[derive(Default)]
pub struct Kv {
    lock: Mutex<()>,
}

#[derive(Serialize, Deserialize, Clone)]
struct Config {
    max_versions: u32,
    cas_required: bool,
    /// Seconds after which a new version is treated as deleted (0 = never).
    #[serde(default)]
    delete_version_after: i64,
}
impl Default for Config {
    fn default() -> Self {
        Config { max_versions: 10, cas_required: false, delete_version_after: 0 }
    }
}

#[derive(Serialize, Deserialize, Clone)]
struct VersionMeta {
    created: i64,
    deleted: Option<i64>,
    destroyed: bool,
    /// Scheduled deletion time (from `delete_version_after`); lazily enforced.
    #[serde(default)]
    delete_after: Option<i64>,
}

impl VersionMeta {
    /// The time this version was (or will be) deleted, if it has been.
    fn deletion(&self) -> Option<i64> {
        self.deleted.or(self.delete_after)
    }
    fn is_deleted(&self) -> bool {
        self.deleted.is_some() || self.delete_after.is_some_and(|t| t <= now())
    }
}

#[derive(Serialize, Deserialize, Clone)]
struct Meta {
    current: u64,
    oldest: u64,
    max_versions: u32,
    cas_required: bool,
    #[serde(default)]
    delete_version_after: i64,
    created: i64,
    updated: i64,
    versions: BTreeMap<u64, VersionMeta>,
    custom: BTreeMap<String, String>,
}

fn merge_patch(target: &mut Value, patch: &Value) {
    match patch {
        Value::Object(p) => {
            if !target.is_object() {
                *target = Value::Object(Map::new());
            }
            let t = target.as_object_mut().expect("just ensured object");
            for (k, v) in p {
                if v.is_null() {
                    t.remove(k);
                } else {
                    merge_patch(t.entry(k.clone()).or_insert(Value::Null), v);
                }
            }
        }
        other => *target = other.clone(),
    }
}

fn key_of(rest: &str) -> Result<&str> {
    if rest.is_empty() || rest.len() > MAX_KEY || rest.ends_with('/') {
        return bad("invalid key");
    }
    Ok(rest)
}

fn cfg(view: &View) -> Result<Config> {
    Ok(view.get_json("config")?.unwrap_or_default())
}

fn meta_of(view: &View, key: &str) -> Result<Option<Meta>> {
    view.get_json(&format!("meta/{key}"))
}

fn versions_arg(d: &Map<String, Value>) -> Result<Vec<u64>> {
    let Some(Value::Array(a)) = d.get("versions") else { return bad("'versions' must be a list of integers") };
    if a.is_empty() || a.len() > 1000 {
        return bad("'versions' must contain 1..1000 entries");
    }
    a.iter().map(|v| v.as_u64().filter(|n| *n > 0).ok_or_else(|| Error::BadRequest("invalid version".into()))).collect()
}

fn version_json(n: u64, v: &VersionMeta, custom: &BTreeMap<String, String>) -> Value {
    json!({
        "version": n,
        "created_time": rfc3339(v.created),
        "deletion_time": v.deletion().map(rfc3339).unwrap_or_default(),
        "destroyed": v.destroyed,
        "custom_metadata": if custom.is_empty() { Value::Null } else { json!(custom) },
    })
}

impl Engine for Kv {
    fn kind(&self) -> &'static str {
        "kv"
    }

    fn exists(&self, view: &View, path: &str) -> Result<Option<bool>> {
        if let Some(k) = path.strip_prefix("data/") {
            return Ok(Some(meta_of(view, key_of(k)?)?.is_some()));
        }
        if let Some(k) = path.strip_prefix("metadata/") {
            return Ok(Some(meta_of(view, key_of(k)?)?.is_some()));
        }
        Ok(None)
    }

    fn handle(&self, view: &View, op: Operation, path: &str, d: &Map<String, Value>) -> Result<Response> {
        use Operation::*;
        let is_write = matches!(op, Write | Create | Update);
        if path == "config" {
            return match op {
                Read => {
                    let c = cfg(view)?;
                    Ok(Response::data(json!({"max_versions": c.max_versions, "cas_required": c.cas_required, "delete_version_after": c.delete_version_after})))
                }
                _ if is_write => {
                    let _g = self.lock.lock();
                    let mut c = cfg(view)?;
                    if let Some(m) = int_field(d, "max_versions")? {
                        if !(0..=1000).contains(&m) {
                            return bad("max_versions must be 0..=1000");
                        }
                        c.max_versions = if m == 0 { 10 } else { m as u32 };
                    }
                    if let Some(b) = bool_field(d, "cas_required")? {
                        c.cas_required = b;
                    }
                    if let Some(v) = d.get("delete_version_after") {
                        c.delete_version_after = crate::util::parse_duration(v)?;
                    }
                    view.put_json("config", &c)?;
                    Ok(Response::empty())
                }
                _ => Err(Error::BadRequest("unsupported operation".into())),
            };
        }

        let (verb, rest) = path.split_once('/').unwrap_or((path, ""));
        match (verb, op) {
            ("data", Read) => self.read(view, key_of(rest)?, int_field(d, "version")?.unwrap_or(0)),
            ("data", _) if is_write => self.write(view, key_of(rest)?, d),
            ("data", Patch) => self.patch(view, key_of(rest)?, d),
            ("subkeys", Read) => self.subkeys(view, key_of(rest)?, int_field(d, "version")?.unwrap_or(0), int_field(d, "depth")?.unwrap_or(0)),
            ("data", Delete) => self.set_deleted(view, key_of(rest)?, None, true),
            ("delete", _) if is_write => self.set_deleted(view, key_of(rest)?, Some(versions_arg(d)?), true),
            ("undelete", _) if is_write => self.set_deleted(view, key_of(rest)?, Some(versions_arg(d)?), false),
            ("destroy", _) if is_write => self.destroy(view, key_of(rest)?, versions_arg(d)?),
            ("metadata", Read) => {
                let key = key_of(rest)?;
                let m = meta_of(view, key)?.ok_or_else(|| Error::NotFound("no such key".into()))?;
                let versions: Map<String, Value> =
                    m.versions.iter().map(|(n, v)| (n.to_string(), version_json(*n, v, &BTreeMap::new()))).collect();
                Ok(Response::data(json!({
                    "current_version": m.current, "oldest_version": m.oldest, "max_versions": m.max_versions,
                    "cas_required": m.cas_required, "delete_version_after": m.delete_version_after, "created_time": rfc3339(m.created), "updated_time": rfc3339(m.updated),
                    "custom_metadata": if m.custom.is_empty() { Value::Null } else { json!(m.custom) },
                    "versions": versions,
                })))
            }
            ("metadata", _) if is_write => {
                let key = key_of(rest)?;
                let _g = self.lock.lock();
                let mut m = meta_of(view, key)?.unwrap_or_else(|| new_meta(&cfg(view).unwrap_or_default()));
                if let Some(mv) = int_field(d, "max_versions")? {
                    if !(0..=1000).contains(&mv) {
                        return bad("max_versions must be 0..=1000");
                    }
                    m.max_versions = if mv == 0 { cfg(view)?.max_versions } else { mv as u32 };
                }
                if let Some(b) = bool_field(d, "cas_required")? {
                    m.cas_required = b;
                }
                if let Some(v) = d.get("delete_version_after") {
                    m.delete_version_after = crate::util::parse_duration(v)?;
                }
                if let Some(Value::Object(c)) = d.get("custom_metadata") {
                    if c.len() > 64 {
                        return bad("too many custom_metadata keys (max 64)");
                    }
                    m.custom = c.iter().map(|(k, v)| (k.clone(), v.as_str().unwrap_or_default().to_string())).collect();
                }
                m.updated = now();
                view.put_json(&format!("meta/{key}"), &m)?;
                Ok(Response::empty())
            }
            ("metadata", Delete) => {
                let key = key_of(rest)?;
                let _g = self.lock.lock();
                if let Some(m) = meta_of(view, key)? {
                    view.delete(&format!("meta/{key}"))?; // unreference first
                    for n in m.versions.keys() {
                        view.delete(&format!("ver/{key}/{n}"))?;
                    }
                }
                Ok(Response::empty())
            }
            ("metadata", List) => {
                let prefix = if rest.is_empty() { String::new() } else if rest.ends_with('/') { rest.to_string() } else { format!("{rest}/") };
                Ok(Response::data(json!({"keys": view.list(&format!("meta/{prefix}"))?})))
            }
            _ => Err(Error::NotFound("unsupported path".into())),
        }
    }
}

fn new_meta(c: &Config) -> Meta {
    Meta { current: 0, oldest: 1, max_versions: c.max_versions, cas_required: c.cas_required, delete_version_after: c.delete_version_after, created: now(), updated: now(), versions: BTreeMap::new(), custom: BTreeMap::new() }
}

impl Kv {
    fn read(&self, view: &View, key: &str, version: i64) -> Result<Response> {
        let m = meta_of(view, key)?.ok_or_else(|| Error::NotFound("no such key".into()))?;
        let n = if version <= 0 { m.current } else { version as u64 };
        let v = m.versions.get(&n).ok_or_else(|| Error::NotFound("no such version".into()))?;
        if v.destroyed {
            return Err(Error::NotFound("version has been destroyed".into()));
        }
        if v.is_deleted() {
            return Err(Error::NotFound("version is deleted".into()));
        }
        let data: Value = view.get_json(&format!("ver/{key}/{n}"))?.ok_or_else(|| Error::Internal(format!("missing blob for {key} v{n}")))?;
        Ok(Response::data(json!({"data": data, "metadata": version_json(n, v, &m.custom)})))
    }

    /// JSON merge-patch (RFC 7396) onto the current version: objects merge
    /// recursively, `null` removes a key, anything else replaces. Honours `options.cas`.
    fn patch(&self, view: &View, key: &str, d: &Map<String, Value>) -> Result<Response> {
        let Some(Value::Object(delta)) = d.get("data") else { return bad("'data' must be an object") };
        let _g = self.lock.lock();
        let m = meta_of(view, key)?.ok_or_else(|| Error::NotFound("no such key".into()))?;
        let cur = m.versions.get(&m.current).ok_or_else(|| Error::NotFound("no such version".into()))?;
        if cur.destroyed || cur.is_deleted() {
            return Err(Error::NotFound("current version is deleted or destroyed".into()));
        }
        let mut data: Value = view.get_json(&format!("ver/{key}/{}", m.current))?.ok_or_else(|| Error::Internal(format!("missing blob for {key}")))?;
        merge_patch(&mut data, &Value::Object(delta.clone()));
        let mut body = d.clone();
        body.insert("data".into(), data);
        // Default the CAS check to the version we just read, so a concurrent writer is never clobbered.
        let mut opts = match body.remove("options") {
            Some(Value::Object(o)) => o,
            _ => Map::new(),
        };
        opts.entry("cas").or_insert(json!(m.current));
        body.insert("options".into(), Value::Object(opts));
        drop(_g);
        self.write(view, key, &body)
    }

    /// The key structure of a secret with every value elided.
    fn subkeys(&self, view: &View, key: &str, version: i64, depth: i64) -> Result<Response> {
        let r = self.read(view, key, version)?;
        let data = r.data.as_ref().and_then(|v| v.get("data")).cloned().unwrap_or(Value::Null);
        fn walk(v: &Value, depth: i64, level: i64) -> Value {
            match v {
                Value::Object(m) if !m.is_empty() && (depth == 0 || level < depth) => Value::Object(m.iter().map(|(k, x)| (k.clone(), walk(x, depth, level + 1))).collect()),
                Value::Object(_) | Value::Array(_) | Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => Value::Null,
            }
        }
        let meta = r.data.as_ref().and_then(|v| v.get("metadata")).cloned().unwrap_or(Value::Null);
        Ok(Response::data(json!({"subkeys": walk(&data, depth, 0), "metadata": meta})))
    }

    fn write(&self, view: &View, key: &str, d: &Map<String, Value>) -> Result<Response> {
        let Some(Value::Object(data)) = d.get("data") else { return bad("'data' must be an object") };
        let blob = serde_json::to_vec(data)?;
        if blob.len() > MAX_VALUE {
            return bad("value exceeds maximum size of 512KiB");
        }
        let cas = match d.get("options") {
            Some(Value::Object(o)) => int_field(o, "cas")?,
            _ => None,
        };
        let _g = self.lock.lock();
        let c = cfg(view)?;
        let mut m = meta_of(view, key)?.unwrap_or_else(|| new_meta(&c));
        if (m.cas_required || c.cas_required)
            && cas.is_none() {
                return bad("check-and-set parameter required for this key");
            }
        if let Some(cas) = cas {
            if cas as u64 != m.current {
                return Err(Error::BadRequest(format!("check-and-set parameter did not match the current version ({})", m.current)));
            }
        }
        let n = m.current + 1;
        view.put(&format!("ver/{key}/{n}"), &blob)?;
        let t = now();
        m.versions.insert(n, VersionMeta { created: t, deleted: None, destroyed: false, delete_after: (m.delete_version_after > 0).then(|| t + m.delete_version_after) });
        m.current = n;
        m.updated = now();
        // Enforce max_versions by destroying the oldest.
        let live: Vec<u64> = m.versions.iter().filter(|(_, v)| !v.destroyed).map(|(k, _)| *k).collect();
        if m.max_versions > 0 && live.len() > m.max_versions as usize {
            for old in &live[..live.len() - m.max_versions as usize] {
                if let Some(v) = m.versions.get_mut(old) {
                    v.destroyed = true;
                }
                m.oldest = old + 1;
            }
        }
        view.put_json(&format!("meta/{key}"), &m)?;
        for (num, v) in &m.versions {
            if v.destroyed {
                view.delete(&format!("ver/{key}/{num}"))?;
            }
        }
        Ok(Response::data(version_json(n, &m.versions[&n], &m.custom)))
    }

    fn set_deleted(&self, view: &View, key: &str, versions: Option<Vec<u64>>, deleted: bool) -> Result<Response> {
        let _g = self.lock.lock();
        let Some(mut m) = meta_of(view, key)? else { return Ok(Response::empty()) };
        let targets = versions.unwrap_or_else(|| vec![m.current]);
        for n in targets {
            if let Some(v) = m.versions.get_mut(&n) {
                if !v.destroyed {
                    v.deleted = if deleted { Some(now()) } else { None };
                }
            }
        }
        m.updated = now();
        view.put_json(&format!("meta/{key}"), &m)?;
        Ok(Response::empty())
    }

    fn destroy(&self, view: &View, key: &str, versions: Vec<u64>) -> Result<Response> {
        let _g = self.lock.lock();
        let Some(mut m) = meta_of(view, key)? else { return Ok(Response::empty()) };
        for n in &versions {
            if let Some(v) = m.versions.get_mut(n) {
                v.destroyed = true;
            }
        }
        m.updated = now();
        view.put_json(&format!("meta/{key}"), &m)?;
        for n in versions {
            view.delete(&format!("ver/{key}/{n}"))?;
        }
        Ok(Response::empty())
    }
}
