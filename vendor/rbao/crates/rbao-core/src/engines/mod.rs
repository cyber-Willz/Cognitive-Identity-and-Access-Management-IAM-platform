pub mod kv;
pub mod transit;

use crate::barrier::View;
use crate::error::{bad, Result};
use crate::types::{Operation, Response};
use serde_json::{Map, Value};

pub trait Engine: Send + Sync {
    fn kind(&self) -> &'static str;
    /// `Some(true/false)` if the engine can say whether a write targets an
    /// existing entry (lets ACLs distinguish `create` from `update`).
    fn exists(&self, _view: &View, _path: &str) -> Result<Option<bool>> {
        Ok(None)
    }
    fn handle(&self, view: &View, op: Operation, path: &str, data: &Map<String, Value>) -> Result<Response>;
}

pub fn new_engine(kind: &str) -> Result<Box<dyn Engine>> {
    match kind {
        "kv" | "kv-v2" => Ok(Box::new(kv::Kv::default())),
        "transit" => Ok(Box::new(transit::Transit::default())),
        other => bad(format!("unknown secrets engine type '{other}'")),
    }
}

pub(crate) fn str_field<'a>(d: &'a Map<String, Value>, k: &str) -> Result<Option<&'a str>> {
    match d.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s)),
        Some(_) => bad(format!("'{k}' must be a string")),
    }
}

pub(crate) fn int_field(d: &Map<String, Value>, k: &str) -> Result<Option<i64>> {
    match d.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n.as_i64().map(Some).ok_or_else(|| crate::Error::BadRequest(format!("'{k}' must be an integer"))),
        Some(Value::String(s)) => s.parse().map(Some).map_err(|_| crate::Error::BadRequest(format!("'{k}' must be an integer"))),
        Some(_) => bad(format!("'{k}' must be an integer")),
    }
}

pub(crate) fn bool_field(d: &Map<String, Value>, k: &str) -> Result<Option<bool>> {
    match d.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(Value::String(s)) => match s.as_str() {
            "true" => Ok(Some(true)),
            "false" => Ok(Some(false)),
            _ => bad(format!("'{k}' must be a boolean")),
        },
        Some(_) => bad(format!("'{k}' must be a boolean")),
    }
}
