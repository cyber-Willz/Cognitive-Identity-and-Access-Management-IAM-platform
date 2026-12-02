use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    Read,
    /// Write whose create-vs-update nature is not (yet) known.
    Write,
    Create,
    Update,
    Delete,
    List,
    /// Partial update (HTTP PATCH, JSON merge-patch semantics).
    Patch,
}

impl Operation {
    pub fn as_str(&self) -> &'static str {
        match self {
            Operation::Read => "read",
            Operation::Write => "write",
            Operation::Create => "create",
            Operation::Update => "update",
            Operation::Delete => "delete",
            Operation::List => "list",
            Operation::Patch => "patch",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Request {
    pub op: Operation,
    pub path: String,
    pub data: Map<String, Value>,
    pub token: Option<String>,
    pub remote_addr: Option<String>,
    /// Requested response-wrapping TTL in seconds (`X-Vault-Wrap-TTL`).
    pub wrap_ttl: Option<i64>,
    /// Assigned by the pipeline; lets multi-step operations tie rollbacks to one request.
    pub id: String,
}

impl Request {
    pub fn new(op: Operation, path: &str) -> Self {
        Self { op, path: path.to_string(), data: Map::new(), token: None, remote_addr: None, wrap_ttl: None, id: String::new() }
    }
    pub fn with_token(mut self, t: &str) -> Self {
        self.token = Some(t.to_string());
        self
    }
    pub fn with_wrap_ttl(mut self, ttl: i64) -> Self {
        self.wrap_ttl = Some(ttl);
        self
    }
    pub fn with_remote(mut self, addr: &str) -> Self {
        self.remote_addr = Some(addr.to_string());
        self
    }
    pub fn with_data(mut self, v: Value) -> Self {
        if let Value::Object(m) = v {
            self.data = m;
        }
        self
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AuthResponse {
    pub client_token: String,
    pub accessor: String,
    pub policies: Vec<String>,
    pub token_policies: Vec<String>,
    pub metadata: std::collections::BTreeMap<String, String>,
    pub lease_duration: i64,
    pub renewable: bool,
    pub orphan: bool,
    pub num_uses: i64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct WrapInfo {
    pub token: String,
    pub accessor: String,
    pub ttl: i64,
    pub creation_time: String,
    pub creation_path: String,
}

#[derive(Debug, Clone, Default)]
pub struct Response {
    pub wrap_info: Option<WrapInfo>,
    pub data: Option<Value>,
    pub auth: Option<AuthResponse>,
    pub lease_duration: i64,
    pub renewable: bool,
    pub warnings: Vec<String>,
    pub request_id: String,
}

impl Response {
    pub fn data(v: Value) -> Self {
        Self { data: Some(v), ..Default::default() }
    }
    pub fn empty() -> Self {
        Self::default()
    }
}
