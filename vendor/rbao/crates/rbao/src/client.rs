//! Minimal CLI client for the HTTP API.
use serde_json::{json, Map, Value};

pub struct Client {
    pub addr: String,
    pub token: Option<String>,
    agent: ureq::Agent,
}

fn env_first(names: &[&str]) -> Option<String> {
    names.iter().find_map(|n| std::env::var(n).ok().filter(|v| !v.is_empty()))
}

/// Reverse the generate-root one-time-pad encoding: token = encoded XOR otp.
pub fn decode_otp_token(encoded: &str, otp: &str) -> Option<String> {
    use base64::Engine as _;
    let b = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let (e, o) = (b.decode(encoded).ok()?, b.decode(otp).ok()?);
    if e.len() > o.len() {
        return None;
    }
    String::from_utf8(e.iter().zip(o.iter()).map(|(a, b)| a ^ b).collect()).ok()
}

impl Client {
    pub fn clone_cfg(&self) -> Client {
        Client { addr: self.addr.clone(), token: self.token.clone(), agent: self.agent.clone() }
    }

    pub fn from_env(addr: Option<String>) -> Client {
        let addr = addr.or_else(|| env_first(&["RBAO_ADDR", "BAO_ADDR", "VAULT_ADDR"])).unwrap_or_else(|| "http://127.0.0.1:8200".into());
        let token = env_first(&["RBAO_TOKEN", "BAO_TOKEN", "VAULT_TOKEN"]);
        let agent: ureq::Agent = ureq::Agent::config_builder().http_status_as_error(false).timeout_global(Some(std::time::Duration::from_secs(30))).build().into();
        Client { addr: addr.trim_end_matches('/').to_string(), token, agent }
    }

    /// Returns (status, body). Method is one of GET/PUT/DELETE/LIST.
    pub fn call(&self, method: &str, path: &str, body: Option<Value>) -> Result<(u16, Value), String> {
        let path = path.trim_start_matches('/');
        let (m, url) = match method {
            "LIST" => ("GET", format!("{}/v1/{}?list=true", self.addr, path)),
            m => (m, format!("{}/v1/{}", self.addr, path)),
        };
        let tok = self.token.clone();
        let res = match m {
            "GET" | "DELETE" => {
                let mut r = if m == "GET" { self.agent.get(&url) } else { self.agent.delete(&url) };
                if let Some(t) = &tok {
                    r = r.header("X-Rbao-Token", t);
                }
                r.call()
            }
            _ => {
                let mut r = self.agent.put(&url);
                if let Some(t) = &tok {
                    r = r.header("X-Rbao-Token", t);
                }
                r.send_json(body.unwrap_or(json!({})))
            }
        };
        let mut resp = res.map_err(|e| format!("request failed: {e}"))?;
        let status = resp.status().as_u16();
        let text = resp.body_mut().read_to_string().map_err(|e| e.to_string())?;
        let v = if text.is_empty() { Value::Null } else { serde_json::from_str(&text).unwrap_or(Value::String(text)) };
        Ok((status, v))
    }
}

/// Parse `k=v` pairs; values are JSON when they parse as JSON, else strings.
/// `k=@file` reads the value from a file; `-` as the only arg reads a JSON object from stdin.
pub fn parse_kv(args: &[String]) -> Result<Map<String, Value>, String> {
    let mut m = Map::new();
    if args.len() == 1 && args[0] == "-" {
        let mut s = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut s).map_err(|e| e.to_string())?;
        return match serde_json::from_str(&s).map_err(|e| e.to_string())? {
            Value::Object(o) => Ok(o),
            _ => Err("stdin must be a JSON object".into()),
        };
    }
    for a in args {
        let (k, v) = a.split_once('=').ok_or_else(|| format!("expected key=value, got '{a}'"))?;
        let val = if let Some(f) = v.strip_prefix('@') {
            Value::String(std::fs::read_to_string(f).map_err(|e| format!("{f}: {e}"))?)
        } else {
            serde_json::from_str::<Value>(v).ok().filter(|x| !x.is_string()).unwrap_or_else(|| Value::String(v.to_string()))
        };
        m.insert(k.to_string(), val);
    }
    Ok(m)
}
