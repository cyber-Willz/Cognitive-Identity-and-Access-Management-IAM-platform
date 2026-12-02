use axum::body::{to_bytes, Body};
use axum::extract::{ConnectInfo, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, Request as HttpReq, StatusCode};
use axum::response::{IntoResponse, Response as HttpResp};
use axum::Router;
use rbao_core::audit::FileSink;
use rbao_core::ratelimit::RateLimiter;
use rbao_core::storage::{Backend, FileBackend, InMemBackend};
use rbao_core::types::{Operation, Request};
use rbao_core::{Config, Error, SealMode, Vault};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::net::SocketAddr;
use std::sync::Arc;

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct FileConfig {
    pub listen: Option<String>,
    pub storage_path: Option<String>,
    pub audit_file: Option<String>,
    pub max_body_bytes: Option<usize>,
    pub default_lease_ttl_secs: Option<i64>,
    pub max_lease_ttl_secs: Option<i64>,
    /// Allow binding a non-loopback address without TLS (put a TLS proxy in front!).
    pub allow_insecure_listen: Option<bool>,
    /// Refuse to start if memory cannot be locked.
    pub require_mlock: Option<bool>,
    pub seal: Option<SealSection>,
    /// Peers whose `X-Forwarded-For` is trusted (CIDRs), e.g. your TLS proxy.
    pub trusted_proxies: Option<Vec<String>>,
    /// Sustained requests/second per client IP (0/absent = unlimited) and burst size.
    pub rate_limit_per_sec: Option<f64>,
    pub rate_limit_burst: Option<f64>,
    /// Stricter limit for unauthenticated login / ceremony paths.
    pub login_rate_limit_per_sec: Option<f64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealSection {
    /// "shamir" (default) or "static"
    #[serde(rename = "type")]
    pub kind: String,
    /// For "static": file holding 64 hex chars (a 256-bit key); must be mode 0600.
    pub key_file: Option<String>,
}

#[derive(Clone)]
struct App {
    vault: Arc<Vault>,
    max_body: usize,
    trusted: Arc<Vec<rbao_core::util::Cidr>>,
    limiter: Arc<RateLimiter>,
    login_limiter: Arc<RateLimiter>,
}

fn read_static_key(path: &str) -> Result<rbao_crypto::Key32, String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path).map_err(|e| format!("seal key file: {e}"))?.permissions().mode();
        if mode & 0o077 != 0 {
            return Err(format!("seal key file {path} must not be accessible by group/others (chmod 600)"));
        }
    }
    let txt = zeroize::Zeroizing::new(std::fs::read_to_string(path).map_err(|e| format!("seal key file: {e}"))?);
    let raw = zeroize::Zeroizing::new(hex::decode(txt.trim()).map_err(|_| "seal key file must contain 64 hex characters".to_string())?);
    rbao_crypto::Key32::from_slice(&raw).map_err(|_| "seal key must be exactly 32 bytes (64 hex chars)".to_string())
}

pub async fn run(cfg: FileConfig, dev: bool) -> Result<(), String> {
    crate::hardening::harden(cfg.require_mlock.unwrap_or(false))?;
    let listen: SocketAddr = cfg.listen.as_deref().unwrap_or("127.0.0.1:8200").parse().map_err(|e| format!("invalid listen address: {e}"))?;
    if !listen.ip().is_loopback() && !cfg.allow_insecure_listen.unwrap_or(false) {
        return Err("refusing to listen on a non-loopback address without TLS: terminate TLS in a reverse proxy and set allow_insecure_listen = true to acknowledge".into());
    }

    let backend: Arc<dyn Backend> = if dev {
        Arc::new(InMemBackend::new())
    } else {
        let p = cfg.storage_path.as_deref().ok_or("storage_path is required (or use --dev)")?;
        Arc::new(FileBackend::open(p).map_err(|e| format!("storage: {e}"))?)
    };
    let seal = match cfg.seal.as_ref() {
        Some(s) if s.kind == "static" => SealMode::Static(read_static_key(s.key_file.as_deref().ok_or("seal.key_file is required for static seal")?)?),
        Some(s) if s.kind != "shamir" => return Err(format!("unknown seal type '{}'", s.kind)),
        _ => SealMode::Shamir,
    };
    let static_seal = matches!(seal, SealMode::Static(_));
    let mut vcfg = Config { seal, ..Default::default() };
    if let Some(t) = cfg.default_lease_ttl_secs {
        vcfg.default_ttl = t;
    }
    if let Some(t) = cfg.max_lease_ttl_secs {
        vcfg.max_ttl = t;
    }
    let vault = Vault::new(backend, vcfg);

    if let Some(p) = &cfg.audit_file {
        let sink = FileSink::open(p).map_err(|e| format!("audit file: {e}"))?;
        vault.audit().add_sink(Arc::new(sink));
    }

    if dev {
        let init = vault.init(1, 1).map_err(|e| e.to_string())?;
        vault.unseal_share(&init.shares[0]).map_err(|e| e.to_string())?;
        eprintln!("==> rbao DEV MODE: in-memory storage, auto-unsealed, NOT FOR PRODUCTION");
        eprintln!("    Unseal Key: {}", init.shares[0]);
        eprintln!("    Root Token: {}", init.root_token);
    } else if static_seal && vault.initialized().map_err(|e| e.to_string())? {
        vault.auto_unseal().map_err(|e| format!("auto-unseal failed: {e}"))?;
        eprintln!("rbao: auto-unsealed");
    }

    let trusted: Vec<rbao_core::util::Cidr> = cfg
        .trusted_proxies
        .iter()
        .flatten()
        .map(|c| rbao_core::util::Cidr::parse(c).map_err(|e| format!("trusted_proxies: {e}")))
        .collect::<Result<_, _>>()?;
    let rate = cfg.rate_limit_per_sec.unwrap_or(0.0);
    let app = App {
        vault: vault.clone(),
        max_body: cfg.max_body_bytes.unwrap_or(1 << 20),
        trusted: Arc::new(trusted),
        limiter: Arc::new(RateLimiter::new(rate, cfg.rate_limit_burst.unwrap_or((rate * 2.0).max(1.0)))),
        login_limiter: Arc::new(RateLimiter::new(cfg.login_rate_limit_per_sec.unwrap_or(0.0), 10.0)),
    };
    let router = Router::new().fallback(handler).with_state(app);

    // Expiry sweeper.
    let v2 = vault.clone();
    tokio::spawn(async move {
        let mut t = tokio::time::interval(std::time::Duration::from_secs(30));
        loop {
            t.tick().await;
            let v = v2.clone();
            if let Ok(Err(e)) = tokio::task::spawn_blocking(move || v.sweep()).await { eprintln!("rbao: sweep error: {e:?}") }
        }
    });

    let listener = tokio::net::TcpListener::bind(listen).await.map_err(|e| format!("bind {listen}: {e}"))?;
    eprintln!("rbao: listening on http://{listen}");
    let v3 = vault.clone();
    axum::serve(listener, router.into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(async move {
            shutdown_signal().await;
            eprintln!("rbao: shutting down, sealing");
            v3.seal();
        })
        .await
        .map_err(|e| e.to_string())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let term = async {
        if let Ok(mut s) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            s.recv().await;
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! { _ = ctrl_c => {}, _ = term => {} }
}

fn err_resp(e: &Error) -> HttpResp {
    if let Some(d) = e.log_detail() {
        eprintln!("rbao: internal error: {d}");
    }
    json_resp(StatusCode::from_u16(e.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR), json!({"errors": [e.to_string()]}))
}

fn json_resp(code: StatusCode, v: Value) -> HttpResp {
    let mut r = (code, serde_json::to_vec(&v).unwrap_or_default()).into_response();
    let h = r.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert("x-content-type-options", HeaderValue::from_static("nosniff"));
    r
}

fn token_from(h: &HeaderMap) -> Option<String> {
    for name in ["x-rbao-token", "x-bao-token", "x-vault-token"] {
        if let Some(v) = h.get(name).and_then(|v| v.to_str().ok()) {
            return Some(v.trim().to_string());
        }
    }
    h.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer ")).map(|s| s.trim().to_string())
}

async fn handler(State(app): State<App>, ConnectInfo(peer): ConnectInfo<SocketAddr>, req: HttpReq<Body>) -> HttpResp {
    let (parts, body) = req.into_parts();
    let Some(path) = parts.uri.path().strip_prefix("/v1/") else {
        return json_resp(StatusCode::NOT_FOUND, json!({"errors": ["unsupported path; the API lives under /v1/"]}));
    };
    let path = path.to_string();
    let bytes = match to_bytes(body, app.max_body).await {
        Ok(b) => b,
        Err(_) => return json_resp(StatusCode::PAYLOAD_TOO_LARGE, json!({"errors": ["request body too large"]})),
    };
    let mut data: Map<String, Value> = Map::new();
    if !bytes.is_empty() {
        match serde_json::from_slice::<Value>(&bytes) {
            Ok(Value::Object(m)) => data = m,
            Ok(_) => return json_resp(StatusCode::BAD_REQUEST, json!({"errors": ["request body must be a JSON object"]})),
            Err(_) => return json_resp(StatusCode::BAD_REQUEST, json!({"errors": ["request body is not valid JSON"]})),
        }
    }
    let query: Vec<(String, String)> = parts.uri.query().and_then(|q| serde_urlencoded::from_str(q).ok()).unwrap_or_default();
    let list_flag = query.iter().any(|(k, v)| k == "list" && v == "true");

    let op = match (&parts.method, list_flag) {
        (&Method::GET, true) => Operation::List,
        (&Method::GET, false) => Operation::Read,
        (&Method::PUT, _) | (&Method::POST, _) => Operation::Write,
        (&Method::PATCH, _) => Operation::Patch,
        (&Method::DELETE, _) => Operation::Delete,
        (m, _) if m.as_str() == "LIST" => Operation::List,
        _ => return json_resp(StatusCode::METHOD_NOT_ALLOWED, json!({"errors": ["method not allowed"]})),
    };
    if matches!(op, Operation::Read | Operation::List | Operation::Delete) {
        for (k, v) in query {
            if k != "list" {
                data.entry(k).or_insert(Value::String(v));
            }
        }
    }

    let vault = app.vault.clone();
    let token = token_from(&parts.headers);
    let xff = parts.headers.get("x-forwarded-for").and_then(|v| v.to_str().ok());
    let client = rbao_core::util::client_ip(peer.ip(), xff, &app.trusted);
    let remote = client.to_string();
    if !app.limiter.allow(&remote) {
        return json_resp(StatusCode::TOO_MANY_REQUESTS, json!({"errors": ["rate limit exceeded"]}));
    }
    let p = path.trim_end_matches('/').to_string();
    let unauth_path = p.contains("login") || p.starts_with("sys/generate-root") || p.starts_with("sys/wrapping/") || p == "sys/unseal";
    if unauth_path && !app.login_limiter.allow(&remote) {
        return json_resp(StatusCode::TOO_MANY_REQUESTS, json!({"errors": ["rate limit exceeded"]}));
    }
    let wrap_ttl = match parts.headers.get("x-vault-wrap-ttl").or_else(|| parts.headers.get("x-rbao-wrap-ttl")).and_then(|v| v.to_str().ok()) {
        None => None,
        Some(s) => match rbao_core::util::parse_duration(&Value::String(s.to_string())) {
            Ok(t) if t > 0 => Some(t),
            _ => return json_resp(StatusCode::BAD_REQUEST, json!({"errors": ["invalid X-Vault-Wrap-TTL"]})),
        },
    };
    let p = path.trim_end_matches('/').to_string();

    // Unauthenticated, seal-state-independent system endpoints.
    match (p.as_str(), &op) {
        ("sys/health", Operation::Read) => {
            return match vault.seal_status() {
                Ok(s) => {
                    let code = if !s.initialized { 501 } else if s.sealed { 503 } else { 200 };
                    json_resp(StatusCode::from_u16(code).unwrap(), json!({"initialized": s.initialized, "sealed": s.sealed, "version": s.version}))
                }
                Err(e) => err_resp(&e),
            };
        }
        ("sys/seal-status", Operation::Read) => {
            return match vault.seal_status() {
                Ok(s) => json_resp(StatusCode::OK, json!(s)),
                Err(e) => err_resp(&e),
            };
        }
        ("sys/init", Operation::Read) => {
            return match vault.initialized() {
                Ok(i) => json_resp(StatusCode::OK, json!({"initialized": i})),
                Err(e) => err_resp(&e),
            };
        }
        ("sys/init", Operation::Write) => {
            if !client.is_loopback() || !peer.ip().is_loopback() {
                return json_resp(StatusCode::FORBIDDEN, json!({"errors": ["initialization is only permitted from the loopback interface"]}));
            }
            let n = data.get("secret_shares").and_then(|v| v.as_u64()).unwrap_or(5).min(255) as u8;
            let t = data.get("secret_threshold").and_then(|v| v.as_u64()).unwrap_or(3).min(255) as u8;
            let r = tokio::task::spawn_blocking(move || vault.init(n, t)).await;
            return match r {
                Ok(Ok(i)) => json_resp(StatusCode::OK, json!({"keys": i.shares, "root_token": i.root_token, "secret_threshold": i.threshold})),
                Ok(Err(e)) => err_resp(&e),
                Err(_) => err_resp(&Error::Internal("task panicked".into())),
            };
        }
        ("sys/unseal", Operation::Write) => {
            let Some(key) = data.get("key").and_then(|v| v.as_str()).map(|s| s.to_string()) else {
                return json_resp(StatusCode::BAD_REQUEST, json!({"errors": ["'key' is required"]}));
            };
            let r = tokio::task::spawn_blocking(move || vault.unseal_share(&key)).await;
            return match r {
                Ok(Ok(s)) => json_resp(StatusCode::OK, json!(s)),
                Ok(Err(e)) => err_resp(&e),
                Err(_) => err_resp(&Error::Internal("task panicked".into())),
            };
        }
        _ => {}
    }

    let prom = p == "sys/metrics" && rq_format_is_prometheus(&data);
    let mut rq = Request::new(op, &path);
    rq.data = data;
    rq.token = token;
    rq.remote_addr = Some(remote);
    rq.wrap_ttl = wrap_ttl;
    let r = tokio::task::spawn_blocking(move || vault.handle(rq)).await;
    match r {
        Ok(Ok(resp)) => {
            if prom {
                if let Some(d) = &resp.data {
                    let mut r = rbao_core::metrics::render_prometheus(d).into_response();
                    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain; version=0.0.4"));
                    return r;
                }
            }
            if resp.data.is_none() && resp.auth.is_none() && resp.wrap_info.is_none() {
                let mut r = StatusCode::NO_CONTENT.into_response();
                r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
                return r;
            }
            json_resp(
                StatusCode::OK,
                json!({
                    "request_id": resp.request_id, "lease_id": "", "renewable": resp.renewable, "lease_duration": resp.lease_duration,
                    "data": resp.data, "wrap_info": resp.wrap_info, "warnings": if resp.warnings.is_empty() { Value::Null } else { json!(resp.warnings) },
                    "auth": resp.auth,
                }),
            )
        }
        Ok(Err(e)) => err_resp(&e),
        Err(_) => err_resp(&Error::Internal("task panicked".into())),
    }
}

fn rq_format_is_prometheus(d: &Map<String, Value>) -> bool {
    d.get("format").and_then(|v| v.as_str()) == Some("prometheus")
}
