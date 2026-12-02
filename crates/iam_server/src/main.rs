//! HTTP API + analyst console for the Security Brain.
//!
//!   iam_server --demo            # synthetic enterprise, baseline learned, Advisory mode
//!   IAM_ADMIN_TOKEN=... iam_server --bind 127.0.0.1:8088
//!
//! All `/v1/*` routes require `Authorization: Bearer <IAM_ADMIN_TOKEN>` (a random token is generated and
//! printed once when the variable is unset). The server binds to loopback by default.
use axum::extract::{Path, Query, Request, State};
use axum::http::{header, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use iam_brain::demo::{build, Driver, Enterprise, ATTACKER_ADDR};
use iam_brain::{Brain, BrainCfg};
use iam_core::*;
use parking_lot::Mutex;
use rl_decision::Mode;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Arc;

struct App {
    brain: Brain,
    driver: Driver,
    ent: Option<Enterprise>,
    token_hash: String,
}

type Shared = Arc<Mutex<App>>;

fn h(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))
}

fn err(code: StatusCode, m: impl ToString) -> Response {
    (code, Json(json!({ "error": m.to_string() }))).into_response()
}

async fn auth(State(app): State<Shared>, req: Request, next: Next) -> Response {
    let given = req.headers().get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer ")).unwrap_or("");
    // compare digests so the comparison does not depend on where the strings differ
    let ok = {
        let a = h(given);
        let b = app.lock().token_hash.clone();
        a.bytes().zip(b.bytes()).fold(a.len() ^ b.len(), |acc, (x, y)| acc | usize::from(x ^ y)) == 0
    };
    if !ok {
        return err(StatusCode::UNAUTHORIZED, "missing or invalid bearer token");
    }
    next.run(req).await
}

fn mode_str(m: Mode) -> &'static str {
    match m {
        Mode::Shadow => "Shadow",
        Mode::Advisory => "Advisory",
        Mode::Active => "Active",
    }
}

async fn console() -> Html<&'static str> {
    Html(include_str!("console.html"))
}

async fn health() -> Json<Value> {
    Json(json!({ "ok": true }))
}

async fn stats(State(app): State<Shared>) -> Json<Value> {
    let a = app.lock();
    let gs = a.brain.graph.stats();
    let j = a.brain.gw.journal_entries();
    Json(json!({
        "mode": mode_str(a.brain.mode()),
        "brain": a.brain.stats(),
        "graph": { "nodes": gs.nodes, "edges": gs.edges, "ts": gs.ts },
        "postures": a.brain.gw.active_postures(a.brain.now),
        "journal_entries": j.len(),
        "journal_ok": a.brain.gw.verify_journal(&j),
        "blocked_addresses": a.brain.blocked_addrs,
    }))
}

#[derive(Deserialize)]
struct Lim {
    limit: Option<usize>,
}

async fn decisions(State(app): State<Shared>, Query(q): Query<Lim>) -> Json<Value> {
    let a = app.lock();
    let n = q.limit.unwrap_or(100).min(1000);
    let v: Vec<_> = a.brain.decisions.iter().rev().take(n).rev().collect();
    Json(serde_json::to_value(v).unwrap_or_default())
}

async fn review_list(State(app): State<Shared>) -> Json<Value> {
    let a = app.lock();
    Json(serde_json::to_value(a.brain.pending_reviews()).unwrap_or_default())
}

#[derive(Deserialize)]
struct Rev {
    operator: String,
    approve: bool,
    action: Option<String>,
    rationale: Option<String>,
}

fn parse_action(s: &str) -> Option<IamAction> {
    [IamAction::Escalate, IamAction::StepUp, IamAction::Constrain, IamAction::RevokeSession, IamAction::SuspendShort, IamAction::SuspendStandard, IamAction::SuspendExtended].into_iter().find(|a| a.name().eq_ignore_ascii_case(s))
}

async fn review(State(app): State<Shared>, Path(id): Path<String>, Json(b): Json<Rev>) -> Response {
    let mut a = app.lock();
    let act = b.action.as_deref().and_then(parse_action);
    match a.brain.review(&id, &b.operator, b.approve, act, b.rationale.as_deref().unwrap_or("")) {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => err(StatusCode::BAD_REQUEST, e),
    }
}

async fn events(State(app): State<Shared>, Json(evs): Json<Vec<AuthEvent>>) -> Response {
    if evs.len() > 5000 {
        return err(StatusCode::PAYLOAD_TOO_LARGE, "max 5000 events per request");
    }
    let mut a = app.lock();
    let mut idxs = vec![];
    for e in evs {
        idxs.extend(a.brain.ingest(e));
    }
    let d: Vec<_> = idxs.iter().filter_map(|i| a.brain.decisions.get(*i)).collect();
    Json(json!({ "decisions": d })).into_response()
}

#[derive(Deserialize)]
struct ModeBody {
    mode: String,
}

async fn set_mode(State(app): State<Shared>, Json(b): Json<ModeBody>) -> Response {
    let m = match b.mode.as_str() {
        "Shadow" => Mode::Shadow,
        "Advisory" => Mode::Advisory,
        "Active" => Mode::Active,
        _ => return err(StatusCode::BAD_REQUEST, "mode must be Shadow, Advisory or Active"),
    };
    app.lock().brain.set_mode(m);
    Json(json!({ "mode": b.mode })).into_response()
}

#[derive(Deserialize)]
struct LiftBody {
    identity: String,
    operator: String,
}

async fn lift(State(app): State<Shared>, Json(b): Json<LiftBody>) -> Response {
    let a = app.lock();
    match a.brain.gw.lift(&b.identity, &b.operator, a.brain.now) {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => err(StatusCode::BAD_REQUEST, e),
    }
}

#[derive(Deserialize)]
struct LoginBody {
    identity: String,
    remote: String,
}

async fn login(State(app): State<Shared>, Json(b): Json<LoginBody>) -> Response {
    let mut guard = app.lock();
    let a = &mut *guard;
    a.brain.now += 1;
    let ts = a.brain.now;
    let r = a.driver.login(&mut a.brain, ts, &b.identity, &b.remote);
    match a.driver.sessions.get(&b.identity) {
        Some(s) if r.is_ok() => Json(json!({ "token": s.token, "accessor": s.accessor })).into_response(),
        _ => err(StatusCode::FORBIDDEN, format!("{r:?}")),
    }
}

#[derive(Deserialize)]
struct AuthzBody {
    token: String,
    op: String,
    path: String,
    remote: Option<String>,
}

/// Policy decision + enforcement point: posture gate first, rbao ACL second.
async fn authorize(State(app): State<Shared>, Json(b): Json<AuthzBody>) -> Response {
    let a = app.lock();
    let op = match b.op.as_str() {
        "read" => Op::Read,
        "list" => Op::List,
        "write" => Op::Write,
        "delete" => Op::Delete,
        _ => return err(StatusCode::BAD_REQUEST, "op must be read|list|write|delete"),
    };
    match a.brain.gw.authorize(&b.token, op, &b.path, json!({}), b.remote.as_deref().unwrap_or("0.0.0.0"), a.brain.now) {
        Ok(v) => Json(json!({ "allow": true, "data": v })).into_response(),
        Err(e) => (StatusCode::FORBIDDEN, Json(json!({ "allow": false, "reason": e.to_string() }))).into_response(),
    }
}

async fn exposure(State(app): State<Shared>, Path(id): Path<String>) -> Json<Value> {
    let a = app.lock();
    let k = EntityRef::identity(&id).key();
    Json(json!({ "identity": k, "crown_path_cost": a.brain.graph.exposure(&k, None), "reachable": a.brain.graph.reachable(&k, 4).len() }))
}

async fn chokepoints(State(app): State<Shared>) -> Json<Value> {
    Json(serde_json::to_value(app.lock().brain.graph.chokepoints()).unwrap_or_default())
}

async fn attack_paths(State(app): State<Shared>, Query(q): Query<HashMap<String, String>>) -> Json<Value> {
    let a = app.lock();
    let (s, d) = (q.get("src").cloned().unwrap_or_default(), q.get("dst").cloned().unwrap_or_default());
    let v: Vec<Value> = a.brain.graph.attack_paths(&s, &d, 3).into_iter().map(|p| json!({ "cost": p.cost, "hops": p.hops, "path": p.path })).collect();
    Json(json!(v))
}

async fn journal(State(app): State<Shared>) -> Json<Value> {
    let a = app.lock();
    let j = a.brain.gw.journal_entries();
    Json(json!({ "verified": a.brain.gw.verify_journal(&j), "entries": j }))
}

async fn demo_run(State(app): State<Shared>, Path(name): Path<String>) -> Response {
    let mut guard = app.lock();
    let a = &mut *guard;
    if a.ent.is_none() {
        return err(StatusCode::CONFLICT, "start the server with --demo");
    }
    let hr = a.brain.cfg.window_secs;
    let t = a.brain.now.max(8 * hr) + 3 * hr;
    let (who, list): (&str, Vec<&str>) = match name.as_str() {
        "honey" => ("svc-web", vec!["app/legacy-db-admin", "app/db-ro", "app/web-config"]),
        "enumerate" => ("svc-backup", vec!["app/api-keys", "app/cache", "app/db-ro", "app/legacy-db-admin", "fin/reports", "fin/ledger"]),
        "privesc" => {
            a.brain.ingest(AuthEvent { ts: t, identity: "alice".into(), src_addr: "10.1.0.10".into(), device: None, resource: None, kind: EventKind::GrantAdd { group: "admins".into() } });
            let _ = a.brain.gw.provision("alice", &["pol-eng", "pol-admin"]);
            a.driver.sessions.remove("alice");
            ("alice", vec!["tier0/prod-vault-keys", "tier0/root-ca", "fin/payroll"])
        }
        _ => return err(StatusCode::NOT_FOUND, "scenarios: honey | enumerate | privesc"),
    };
    let mut res = vec![];
    for (i, r) in list.iter().enumerate() {
        let o = a.driver.read(&mut a.brain, t + 5 + 4 * i as u64, who, ATTACKER_ADDR, r, false);
        res.push(json!({ "resource": r, "outcome": format!("{o:?}") }));
    }
    Json(json!({ "scenario": name, "identity": who, "reads": res })).into_response()
}

fn arg(name: &str) -> Option<String> {
    let a: Vec<String> = std::env::args().collect();
    a.iter().position(|x| x == name).and_then(|i| a.get(i + 1).cloned())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let bind = arg("--bind").unwrap_or_else(|| "127.0.0.1:8088".into());
    let token = std::env::var("IAM_ADMIN_TOKEN").unwrap_or_else(|_| {
        let mut seed = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(1);
        let t = h(&format!("{seed}{:?}", std::thread::current().id()));
        seed = seed.wrapping_mul(31);
        let _ = seed;
        println!("IAM_ADMIN_TOKEN not set; generated one for this run: {}", &t[..32]);
        t[..32].to_string()
    });
    let mut brain = Brain::new(BrainCfg::default())?;
    let mut driver = Driver::new(1);
    let mut ent = None;
    if std::env::args().any(|a| a == "--demo") {
        let e = build(&mut brain)?;
        driver.baseline(&mut brain, &e, 6);
        brain.set_mode(Mode::Advisory);
        println!("demo enterprise loaded: {} nodes, baseline learned over 6 windows, mode Advisory", brain.graph.stats().nodes);
        ent = Some(e);
    }
    let app: Shared = Arc::new(Mutex::new(App { brain, driver, ent, token_hash: h(&token) }));
    let api = Router::new()
        .route("/stats", get(stats))
        .route("/decisions", get(decisions))
        .route("/review", get(review_list))
        .route("/review/{id}", post(review))
        .route("/events", post(events))
        .route("/mode", post(set_mode))
        .route("/lift", post(lift))
        .route("/login", post(login))
        .route("/authorize", post(authorize))
        .route("/graph/exposure/{id}", get(exposure))
        .route("/graph/chokepoints", get(chokepoints))
        .route("/graph/attack-paths", get(attack_paths))
        .route("/journal", get(journal))
        .route("/demo/run/{name}", post(demo_run))
        .layer(middleware::from_fn_with_state(app.clone(), auth));
    let router = Router::new().route("/", get(console)).route("/health", get(health)).nest("/v1", api).with_state(app);
    let l = tokio::net::TcpListener::bind(&bind).await?;
    println!("Security Brain listening on http://{bind}");
    axum::serve(l, router).with_graceful_shutdown(async { let _ = tokio::signal::ctrl_c().await; }).await?;
    Ok(())
}
