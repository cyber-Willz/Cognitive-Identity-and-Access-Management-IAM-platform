#![deny(unsafe_code)]
mod client;
mod hardening;
mod server;

use clap::{Parser, Subcommand};
use client::{parse_kv, Client};
use serde_json::{json, Value};
use std::process::ExitCode;

#[derive(Parser)]
#[command(name = "rbao", version, about = "rbao - a secrets manager in Rust, API-compatible with OpenBao/Vault clients")]
struct Cli {
    /// Server address (env: RBAO_ADDR / BAO_ADDR / VAULT_ADDR)
    #[arg(long, global = true)]
    addr: Option<String>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the server
    Server {
        #[arg(long)]
        config: Option<String>,
        /// In-memory, auto-initialized and unsealed. Never for production.
        #[arg(long)]
        dev: bool,
    },
    /// Initialize / unseal / seal / status
    Operator {
        #[command(subcommand)]
        op: OperatorCmd,
    },
    /// Read a path
    Read { path: String },
    /// Write key=value pairs (or `-` for a JSON object on stdin)
    Write { path: String, args: Vec<String> },
    /// List a path
    List { path: String },
    /// Delete a path
    Delete { path: String },
    /// KV v2 helpers: `kv put secret/app user=a pass=b`
    Kv {
        #[command(subcommand)]
        op: KvCmd,
    },
    /// Write an ACL policy from a file: `policy write NAME FILE`
    Policy {
        #[command(subcommand)]
        op: PolicyCmd,
    },
    /// Redeem a response-wrapping token (single use)
    Unwrap { token: String },
    /// Verify the hash chain of an audit log file
    AuditVerify { file: String },
}

#[derive(Subcommand)]
enum OperatorCmd {
    Init {
        #[arg(short = 'n', long, default_value_t = 5)]
        shares: u8,
        #[arg(short = 't', long, default_value_t = 3)]
        threshold: u8,
    },
    /// Provide one unseal share (prompted from stdin if omitted, to keep it out of shell history)
    Unseal { key: Option<String> },
    Seal,
    Status,
    /// Replace the unseal shares (needs a sudo token and a quorum of CURRENT shares, prompted one per line)
    Rekey {
        #[arg(short = 'n', long, default_value_t = 5)]
        shares: u8,
        #[arg(short = 't', long, default_value_t = 3)]
        threshold: u8,
    },
    /// Mint a short-lived emergency root token from a quorum of shares (prompted one per line)
    GenerateRoot {
        /// Lifetime, e.g. 1h
        #[arg(long, default_value = "1h")]
        ttl: String,
    },
}

fn prompt_share() -> String {
    eprint!("Unseal share (blank to stop): ");
    let mut s = String::new();
    let _ = std::io::stdin().read_line(&mut s);
    s.trim().to_string()
}

/// Drive a share-collecting ceremony; returns the final `data` object.
fn ceremony(c: &Client, family: &str, start: &str, body: Value, auth: bool) -> Result<Value, String> {
    let mut cc = c.clone_cfg();
    if !auth {
        cc.token = None;
    }
    let (st, v) = cc.call("PUT", &format!("sys/{family}/{start}"), Some(body))?;
    if st >= 400 {
        return Err(format!("HTTP {st}: {v}"));
    }
    let nonce = v["data"]["nonce"].as_str().ok_or("no nonce returned")?.to_string();
    let otp = v["data"]["otp"].clone();
    loop {
        let share = prompt_share();
        if share.is_empty() {
            let _ = cc.call("DELETE", &format!("sys/{family}/{start}"), None);
            return Err("cancelled".into());
        }
        let (st, v) = cc.call("PUT", &format!("sys/{family}/update"), Some(json!({"key": share, "nonce": nonce})))?;
        if st >= 400 {
            return Err(format!("HTTP {st}: {v}"));
        }
        if v["data"]["complete"] == json!(true) {
            let mut d = v["data"].clone();
            d["otp"] = otp;
            return Ok(d);
        }
        eprintln!("progress {}/{}", v["data"]["progress"], v["data"]["required"]);
    }
}

#[derive(Subcommand)]
enum KvCmd {
    Put { path: String, args: Vec<String> },
    Get { path: String },
    List { path: String },
    Delete { path: String },
}

#[derive(Subcommand)]
enum PolicyCmd {
    Write { name: String, file: String },
    Read { name: String },
    List,
}

fn split_mount(p: &str) -> Result<(&str, &str), String> {
    p.trim_matches('/').split_once('/').ok_or_else(|| "path must be <mount>/<key>".to_string())
}

fn show(status: u16, v: &Value) -> ExitCode {
    if status >= 400 {
        let msg = v["errors"].as_array().map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join("; ")).unwrap_or_else(|| v.to_string());
        eprintln!("Error (HTTP {status}): {msg}");
        return ExitCode::from(2);
    }
    if !v.is_null() {
        println!("{}", serde_json::to_string_pretty(v).unwrap_or_default());
    }
    ExitCode::SUCCESS
}

fn run_client(c: &Client, method: &str, path: &str, body: Option<Value>) -> ExitCode {
    match c.call(method, path, body) {
        Ok((s, v)) => show(s, &v),
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(1)
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Server { config, dev } => {
            let cfg: server::FileConfig = match config {
                Some(p) => match std::fs::read_to_string(&p).map_err(|e| e.to_string()).and_then(|t| toml::from_str(&t).map_err(|e| e.to_string())) {
                    Ok(c) => c,
                    Err(e) => {
                        eprintln!("config error: {e}");
                        return ExitCode::from(1);
                    }
                },
                None if dev => server::FileConfig::default(),
                None => {
                    eprintln!("provide --config <file> or --dev");
                    return ExitCode::from(1);
                }
            };
            let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("runtime");
            match rt.block_on(server::run(cfg, dev)) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("rbao: {e}");
                    ExitCode::from(1)
                }
            }
        }
        Cmd::AuditVerify { file } => match rbao_core::audit::verify_chain(std::path::Path::new(&file)) {
            Ok(n) => {
                println!("OK: {n} entries, hash chain intact");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("AUDIT LOG FAILED VERIFICATION: {e}");
                ExitCode::from(2)
            }
        },
        other => {
            let c = Client::from_env(cli.addr);
            let need_token = !matches!(&other, Cmd::Operator { .. } | Cmd::Unwrap { .. });
            if need_token && c.token.is_none() {
                eprintln!("no token: set RBAO_TOKEN (or BAO_TOKEN / VAULT_TOKEN)");
                return ExitCode::from(1);
            }
            match other {
                Cmd::Operator { op } => match op {
                    OperatorCmd::Init { shares, threshold } => run_client(&c, "PUT", "sys/init", Some(json!({"secret_shares": shares, "secret_threshold": threshold}))),
                    OperatorCmd::Unseal { key } => {
                        let key = match key {
                            Some(k) => k,
                            None => {
                                eprint!("Unseal key: ");
                                let mut s = String::new();
                                let _ = std::io::stdin().read_line(&mut s);
                                s.trim().to_string()
                            }
                        };
                        run_client(&c, "PUT", "sys/unseal", Some(json!({"key": key})))
                    }
                    OperatorCmd::Seal => run_client(&c, "PUT", "sys/seal", None),
                    OperatorCmd::Status => run_client(&c, "GET", "sys/seal-status", None),
                    OperatorCmd::Rekey { shares, threshold } => match ceremony(&c, "rekey", "init", json!({"secret_shares": shares, "secret_threshold": threshold}), true) {
                        Ok(d) => show(200, &d),
                        Err(e) => {
                            eprintln!("{e}");
                            ExitCode::from(1)
                        }
                    },
                    OperatorCmd::GenerateRoot { ttl } => match ceremony(&c, "generate-root", "attempt", json!({"ttl": ttl}), false) {
                        Ok(d) => match client::decode_otp_token(d["encoded_token"].as_str().unwrap_or(""), d["otp"].as_str().unwrap_or("")) {
                            Some(t) => {
                                println!("{t}");
                                ExitCode::SUCCESS
                            }
                            None => {
                                eprintln!("could not decode token");
                                ExitCode::from(1)
                            }
                        },
                        Err(e) => {
                            eprintln!("{e}");
                            ExitCode::from(1)
                        }
                    },
                },
                Cmd::Unwrap { token } => run_client(&c, "PUT", "sys/wrapping/unwrap", Some(json!({"token": token}))),
                Cmd::Read { path } => run_client(&c, "GET", &path, None),
                Cmd::List { path } => run_client(&c, "LIST", &path, None),
                Cmd::Delete { path } => run_client(&c, "DELETE", &path, None),
                Cmd::Write { path, args } => match parse_kv(&args) {
                    Ok(m) => run_client(&c, "PUT", &path, Some(Value::Object(m))),
                    Err(e) => {
                        eprintln!("{e}");
                        ExitCode::from(1)
                    }
                },
                Cmd::Kv { op } => match op {
                    KvCmd::Put { path, args } => match (split_mount(&path), parse_kv(&args)) {
                        (Ok((m, k)), Ok(d)) => run_client(&c, "PUT", &format!("{m}/data/{k}"), Some(json!({"data": d}))),
                        (Err(e), _) | (_, Err(e)) => {
                            eprintln!("{e}");
                            ExitCode::from(1)
                        }
                    },
                    KvCmd::Get { path } => match split_mount(&path) {
                        Ok((m, k)) => run_client(&c, "GET", &format!("{m}/data/{k}"), None),
                        Err(e) => {
                            eprintln!("{e}");
                            ExitCode::from(1)
                        }
                    },
                    KvCmd::List { path } => {
                        let p = path.trim_matches('/');
                        let (m, k) = p.split_once('/').unwrap_or((p, ""));
                        run_client(&c, "LIST", &format!("{m}/metadata/{k}"), None)
                    }
                    KvCmd::Delete { path } => match split_mount(&path) {
                        Ok((m, k)) => run_client(&c, "DELETE", &format!("{m}/data/{k}"), None),
                        Err(e) => {
                            eprintln!("{e}");
                            ExitCode::from(1)
                        }
                    },
                },
                Cmd::Policy { op } => match op {
                    PolicyCmd::Write { name, file } => match std::fs::read_to_string(&file) {
                        Ok(t) => run_client(&c, "PUT", &format!("sys/policies/acl/{name}"), Some(json!({"policy": t}))),
                        Err(e) => {
                            eprintln!("{file}: {e}");
                            ExitCode::from(1)
                        }
                    },
                    PolicyCmd::Read { name } => run_client(&c, "GET", &format!("sys/policies/acl/{name}"), None),
                    PolicyCmd::List => run_client(&c, "LIST", "sys/policies/acl", None),
                },
                Cmd::Server { .. } | Cmd::AuditVerify { .. } => unreachable!(),
            }
        }
    }
}
