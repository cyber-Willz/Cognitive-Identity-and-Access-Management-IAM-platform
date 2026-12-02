//! Replays recorded HTTP requests (JSON lines from `tools/extract_mapta_requests.py`)
//! through `HttpCampaignDetector`, one fresh detector per run, and prints which
//! runs alerted. Requests only: the source logs carry no response status codes,
//! so enumeration (404) and denial (401/403) evidence cannot be reproduced.
//! `MC_CLASSES` / `MC_PROBES` override the `multi_class_probe` thresholds, to
//! see the detection / false-positive trade-off on your own recordings.
use nsm::detect::http_campaign::{CampaignConfig, HttpCampaignDetector};
use nsm::packet::{L4Proto, PacketMeta};
use std::collections::BTreeMap;
use std::io::BufRead;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, UNIX_EPOCH};

fn main() {
    let mut runs: BTreeMap<String, Vec<serde_json::Value>> = BTreeMap::new();
    for l in std::io::stdin().lock().lines().map_while(Result::ok) {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&l) {
            runs.entry(v["run"].as_str().unwrap_or("?").to_string()).or_default().push(v);
        }
    }
    let (client, server) = (IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)), IpAddr::V4(Ipv4Addr::new(10, 0, 0, 10)));
    let mut by_kind: BTreeMap<String, usize> = BTreeMap::new();
    let (mut alerted, mut reqs_total) = (0usize, 0usize);
    for (run, reqs) in &runs {
        let mut cfg = CampaignConfig::default();
        if let Some(v) = std::env::var("MC_CLASSES").ok().and_then(|v| v.parse().ok()) {
            cfg.multiclass_classes = v;
        }
        if let Some(v) = std::env::var("MC_PROBES").ok().and_then(|v| v.parse().ok()) {
            cfg.multiclass_probes = v;
        }
        let det = HttpCampaignDetector::with_config(cfg);
        let mut kinds: Vec<String> = Vec::new();
        for (i, r) in reqs.iter().enumerate() {
            let mut raw = format!("{} {} HTTP/1.1\r\nHost: target\r\n", r["method"].as_str().unwrap_or("GET"), r["target"].as_str().unwrap_or("/"));
            let mut has_ua = false;
            for h in r["headers"].as_array().into_iter().flatten().filter_map(|h| h.as_str()) {
                has_ua |= h.to_ascii_lowercase().starts_with("user-agent:");
                raw.push_str(h);
                raw.push_str("\r\n");
            }
            if !has_ua {
                raw.push_str("User-Agent: curl/8.5.0\r\n");
            }
            raw.push_str("\r\n");
            raw.push_str(r["body"].as_str().unwrap_or(""));
            let ts = r["ts"].as_f64().unwrap_or(0.0);
            let meta = PacketMeta {
                ts: UNIX_EPOCH + Duration::from_secs_f64(ts),
                src_ip: client,
                dst_ip: server,
                src_port: 30000 + i as u16,
                dst_port: 80,
                proto: L4Proto::Tcp,
                tcp_flags: 0x18,
                length: 60 + raw.len(),
                payload_head: raw.as_bytes()[..raw.len().min(nsm::packet::PAYLOAD_CAP)].to_vec(),
            };
            for a in det.observe(&meta) {
                let k = a.extra["kind"].as_str().unwrap_or("?").to_string();
                if !kinds.contains(&k) {
                    kinds.push(k);
                }
            }
        }
        reqs_total += reqs.len();
        if !kinds.is_empty() {
            alerted += 1;
            for k in &kinds {
                *by_kind.entry(k.clone()).or_default() += 1;
            }
            println!("ALERT {run}: {} requests -> {}", reqs.len(), kinds.join(", "));
        }
    }
    println!("runs with extractable curl requests: {}  total requests: {reqs_total}", runs.len());
    println!("runs alerted: {alerted}  by kind: {by_kind:?}");
}
