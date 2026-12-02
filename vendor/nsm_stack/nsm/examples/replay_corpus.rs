//! Replays a multi-flow packet corpus (JSON lines from `tools/export_agentic_corpus.py`, real
//! addresses preserved) through the full `DetectionEngine` and prints one JSON line per alert:
//! {"src","dst","detector","kind","severity"}. Join with the corpus manifest to score coverage.
//! Usage: `replay_corpus < packets.jsonl`.
use nsm::detect::DetectionEngine;
use nsm::packet::{L4Proto, PacketMeta, PAYLOAD_CAP};
use std::collections::HashSet;
use std::net::IpAddr;
use std::time::{Duration, UNIX_EPOCH};

fn main() {
    let lines: Vec<serde_json::Value> = std::io::stdin().lines().map_while(Result::ok).filter_map(|l| serde_json::from_str(&l).ok()).collect();
    let local: HashSet<IpAddr> = lines
        .iter()
        .flat_map(|v| [v["src"].as_str(), v["dst"].as_str()])
        .flatten()
        .filter(|s| s.starts_with("10.")) // the corpus' $HOME_NET is 10.0.0.0/8
        .filter_map(|s| s.parse().ok())
        .collect();
    let engine = DetectionEngine::new(local);
    engine.intel.set_cooldown(0); // score every case, not one alert per server per minute
    for v in &lines {
        let (Some(src), Some(dst)) = (v["src"].as_str().and_then(|s| s.parse().ok()), v["dst"].as_str().and_then(|s| s.parse().ok())) else { continue };
        let hex = v["payload"].as_str().unwrap_or("");
        let payload: Vec<u8> = (0..hex.len() / 2).filter_map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()).collect();
        let m = PacketMeta {
            ts: UNIX_EPOCH + Duration::from_secs_f64(v["ts"].as_f64().unwrap_or(0.0)),
            src_ip: src,
            dst_ip: dst,
            src_port: v["sport"].as_u64().unwrap_or(0) as u16,
            dst_port: v["dport"].as_u64().unwrap_or(0) as u16,
            proto: if v["proto"].as_u64() == Some(17) { L4Proto::Udp } else { L4Proto::Tcp },
            tcp_flags: v["flags"].as_u64().unwrap_or(0) as u8,
            length: v["len"].as_u64().unwrap_or(0) as usize,
            payload_head: payload[..payload.len().min(PAYLOAD_CAP)].to_vec(),
        };
        for a in engine.analyze(&m) {
            let kind = a.extra.get("kind").or_else(|| a.extra.get("rule")).and_then(|k| k.as_str()).unwrap_or("-");
            println!(
                "{}",
                serde_json::json!({ "src": a.src_ip.map(|i| i.to_string()), "dst": a.dst_ip.map(|i| i.to_string()), "peer": a.extra.get("peer").and_then(|p| p.as_str()), "detector": a.detector, "kind": kind, "severity": format!("{:?}", a.severity) })
            );
        }
    }
}
