//! Replays real captured TCP/UDP packets (JSON lines from `tools/capture_lo.py`) through the
//! full `DetectionEngine`. The loopback capture has the same IP on both ends, so packets
//! are re-addressed: traffic to `--server-port` comes from 198.51.100.7, replies come
//! from 10.0.0.10. Usage: `replay_packets <server-port[,port...]> < packets.jsonl`.
use nsm::detect::DetectionEngine;
use nsm::packet::{L4Proto, PacketMeta, PAYLOAD_CAP};
use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, UNIX_EPOCH};

fn main() {
    let ports: Vec<u16> = std::env::args().nth(1).expect("server port(s) argument").split(',').filter_map(|p| p.parse().ok()).collect();
    let (client, server) = (IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)), IpAddr::V4(Ipv4Addr::new(10, 0, 0, 10)));
    let engine = DetectionEngine::new(HashSet::from([server]));
    let (mut n, mut with_payload) = (0usize, 0usize);
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    for l in std::io::stdin().lines().map_while(Result::ok) {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&l) else { continue };
        let hex = v["payload"].as_str().unwrap_or("");
        let payload: Vec<u8> = (0..hex.len() / 2).filter_map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()).collect();
        let (sp, dp) = (v["sport"].as_u64().unwrap_or(0) as u16, v["dport"].as_u64().unwrap_or(0) as u16);
        let to_server = ports.contains(&dp);
        n += 1;
        if !payload.is_empty() {
            with_payload += 1;
        }
        let m = PacketMeta {
            ts: UNIX_EPOCH + Duration::from_secs_f64(v["ts"].as_f64().unwrap_or(0.0)),
            src_ip: if to_server { client } else { server },
            dst_ip: if to_server { server } else { client },
            src_port: sp,
            dst_port: dp,
            proto: if v["proto"].as_u64() == Some(17) { L4Proto::Udp } else { L4Proto::Tcp },
            tcp_flags: v["flags"].as_u64().unwrap_or(0) as u8,
            length: v["len"].as_u64().unwrap_or(0) as usize,
            payload_head: payload[..payload.len().min(PAYLOAD_CAP)].to_vec(),
        };
        for a in engine.analyze(&m) {
            let key = format!("{:<12} {:<7} {}", a.detector, format!("{:?}", a.severity), a.extra.get("kind").or_else(|| a.extra.get("rule")).and_then(|k| k.as_str()).unwrap_or("-"));
            *seen.entry(key).or_default() += 1;
        }
    }
    println!("packets: {n} ({with_payload} with payload)");
    for (k, c) in &seen {
        println!("  {c:>3}x {k}");
    }
    if seen.is_empty() {
        println!("  (no alerts)");
    }
}
