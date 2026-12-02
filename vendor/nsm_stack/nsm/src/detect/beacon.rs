//! C2 beacon detector.
//!
//! Implants call home at a near-constant interval, usually with some
//! configured jitter. The original test (coefficient of variation <= 0.15
//! over >= 6 intervals, keyed per destination *port*) missed three evasions
//! the red-team harness reproduces: +/-30 % jitter, port-hopping, and a
//! single late/missed beat inflating the variance. Intervals are now judged
//! with three complementary tests over a per-(src,dst) history (ports are
//! deliberately *not* part of the key):
//!
//! 1. classic: cv <= 0.15 (>= 6 samples);
//! 2. robust: >= 10 samples, MAD/median <= 0.08 and >= 70 % of intervals
//!    within +/-15 % of the median -- tolerant of outlier beats;
//! 3. bounded jitter: >= 16 samples, p90/p10 <= 2.0 and cv <= 0.30. Uniform
//!    +/-30 % jitter has p90/p10 ~ 1.6; human or app-driven (Poisson-like)
//!    arrivals have a heavy tail with p90/p10 in the tens, so they do not
//!    qualify.
//!
//! Connections closer than 1 s are one burst (a browser opening parallel
//! connections), not separate beats. Legitimate periodic software
//! (health checks, NTP, mail polling) will still match; that is why the
//! alert is Medium and only meaningful with corroboration.

use super::bounded::{make_room, DEFAULT_CAP};
use crate::alert::{Alert, Severity};
use crate::packet::{is_syn_only, PacketMeta};
use dashmap::DashMap;
use std::net::IpAddr;
use std::time::Duration;

const MIN_SAMPLES: usize = 6;
const MAX_HISTORY: usize = 32;
const CV_THRESHOLD: f64 = 0.15;
const MIN_GAP_S: f64 = 1.0;
const MIN_MEAN_S: f64 = 3.0;
const ALERT_COOLDOWN: Duration = Duration::from_secs(300);

struct History {
    last_conn: Option<Duration>,
    intervals: Vec<f64>,
    last_alert: Option<Duration>,
    last_seen: Duration,
}

pub struct BeaconDetector {
    per_pair: DashMap<(IpAddr, IpAddr), History>,
}

fn percentile(sorted: &[f64], q: f64) -> f64 {
    let idx = ((sorted.len() - 1) as f64 * q).round() as usize;
    sorted[idx]
}

impl BeaconDetector {
    pub fn new() -> Self {
        Self { per_pair: DashMap::new() }
    }

    pub fn observe(&self, pkt: &PacketMeta) -> Option<Alert> {
        if !is_syn_only(pkt.tcp_flags) {
            return None;
        }
        let key = (pkt.src_ip, pkt.dst_ip);
        let now = pkt.ts_dur();
        if !self.per_pair.contains_key(&key) {
            make_room(
                &self.per_pair,
                DEFAULT_CAP,
                |h| now.saturating_sub(h.last_seen) > Duration::from_secs(3600),
                |h| h.intervals.is_empty(),
            );
        }
        let mut h = self.per_pair.entry(key).or_insert_with(|| History {
            last_conn: None,
            intervals: Vec::new(),
            last_alert: None,
            last_seen: now,
        });
        h.last_seen = now;
        if let Some(last) = h.last_conn {
            let dt = now.saturating_sub(last).as_secs_f64();
            if dt >= MIN_GAP_S {
                h.intervals.push(dt);
                if h.intervals.len() > MAX_HISTORY {
                    h.intervals.remove(0);
                }
                h.last_conn = Some(now);
            }
            // else: same burst; keep the earlier timestamp as the beat time
        } else {
            h.last_conn = Some(now);
        }

        let n = h.intervals.len();
        if n < MIN_SAMPLES {
            return None;
        }
        if h.last_alert.map_or(false, |t| now.saturating_sub(t) < ALERT_COOLDOWN) {
            return None;
        }
        let mean: f64 = h.intervals.iter().sum::<f64>() / n as f64;
        if mean < MIN_MEAN_S {
            return None;
        }
        let variance: f64 = h.intervals.iter().map(|v| (v - mean).powi(2)).sum::<f64>() / n as f64;
        let cv = variance.sqrt() / mean;

        let mut sorted = h.intervals.clone();
        sorted.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let median = percentile(&sorted, 0.5);
        let mut devs: Vec<f64> = sorted.iter().map(|v| (v - median).abs()).collect();
        devs.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let mad = percentile(&devs, 0.5);
        let near = sorted.iter().filter(|v| (**v - median).abs() <= 0.15 * median).count() as f64 / n as f64;
        let p10 = percentile(&sorted, 0.10);
        let p90 = percentile(&sorted, 0.90);

        let classic = cv <= CV_THRESHOLD;
        let robust = n >= 10 && median > 0.0 && mad / median <= 0.08 && near >= 0.70;
        let bounded = n >= 16 && p10 > 0.0 && p90 / p10 <= 2.0 && cv <= 0.30;
        if !(classic || robust || bounded) {
            return None;
        }
        let test = if classic { "low-cv" } else if robust { "robust-median" } else { "bounded-jitter" };
        h.last_alert = Some(now);
        drop(h);
        Some(Alert::new(
            Severity::Medium,
            "beacon",
            format!(
                "{} -> {} reconnects every ~{:.1}s (cv={:.3}, {} samples, test={}): possible C2 beacon",
                pkt.src_ip, pkt.dst_ip, median, cv, n, test
            ),
            Some(pkt.src_ip),
            Some(pkt.dst_ip),
            serde_json::json!({
                "median_interval_s": median, "mean_interval_s": mean, "cv": cv, "samples": n,
                "test": test, "src_spoofable": true
            }),
        ))
    }
}
