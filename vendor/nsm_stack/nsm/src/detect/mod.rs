pub mod beacon;
pub mod bounded;
pub mod dns_tunnel;
pub mod http_campaign;
pub mod intel_pack;
pub mod portscan;
pub mod signature;
pub mod service_auth;
pub mod synflood;
pub mod wifi_attack;

use crate::alert::Alert;
use crate::packet::PacketMeta;
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

/// Bundles every detector so the capture loop only needs to call one
/// `analyze()` per packet.
pub struct DetectionEngine {
    pub portscan: portscan::PortScanDetector,
    pub synflood: synflood::SynFloodDetector,
    pub dns_tunnel: dns_tunnel::DnsTunnelDetector,
    pub beacon: beacon::BeaconDetector,
    /// Same-source multi-stage HTTP behaviour (autonomous-agent campaigns).
    pub http_campaign: http_campaign::HttpCampaignDetector,
    /// Buffer-aware threat-intelligence rule pack (agentic-attack indicators) and listed addresses.
    pub intel: intel_pack::IntelPack,
    /// Credential guessing against FTP/POP3/IMAP/SMTP/SSH and NFS reconnaissance.
    pub service_auth: service_auth::ServiceAuthDetector,
    /// 802.11 monitor-mode intrusion detection (deauth, evil twin, WEP injection).
    pub wifi: wifi_attack::WifiDetector,
    pub signatures: signature::SignatureEngine,
}

impl DetectionEngine {
    /// `local_ips` should contain every address this host owns
    /// (loopback + all interface IPs) so detectors can tell "someone
    /// connecting to us" apart from "us connecting out" -- the two
    /// need very different port-scan thresholds to avoid flagging
    /// ordinary browsing as an attack.
    pub fn new(local_ips: HashSet<IpAddr>) -> Self {
        let local_ips = Arc::new(local_ips);
        let intel = intel_pack::IntelPack::new();
        intel.set_local((*local_ips).clone());
        Self {
            portscan: portscan::PortScanDetector::new(
                local_ips,
                Duration::from_secs(10),
                portscan::Thresholds { port_threshold: 20, host_threshold: 15 },
                // Outbound thresholds are deliberately looser: loading a
                // single modern webpage can legitimately touch a dozen-plus
                // distinct hosts (CDNs, ad/tracking networks) in seconds.
                portscan::Thresholds { port_threshold: 60, host_threshold: 40 },
            ),
            synflood: synflood::SynFloodDetector::new(Duration::from_secs(5), 100),
            dns_tunnel: dns_tunnel::DnsTunnelDetector::new(Duration::from_secs(30), 60),
            beacon: beacon::BeaconDetector::new(),
            http_campaign: http_campaign::HttpCampaignDetector::new(),
            wifi: wifi_attack::WifiDetector::new(),
            service_auth: service_auth::ServiceAuthDetector::new(),
            intel,
            signatures: signature::SignatureEngine::with_default_ruleset(),
        }
    }

    /// Wireless counterpart of [`Self::analyze`] for monitor-mode frames.
    pub fn analyze_wifi(&self, frame: &crate::wifi::WifiFrame) -> Vec<Alert> {
        self.wifi.observe(frame)
    }

    pub fn analyze(&self, pkt: &PacketMeta) -> Vec<Alert> {
        let mut alerts = Vec::new();
        if let Some(a) = self.portscan.observe(pkt) {
            alerts.push(a);
        }
        if let Some(a) = self.synflood.observe(pkt) {
            alerts.push(a);
        }
        if let Some(a) = self.dns_tunnel.observe(pkt) {
            alerts.push(a);
        }
        if let Some(a) = self.beacon.observe(pkt) {
            alerts.push(a);
        }
        alerts.extend(self.http_campaign.observe(pkt));
        alerts.extend(self.service_auth.observe(pkt));
        alerts.extend(self.intel.observe(pkt));
        alerts.extend(self.signatures.scan(pkt));
        alerts
    }
}
