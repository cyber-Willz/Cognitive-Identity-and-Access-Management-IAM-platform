//! Shared vocabulary of the Cognitive IAM platform: entities, lane events, verdicts, actions, postures.
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv6Addr};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum EntityKind {
    Identity,
    Device,
    Resource,
    Address,
}

impl EntityKind {
    pub fn prefix(self) -> &'static str {
        match self {
            EntityKind::Identity => "id",
            EntityKind::Device => "dev",
            EntityKind::Resource => "res",
            EntityKind::Address => "addr",
        }
    }
}

/// A typed handle to a graph entity. `key()` is the unique node name used in NexGraph (`id:alice`).
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct EntityRef {
    pub kind: EntityKind,
    pub name: String,
}

impl EntityRef {
    pub fn new(kind: EntityKind, name: &str) -> Self {
        Self { kind, name: name.to_string() }
    }
    pub fn identity(n: &str) -> Self {
        Self::new(EntityKind::Identity, n)
    }
    pub fn device(n: &str) -> Self {
        Self::new(EntityKind::Device, n)
    }
    pub fn resource(n: &str) -> Self {
        Self::new(EntityKind::Resource, n)
    }
    pub fn address(n: &str) -> Self {
        Self::new(EntityKind::Address, n)
    }
    pub fn key(&self) -> String {
        format!("{}:{}", self.kind.prefix(), self.name)
    }
    pub fn parse(key: &str) -> Option<Self> {
        let (p, n) = key.split_once(':')?;
        let kind = match p {
            "id" => EntityKind::Identity,
            "dev" => EntityKind::Device,
            "res" => EntityKind::Resource,
            "addr" => EntityKind::Address,
            _ => return None,
        };
        Some(Self::new(kind, n))
    }
    /// Stable synthetic host address (IPv6 unique-local range) so the IP-keyed `rl_decision`
    /// layer can keep per-entity history for non-network entities.
    pub fn key_ip(&self) -> IpAddr {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for b in self.key().bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        let b = h.to_be_bytes();
        IpAddr::V6(Ipv6Addr::new(
            0xfd00,
            0,
            0,
            0,
            u16::from_be_bytes([b[0], b[1]]),
            u16::from_be_bytes([b[2], b[3]]),
            u16::from_be_bytes([b[4], b[5]]),
            u16::from_be_bytes([b[6], b[7]]),
        ))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Tier {
    /// Control-plane / crown-jewel administrators and break-glass.
    T0,
    T1,
    T2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum IdKind {
    Human,
    Service,
    Workload,
    Agent,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Sev {
    Low,
    Medium,
    High,
    Critical,
}

impl Sev {
    pub fn idx(self) -> u8 {
        self as u8
    }
    pub fn from_idx(i: u8) -> Sev {
        match i {
            0 => Sev::Low,
            1 => Sev::Medium,
            2 => Sev::High,
            _ => Sev::Critical,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Lane {
    /// Hypergraph shape: fan-out / fan-in robust outliers (NexGraph `cyber.fanout`).
    GraphShape,
    /// New cheaper privilege path to a crown jewel (graph exposure change).
    Path,
    /// Secrets-access anomalies (new secret path, new remote for a token mint).
    Secrets,
    /// Per-identity behavioural baseline deviation.
    Behavior,
    /// Device posture drop on a privileged session.
    Posture,
    /// Network verdict (NSM/NDR) resolved IP -> device -> identity.
    Network,
    /// Decoy credential / identity / secret touched. Ground truth.
    Honey,
    /// Indicator-of-compromise match.
    Intel,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LaneEvent {
    pub entity: EntityRef,
    pub lane: Lane,
    pub sev: Sev,
    /// In [0,1]. A heuristic lane score, not a calibrated probability.
    pub confidence: f64,
    pub detail: String,
    pub at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Verdict {
    pub id: String,
    pub entity: EntityRef,
    pub sev: Sev,
    pub confidence: f64,
    pub lanes: Vec<Lane>,
    pub evidence: Vec<LaneEvent>,
    pub honey: bool,
    pub at: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum IamAction {
    /// Route to a human. No autonomous change.
    Escalate,
    /// Require re-authentication / stronger factor before further use.
    StepUp,
    /// Cap capabilities: read/list only, no sensitive paths.
    Constrain,
    /// Revoke live sessions/tokens; identity may log in again.
    RevokeSession,
    SuspendShort,
    SuspendStandard,
    SuspendExtended,
}

impl IamAction {
    pub fn name(self) -> &'static str {
        match self {
            IamAction::Escalate => "Escalate",
            IamAction::StepUp => "StepUp",
            IamAction::Constrain => "Constrain",
            IamAction::RevokeSession => "RevokeSession",
            IamAction::SuspendShort => "SuspendShort",
            IamAction::SuspendStandard => "SuspendStandard",
            IamAction::SuspendExtended => "SuspendExtended",
        }
    }
    pub fn is_suspend(self) -> bool {
        matches!(self, IamAction::SuspendShort | IamAction::SuspendStandard | IamAction::SuspendExtended)
    }
    /// How long the restriction lasts (seconds). Restrictions only ever extend, never shorten.
    pub fn duration_secs(self) -> u64 {
        match self {
            IamAction::Escalate => 0,
            IamAction::StepUp => 3_600,
            IamAction::Constrain => 3_600,
            IamAction::RevokeSession => 900,
            IamAction::SuspendShort => 900,
            IamAction::SuspendStandard => 7_200,
            IamAction::SuspendExtended => 86_400,
        }
    }
    pub fn level(self) -> Level {
        match self {
            IamAction::Escalate => Level::Normal,
            IamAction::StepUp => Level::StepUp,
            IamAction::Constrain => Level::Constrained,
            IamAction::RevokeSession => Level::StepUp,
            _ => Level::Suspended,
        }
    }
    pub fn revokes_sessions(self) -> bool {
        matches!(self, IamAction::RevokeSession) || self.is_suspend()
    }
}

/// Ordered: a posture can only move up this ladder autonomously.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Level {
    Normal,
    StepUp,
    Constrained,
    Suspended,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Posture {
    pub level: Level,
    /// Logical seconds; `None` = until a human lifts it.
    pub until: Option<u64>,
    pub reason: String,
    pub decision: String,
}

impl Default for Posture {
    fn default() -> Self {
        Posture { level: Level::Normal, until: None, reason: String::new(), decision: String::new() }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Op {
    Read,
    List,
    Write,
    Delete,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum EventKind {
    LoginOk,
    LoginFail,
    /// Application/resource access (not a secret read).
    Access { write: bool },
    SecretRead,
    TokenMint,
    GrantAdd { group: String },
    PostureDrop { score: f64 },
    /// A network-lane verdict about an address (no identity attached).
    NsmVerdict { severity: f64, label: String },
    HoneyTouch,
}

/// One normalised telemetry record (IdP log line, rbao audit entry, MDM event, NSM verdict...).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuthEvent {
    pub ts: u64,
    /// Identity name without prefix; empty for pure network verdicts.
    pub identity: String,
    pub src_addr: String,
    pub device: Option<String>,
    pub resource: Option<String>,
    pub kind: EventKind,
}
