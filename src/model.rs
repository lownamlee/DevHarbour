use std::fmt;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

pub const REPORT_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Tcp,
    Udp,
}

impl fmt::Display for Protocol {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        })
    }
}

impl std::str::FromStr for Protocol {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.to_ascii_lowercase().as_str() {
            "tcp" => Ok(Self::Tcp),
            "udp" => Ok(Self::Udp),
            _ => Err("protocol must be tcp or udp".to_owned()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AddressFamily {
    Ipv4,
    Ipv6,
}

impl fmt::Display for AddressFamily {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Ipv4 => "IPv4",
            Self::Ipv6 => "IPv6",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorRequest {
    pub port: u16,
    pub protocol: Protocol,
    pub host: Option<IpAddr>,
}

impl DoctorRequest {
    #[must_use]
    pub fn new(port: u16) -> Self {
        Self {
            port,
            protocol: Protocol::Tcp,
            host: None,
        }
    }

    #[must_use]
    pub fn target_addresses(&self) -> Vec<IpAddr> {
        self.host.map_or_else(
            || {
                ["127.0.0.1", "0.0.0.0", "::1", "::"]
                    .into_iter()
                    .map(|address| address.parse().expect("built-in IP address is valid"))
                    .collect()
            },
            |host| vec![host],
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalizedRequest {
    pub port: u16,
    pub protocol: Protocol,
    pub host: Option<IpAddr>,
    pub tested_addresses: Vec<IpAddr>,
}

impl From<&DoctorRequest> for NormalizedRequest {
    fn from(request: &DoctorRequest) -> Self {
        Self {
            port: request.port,
            protocol: request.protocol,
            host: request.host,
            tested_addresses: request.target_addresses(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DoctorStatus {
    Usable,
    Unavailable,
    Indeterminate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CauseKind {
    ActiveListener,
    ExcludedRange,
    PortProxy,
    AddressScopeConflict,
    PermissionDenied,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BindErrorKind {
    AddressInUse,
    PermissionDenied,
    AddressUnavailable,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BindResult {
    pub address: IpAddr,
    pub usable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_kind: Option<BindErrorKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub os_error: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

impl BindResult {
    #[must_use]
    pub fn usable(address: IpAddr) -> Self {
        Self {
            address,
            usable: true,
            error_kind: None,
            os_error: None,
            message: None,
        }
    }

    #[must_use]
    pub fn failed(
        address: IpAddr,
        error_kind: BindErrorKind,
        os_error: Option<i32>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            address,
            usable: false,
            error_kind: Some(error_kind),
            os_error,
            message: Some(message.into()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessEvidence {
    pub executable: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub started_at_windows_ticks: Option<u64>,
    pub details_available: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListenerEvidence {
    pub protocol: Protocol,
    pub address: IpAddr,
    pub port: u16,
    pub pid: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process: Option<ProcessEvidence>,
}

impl ListenerEvidence {
    #[must_use]
    pub fn stable_identity(&self) -> (Protocol, IpAddr, u16, u32, Option<u64>) {
        (
            self.protocol,
            self.address,
            self.port,
            self.pid,
            self.process
                .as_ref()
                .and_then(|process| process.started_at_windows_ticks),
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortRange {
    pub protocol: Protocol,
    pub family: AddressFamily,
    pub start: u16,
    pub end: u16,
    pub administered: bool,
}

impl PortRange {
    #[must_use]
    pub fn contains(&self, port: u16) -> bool {
        self.start <= port && port <= self.end
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortProxyEntry {
    pub listen_address: IpAddr,
    pub listen_port: u16,
    pub connect_address: IpAddr,
    pub connect_port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceState {
    Running,
    Stopped,
    StartPending,
    StopPending,
    Paused,
    Other,
    Unavailable,
}

impl fmt::Display for ServiceState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let value = match self {
            Self::Running => "running",
            Self::Stopped => "stopped",
            Self::StartPending => "start pending",
            Self::StopPending => "stop pending",
            Self::Paused => "paused",
            Self::Other => "other",
            Self::Unavailable => "unavailable",
        };
        formatter.write_str(value)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceStatus {
    pub name: String,
    pub state: ServiceState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Recommendation {
    pub port: u16,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectorFailure {
    pub collector: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorReport {
    pub schema_version: u32,
    pub request: NormalizedRequest,
    pub status: DoctorStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub primary_cause: Option<CauseKind>,
    pub bind_results: Vec<BindResult>,
    pub listeners: Vec<ListenerEvidence>,
    pub excluded_ranges: Vec<PortRange>,
    pub dynamic_ranges: Vec<PortRange>,
    pub services: Vec<ServiceStatus>,
    pub port_proxy_entries: Vec<PortProxyEntry>,
    pub recommendations: Vec<Recommendation>,
    pub warnings: Vec<String>,
    pub collector_failures: Vec<CollectorFailure>,
    pub collected_at_unix_ms: u64,
}
