//! DevHarbour's reusable, read-only port diagnosis engine.

#[cfg(all(feature = "gui", windows))]
pub mod discovery;
pub mod engine;
pub mod model;
pub mod netsh;
pub mod platform;
pub mod report;

pub use engine::{PlatformProbe, ProbeError, diagnose};
pub use model::{
    AddressFamily, BindErrorKind, BindResult, CauseKind, CollectorFailure, DoctorReport,
    DoctorRequest, DoctorStatus, ListenerEvidence, NormalizedRequest, PortProxyEntry, PortRange,
    ProcessEvidence, Protocol, Recommendation, ServiceState, ServiceStatus,
};
