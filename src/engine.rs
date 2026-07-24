use std::collections::HashSet;
use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use thiserror::Error;

use crate::model::{
    BindErrorKind, BindResult, CauseKind, CollectorFailure, DoctorReport, DoctorRequest,
    DoctorStatus, ListenerEvidence, PortProxyEntry, PortRange, Protocol, REPORT_SCHEMA_VERSION,
    Recommendation, ServiceState, ServiceStatus,
};

#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("{message}")]
pub struct ProbeError {
    pub message: String,
}

impl ProbeError {
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

pub trait PlatformProbe {
    fn ownership_snapshot(&self, protocol: Protocol) -> Result<Vec<ListenerEvidence>, ProbeError>;

    fn excluded_ranges(&self, protocol: Protocol) -> Result<Vec<PortRange>, ProbeError>;

    fn dynamic_ranges(&self, protocol: Protocol) -> Result<Vec<PortRange>, ProbeError>;

    fn port_proxy_entries(&self) -> Result<Vec<PortProxyEntry>, ProbeError>;

    fn service_status(&self, service_name: &str) -> Result<ServiceStatus, ProbeError>;

    fn bind(&self, address: IpAddr, port: u16, protocol: Protocol) -> BindResult;

    fn now_unix_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |duration| duration.as_millis() as u64)
    }
}

#[must_use]
pub fn diagnose<P: PlatformProbe + ?Sized>(request: DoctorRequest, probe: &P) -> DoctorReport {
    let mut failures = Vec::new();
    let mut warnings = Vec::new();

    let snapshot_a = collect(
        "ownership_snapshot_a",
        probe.ownership_snapshot(request.protocol),
        &mut failures,
    )
    .unwrap_or_default();
    let excluded_ranges = collect(
        "excluded_ranges",
        probe.excluded_ranges(request.protocol),
        &mut failures,
    )
    .unwrap_or_default();
    let dynamic_ranges = collect(
        "dynamic_ranges",
        probe.dynamic_ranges(request.protocol),
        &mut failures,
    )
    .unwrap_or_default();
    let port_proxy_entries =
        collect("port_proxy", probe.port_proxy_entries(), &mut failures).unwrap_or_default();

    let mut services = Vec::new();
    for (service_name, display_name) in [("WinNAT", "WinNAT"), ("hns", "HNS")] {
        match probe.service_status(service_name) {
            Ok(mut status) => {
                status.name = display_name.to_owned();
                services.push(status);
            }
            Err(error) => {
                failures.push(CollectorFailure {
                    collector: format!("service:{service_name}"),
                    message: error.to_string(),
                });
                services.push(ServiceStatus {
                    name: display_name.to_owned(),
                    state: ServiceState::Unavailable,
                });
            }
        }
    }

    let bind_results: Vec<_> = request
        .target_addresses()
        .into_iter()
        .map(|address| probe.bind(address, request.port, request.protocol))
        .collect();

    let snapshot_b = collect(
        "ownership_snapshot_b",
        probe.ownership_snapshot(request.protocol),
        &mut failures,
    )
    .unwrap_or_default();

    let relevant_a = relevant_listeners(&request, &snapshot_a);
    let relevant_b = relevant_listeners(&request, &snapshot_b);
    let stable_ids: HashSet<_> = relevant_a
        .iter()
        .map(|listener| listener.stable_identity())
        .collect::<HashSet<_>>()
        .intersection(
            &relevant_b
                .iter()
                .map(|listener| listener.stable_identity())
                .collect(),
        )
        .copied()
        .collect();
    let ownership_changed = listener_identities(&relevant_a) != listener_identities(&relevant_b);
    let stable_listeners: Vec<_> = relevant_b
        .iter()
        .filter(|listener| stable_ids.contains(&listener.stable_identity()))
        .map(|listener| (*listener).clone())
        .collect();
    if ownership_changed {
        warnings.push(
            "Port ownership changed during collection; transient listener evidence was not treated as conclusive."
                .to_owned(),
        );
    }

    let matching_proxies: Vec<_> = if request.protocol == Protocol::Tcp {
        port_proxy_entries
            .iter()
            .filter(|entry| {
                entry.listen_port == request.port
                    && request
                        .target_addresses()
                        .into_iter()
                        .any(|target| addresses_conflict(entry.listen_address, target))
            })
            .cloned()
            .collect()
    } else {
        Vec::new()
    };
    let matching_exclusions: Vec<_> = excluded_ranges
        .iter()
        .filter(|range| range.protocol == request.protocol && range.contains(request.port))
        .cloned()
        .collect();

    let has_failed_bind = bind_results.iter().any(|result| !result.usable);
    let has_successful_bind = bind_results.iter().any(|result| result.usable);
    let permission_denied = bind_results
        .iter()
        .any(|result| result.error_kind == Some(BindErrorKind::PermissionDenied));

    let (status, primary_cause) = if !stable_listeners.is_empty() && has_failed_bind {
        (DoctorStatus::Unavailable, Some(CauseKind::ActiveListener))
    } else if !matching_proxies.is_empty() && has_failed_bind {
        (DoctorStatus::Unavailable, Some(CauseKind::PortProxy))
    } else if !matching_exclusions.is_empty() && has_failed_bind {
        (DoctorStatus::Unavailable, Some(CauseKind::ExcludedRange))
    } else if ownership_changed {
        (DoctorStatus::Indeterminate, Some(CauseKind::Unknown))
    } else if has_failed_bind && has_successful_bind {
        (
            DoctorStatus::Unavailable,
            Some(CauseKind::AddressScopeConflict),
        )
    } else if permission_denied {
        (DoctorStatus::Unavailable, Some(CauseKind::PermissionDenied))
    } else if bind_results.iter().all(|result| result.usable) {
        (DoctorStatus::Usable, None)
    } else {
        (DoctorStatus::Indeterminate, Some(CauseKind::Unknown))
    };

    let recommendations = if status == DoctorStatus::Usable {
        Vec::new()
    } else {
        recommend_ports(
            &request,
            probe,
            &excluded_ranges,
            &snapshot_b,
            &dynamic_ranges,
        )
    };
    if !recommendations.is_empty() {
        warnings.push(
            "Alternative ports were verified only at collection time and are not reserved."
                .to_owned(),
        );
    }

    DoctorReport {
        schema_version: REPORT_SCHEMA_VERSION,
        request: (&request).into(),
        status,
        primary_cause,
        bind_results,
        listeners: stable_listeners,
        excluded_ranges: matching_exclusions,
        dynamic_ranges,
        services,
        port_proxy_entries: matching_proxies,
        recommendations,
        warnings,
        collector_failures: failures,
        collected_at_unix_ms: probe.now_unix_ms(),
    }
}

fn collect<T>(
    collector: &str,
    result: Result<T, ProbeError>,
    failures: &mut Vec<CollectorFailure>,
) -> Option<T> {
    match result {
        Ok(value) => Some(value),
        Err(error) => {
            failures.push(CollectorFailure {
                collector: collector.to_owned(),
                message: error.to_string(),
            });
            None
        }
    }
}

fn relevant_listeners<'a>(
    request: &DoctorRequest,
    listeners: &'a [ListenerEvidence],
) -> Vec<&'a ListenerEvidence> {
    let targets = request.target_addresses();
    listeners
        .iter()
        .filter(|listener| {
            listener.protocol == request.protocol
                && listener.port == request.port
                && targets
                    .iter()
                    .any(|target| addresses_conflict(listener.address, *target))
        })
        .collect()
}

fn listener_identities(
    listeners: &[&ListenerEvidence],
) -> HashSet<(Protocol, IpAddr, u16, u32, Option<u64>)> {
    listeners
        .iter()
        .map(|listener| listener.stable_identity())
        .collect()
}

#[must_use]
pub fn addresses_conflict(left: IpAddr, right: IpAddr) -> bool {
    match (left, right) {
        (IpAddr::V4(left), IpAddr::V4(right)) => {
            left.is_unspecified() || right.is_unspecified() || left == right
        }
        (IpAddr::V6(left), IpAddr::V6(right)) => {
            left.is_unspecified() || right.is_unspecified() || left == right
        }
        _ => false,
    }
}

fn recommend_ports<P: PlatformProbe + ?Sized>(
    request: &DoctorRequest,
    probe: &P,
    excluded_ranges: &[PortRange],
    listeners: &[ListenerEvidence],
    dynamic_ranges: &[PortRange],
) -> Vec<Recommendation> {
    let occupied: HashSet<u16> = listeners
        .iter()
        .filter(|listener| listener.protocol == request.protocol)
        .map(|listener| listener.port)
        .collect();
    let mut results = Vec::new();
    let Some(start) = request.port.checked_add(1).map(|port| port.max(1024)) else {
        return results;
    };

    for candidate in start..=u16::MAX {
        if results.len() >= 3 {
            break;
        }
        if occupied.contains(&candidate)
            || excluded_ranges
                .iter()
                .any(|range| range.protocol == request.protocol && range.contains(candidate))
        {
            continue;
        }
        if verify_candidate(request, probe, candidate) {
            let label = if results.is_empty() {
                "nearest available"
            } else {
                "verified available"
            };
            results.push(Recommendation {
                port: candidate,
                reason: label.to_owned(),
            });
        }
    }

    let stable_candidate = dynamic_ranges
        .iter()
        .filter(|range| range.protocol == request.protocol)
        .map(|range| range.end.saturating_add(1).max(1024))
        .filter(|candidate| *candidate > request.port)
        .min();
    if let Some(candidate) = stable_candidate {
        let reasonably_close = candidate.saturating_sub(request.port) <= 16_384;
        let already_present = results.iter().any(|item| item.port == candidate);
        let excluded = excluded_ranges
            .iter()
            .any(|range| range.protocol == request.protocol && range.contains(candidate));
        if reasonably_close
            && !already_present
            && !excluded
            && !occupied.contains(&candidate)
            && verify_candidate(request, probe, candidate)
        {
            results.push(Recommendation {
                port: candidate,
                reason: "outside the configured dynamic range".to_owned(),
            });
        } else if already_present
            && let Some(item) = results.iter_mut().find(|item| item.port == candidate)
        {
            item.reason = "nearest available; outside the configured dynamic range".to_owned();
        }
    }
    results
}

fn verify_candidate<P: PlatformProbe + ?Sized>(
    request: &DoctorRequest,
    probe: &P,
    candidate: u16,
) -> bool {
    request
        .target_addresses()
        .into_iter()
        .all(|address| probe.bind(address, candidate, request.protocol).usable)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::{HashMap, HashSet};
    use std::net::IpAddr;

    use super::*;
    use crate::model::{AddressFamily, ProcessEvidence};

    #[derive(Default)]
    struct FakeProbe {
        snapshots: RefCell<Vec<Vec<ListenerEvidence>>>,
        excluded: Vec<PortRange>,
        dynamic: Vec<PortRange>,
        proxies: Vec<PortProxyEntry>,
        failed: HashMap<(IpAddr, u16), BindErrorKind>,
        collector_failure: bool,
        attempted: RefCell<HashSet<u16>>,
    }

    impl PlatformProbe for FakeProbe {
        fn ownership_snapshot(
            &self,
            _protocol: Protocol,
        ) -> Result<Vec<ListenerEvidence>, ProbeError> {
            if self.collector_failure {
                return Err(ProbeError::new("snapshot unavailable"));
            }
            let mut snapshots = self.snapshots.borrow_mut();
            if snapshots.len() > 1 {
                Ok(snapshots.remove(0))
            } else {
                Ok(snapshots.first().cloned().unwrap_or_default())
            }
        }

        fn excluded_ranges(&self, _protocol: Protocol) -> Result<Vec<PortRange>, ProbeError> {
            Ok(self.excluded.clone())
        }

        fn dynamic_ranges(&self, _protocol: Protocol) -> Result<Vec<PortRange>, ProbeError> {
            Ok(self.dynamic.clone())
        }

        fn port_proxy_entries(&self) -> Result<Vec<PortProxyEntry>, ProbeError> {
            Ok(self.proxies.clone())
        }

        fn service_status(&self, service_name: &str) -> Result<ServiceStatus, ProbeError> {
            Ok(ServiceStatus {
                name: service_name.to_owned(),
                state: ServiceState::Running,
            })
        }

        fn bind(&self, address: IpAddr, port: u16, _protocol: Protocol) -> BindResult {
            self.attempted.borrow_mut().insert(port);
            self.failed.get(&(address, port)).map_or_else(
                || BindResult::usable(address),
                |kind| BindResult::failed(address, *kind, Some(10_048), "blocked"),
            )
        }

        fn now_unix_ms(&self) -> u64 {
            123
        }
    }

    fn listener(port: u16, pid: u32) -> ListenerEvidence {
        ListenerEvidence {
            protocol: Protocol::Tcp,
            address: "0.0.0.0".parse().unwrap(),
            port,
            pid,
            process: Some(ProcessEvidence {
                executable: "node.exe".to_owned(),
                path: None,
                started_at_windows_ticks: Some(1),
                details_available: true,
            }),
        }
    }

    fn block_default(probe: &mut FakeProbe, port: u16) {
        for address in DoctorRequest::new(port).target_addresses() {
            probe
                .failed
                .insert((address, port), BindErrorKind::PermissionDenied);
        }
    }

    #[test]
    fn stable_listener_has_highest_precedence() {
        let mut probe = FakeProbe::default();
        let evidence = listener(4000, 42);
        probe.snapshots = RefCell::new(vec![vec![evidence.clone()], vec![evidence]]);
        probe.excluded.push(PortRange {
            protocol: Protocol::Tcp,
            family: AddressFamily::Ipv4,
            start: 3997,
            end: 4096,
            administered: false,
        });
        block_default(&mut probe, 4000);

        let report = diagnose(DoctorRequest::new(4000), &probe);

        assert_eq!(report.status, DoctorStatus::Unavailable);
        assert_eq!(report.primary_cause, Some(CauseKind::ActiveListener));
        assert_eq!(report.listeners[0].pid, 42);
    }

    #[test]
    fn excluded_range_explains_failed_bind_without_pid() {
        let mut probe = FakeProbe {
            snapshots: RefCell::new(vec![vec![]]),
            ..Default::default()
        };
        probe.excluded.push(PortRange {
            protocol: Protocol::Tcp,
            family: AddressFamily::Ipv4,
            start: 3997,
            end: 4096,
            administered: false,
        });
        block_default(&mut probe, 4000);

        let report = diagnose(DoctorRequest::new(4000), &probe);

        assert_eq!(report.primary_cause, Some(CauseKind::ExcludedRange));
        assert!(report.listeners.is_empty());
        assert!(report.recommendations.iter().any(|item| item.port == 4097));
    }

    #[test]
    fn mixed_address_results_are_scope_conflict() {
        let mut probe = FakeProbe {
            snapshots: RefCell::new(vec![vec![]]),
            ..Default::default()
        };
        probe.failed.insert(
            ("0.0.0.0".parse().unwrap(), 8080),
            BindErrorKind::AddressInUse,
        );

        let report = diagnose(DoctorRequest::new(8080), &probe);

        assert_eq!(report.primary_cause, Some(CauseKind::AddressScopeConflict));
    }

    #[test]
    fn changing_listener_is_indeterminate() {
        let mut probe = FakeProbe {
            snapshots: RefCell::new(vec![vec![listener(4000, 1)], vec![listener(4000, 2)]]),
            ..Default::default()
        };
        block_default(&mut probe, 4000);

        let report = diagnose(DoctorRequest::new(4000), &probe);

        assert_eq!(report.status, DoctorStatus::Indeterminate);
        assert!(report.warnings[0].contains("changed"));
    }

    #[test]
    fn port_proxy_precedes_excluded_range() {
        let mut probe = FakeProbe {
            snapshots: RefCell::new(vec![vec![]]),
            proxies: vec![PortProxyEntry {
                listen_address: "0.0.0.0".parse().unwrap(),
                listen_port: 8080,
                connect_address: "127.0.0.1".parse().unwrap(),
                connect_port: 3000,
            }],
            excluded: vec![PortRange {
                protocol: Protocol::Tcp,
                family: AddressFamily::Ipv4,
                start: 8000,
                end: 8100,
                administered: false,
            }],
            ..Default::default()
        };
        block_default(&mut probe, 8080);

        let report = diagnose(DoctorRequest::new(8080), &probe);

        assert_eq!(report.primary_cause, Some(CauseKind::PortProxy));
    }

    #[test]
    fn unexplained_permission_denial_is_reported() {
        let mut probe = FakeProbe {
            snapshots: RefCell::new(vec![vec![]]),
            ..Default::default()
        };
        block_default(&mut probe, 7000);

        let report = diagnose(DoctorRequest::new(7000), &probe);

        assert_eq!(report.primary_cause, Some(CauseKind::PermissionDenied));
    }

    #[test]
    fn recommendations_are_ordered_and_include_dynamic_range_boundary() {
        let mut probe = FakeProbe {
            snapshots: RefCell::new(vec![vec![]]),
            dynamic: vec![PortRange {
                protocol: Protocol::Tcp,
                family: AddressFamily::Ipv4,
                start: 1024,
                end: 15000,
                administered: false,
            }],
            ..Default::default()
        };
        block_default(&mut probe, 4000);

        let report = diagnose(DoctorRequest::new(4000), &probe);
        let ports: Vec<_> = report
            .recommendations
            .iter()
            .map(|recommendation| recommendation.port)
            .collect();

        assert_eq!(&ports[..3], &[4001, 4002, 4003]);
        assert_eq!(ports[3], 15001);
        assert!(report.recommendations[3].reason.contains("dynamic"));
    }

    #[test]
    fn successful_bind_remains_usable_with_incomplete_optional_evidence() {
        let probe = FakeProbe {
            collector_failure: true,
            ..Default::default()
        };

        let report = diagnose(DoctorRequest::new(62000), &probe);

        assert_eq!(report.status, DoctorStatus::Usable);
        assert_eq!(report.collector_failures.len(), 2);
    }
}
