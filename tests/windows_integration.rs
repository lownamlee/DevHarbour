#![cfg(windows)]

use std::net::{IpAddr, TcpListener, UdpSocket};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use assert_cmd::Command;
use devharbour::engine::{PlatformProbe, ProbeError};
use devharbour::model::{
    BindResult, CauseKind, DoctorRequest, DoctorStatus, ListenerEvidence, PortProxyEntry,
    PortRange, Protocol, ServiceStatus,
};
use devharbour::platform::WindowsProbe;
use devharbour::{DoctorReport, diagnose};

#[test]
fn helper_process_tcp_listener_is_identified() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let report = diagnose(
        DoctorRequest {
            port,
            protocol: Protocol::Tcp,
            host: Some("127.0.0.1".parse().unwrap()),
        },
        &WindowsProbe::new(),
    );

    assert_eq!(report.status, DoctorStatus::Unavailable);
    assert_eq!(report.primary_cause, Some(CauseKind::ActiveListener));
    assert!(
        report
            .listeners
            .iter()
            .any(|item| { item.port == port && item.pid == std::process::id() })
    );
    drop(listener);
}

#[test]
fn udp_owner_is_identified() {
    let socket = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
    let port = socket.local_addr().unwrap().port();
    let report = diagnose(
        DoctorRequest {
            port,
            protocol: Protocol::Udp,
            host: Some("127.0.0.1".parse().unwrap()),
        },
        &WindowsProbe::new(),
    );

    assert_eq!(report.status, DoctorStatus::Unavailable);
    assert_eq!(report.primary_cause, Some(CauseKind::ActiveListener));
    assert!(
        report
            .listeners
            .iter()
            .any(|item| { item.port == port && item.pid == std::process::id() })
    );
}

#[test]
fn free_loopback_port_reports_usable() {
    let reservation = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = reservation.local_addr().unwrap().port();
    drop(reservation);

    let report = diagnose(
        DoctorRequest {
            port,
            protocol: Protocol::Tcp,
            host: Some("127.0.0.1".parse().unwrap()),
        },
        &WindowsProbe::new(),
    );

    assert_eq!(report.status, DoctorStatus::Usable);
}

#[test]
fn ipv4_specific_listener_blocks_same_scope_but_other_scopes_are_tested_independently() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let probe = WindowsProbe::new();

    let same_scope = probe.bind("127.0.0.1".parse().unwrap(), port, Protocol::Tcp);
    let ipv4_wildcard = probe.bind("0.0.0.0".parse().unwrap(), port, Protocol::Tcp);
    let ipv6 = probe.bind("::1".parse().unwrap(), port, Protocol::Tcp);

    assert!(!same_scope.usable);
    assert!(ipv4_wildcard.usable);
    assert!(ipv6.usable);
}

#[test]
fn disappearing_listener_is_reported_as_a_race() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let probe = DisappearingProbe {
        inner: WindowsProbe::new(),
        listener: Mutex::new(Some(listener)),
        snapshots: AtomicUsize::new(0),
    };

    let report = diagnose(
        DoctorRequest {
            port,
            protocol: Protocol::Tcp,
            host: Some("127.0.0.1".parse().unwrap()),
        },
        &probe,
    );

    assert_eq!(report.status, DoctorStatus::Indeterminate);
    assert!(
        report
            .warnings
            .iter()
            .any(|warning| warning.contains("changed"))
    );
}

#[test]
fn json_mode_contains_no_human_report_text() {
    let reservation = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = reservation.local_addr().unwrap().port();
    drop(reservation);

    let assert = Command::cargo_bin("devharbour")
        .unwrap()
        .args(["doctor", &port.to_string(), "--host", "127.0.0.1", "--json"])
        .assert()
        .success();
    let stdout = String::from_utf8(assert.get_output().stdout.clone()).unwrap();
    let report: DoctorReport = serde_json::from_str(&stdout).unwrap();

    assert_eq!(report.schema_version, 1);
    assert!(!stdout.contains("[OK]"));
    assert!(!stdout.contains("No changes were made"));
}

struct DisappearingProbe {
    inner: WindowsProbe,
    listener: Mutex<Option<TcpListener>>,
    snapshots: AtomicUsize,
}

impl PlatformProbe for DisappearingProbe {
    fn ownership_snapshot(&self, protocol: Protocol) -> Result<Vec<ListenerEvidence>, ProbeError> {
        let result = self.inner.ownership_snapshot(protocol);
        if self.snapshots.fetch_add(1, Ordering::SeqCst) == 0 {
            self.listener.lock().unwrap().take();
        }
        result
    }

    fn excluded_ranges(&self, protocol: Protocol) -> Result<Vec<PortRange>, ProbeError> {
        self.inner.excluded_ranges(protocol)
    }

    fn dynamic_ranges(&self, protocol: Protocol) -> Result<Vec<PortRange>, ProbeError> {
        self.inner.dynamic_ranges(protocol)
    }

    fn port_proxy_entries(&self) -> Result<Vec<PortProxyEntry>, ProbeError> {
        self.inner.port_proxy_entries()
    }

    fn service_status(&self, service_name: &str) -> Result<ServiceStatus, ProbeError> {
        self.inner.service_status(service_name)
    }

    fn bind(&self, address: IpAddr, port: u16, protocol: Protocol) -> BindResult {
        self.inner.bind(address, port, protocol)
    }
}
