use std::fmt::Write as _;

use crate::model::{CauseKind, DoctorReport, DoctorStatus, ServiceState};

#[must_use]
pub fn render_human(report: &DoctorReport, verbose: bool) -> String {
    let mut output = String::new();
    match report.status {
        DoctorStatus::Usable => {
            let _ = writeln!(
                output,
                "[OK] Port {} is currently usable for {}.",
                report.request.port,
                report.request.protocol.to_string().to_uppercase()
            );
        }
        DoctorStatus::Unavailable => {
            let _ = writeln!(
                output,
                "[BLOCKED] Port {} is unavailable for {}.",
                report.request.port,
                report.request.protocol.to_string().to_uppercase()
            );
        }
        DoctorStatus::Indeterminate => {
            let _ = writeln!(
                output,
                "[UNKNOWN] Port {} could not be diagnosed conclusively.",
                report.request.port
            );
        }
    }

    match report.primary_cause {
        Some(CauseKind::ActiveListener) => {
            for listener in &report.listeners {
                let executable = listener
                    .process
                    .as_ref()
                    .map_or("<details unavailable>", |process| {
                        process.executable.as_str()
                    });
                let _ = writeln!(
                    output,
                    "\n{} owns {}:{} (PID {}).",
                    executable, listener.address, listener.port, listener.pid
                );
                if verbose
                    && let Some(path) = listener
                        .process
                        .as_ref()
                        .and_then(|process| process.path.as_deref())
                {
                    let _ = writeln!(output, "  Path: {path}");
                }
            }
        }
        Some(CauseKind::ExcludedRange) => {
            let _ = writeln!(
                output,
                "\nPort {} is not owned by another application.",
                report.request.port
            );
            for range in &report.excluded_ranges {
                let administered = if range.administered {
                    " (administered)"
                } else {
                    ""
                };
                let _ = writeln!(
                    output,
                    "Windows reserved ports {}-{} for {} {}{}.",
                    range.start, range.end, range.family, range.protocol, administered
                );
            }
            let _ = writeln!(
                output,
                "That is why a process viewer may not show an owning process."
            );
        }
        Some(CauseKind::PortProxy) => {
            for proxy in &report.port_proxy_entries {
                let _ = writeln!(
                    output,
                    "\nWindows port-proxy maps {}:{} to {}:{}.",
                    proxy.listen_address,
                    proxy.listen_port,
                    proxy.connect_address,
                    proxy.connect_port
                );
            }
        }
        Some(CauseKind::AddressScopeConflict) => {
            let _ = writeln!(
                output,
                "\nThe port is usable on some addresses but blocked on others."
            );
        }
        Some(CauseKind::PermissionDenied) => {
            let _ = writeln!(
                output,
                "\nWindows denied the bind, but no listener, proxy or excluded range explained it."
            );
        }
        Some(CauseKind::Unknown) | None => {}
    }

    if !report.services.is_empty() {
        output.push('\n');
        for service in &report.services {
            let _ = writeln!(output, "{}: {}", service.name, service.state);
        }
    }

    if !report.recommendations.is_empty() {
        output.push_str("\nVerified alternatives:\n");
        for recommendation in &report.recommendations {
            let _ = writeln!(
                output,
                "  {:<6} {}",
                recommendation.port, recommendation.reason
            );
        }
    }

    if report.services.iter().any(|service| {
        service.name.eq_ignore_ascii_case("WinNAT") && service.state == ServiceState::Running
    }) && report.status != DoctorStatus::Usable
    {
        output.push_str(
            "\nAdvanced repair:\n  Restarting WinNAT may rebuild virtual-network mappings, but can\n  temporarily interrupt WSL, Docker and Windows containers.\n",
        );
    }

    if verbose {
        if !report.bind_results.is_empty() {
            output.push_str("\nBind checks:\n");
            for result in &report.bind_results {
                if result.usable {
                    let _ = writeln!(output, "  {}: usable", result.address);
                } else {
                    let _ = writeln!(
                        output,
                        "  {}: failed ({:?}, OS {:?})",
                        result.address, result.error_kind, result.os_error
                    );
                }
            }
        }
        if !report.collector_failures.is_empty() {
            output.push_str("\nCollector failures:\n");
            for failure in &report.collector_failures {
                let _ = writeln!(output, "  {}: {}", failure.collector, failure.message);
            }
        }
        for warning in &report.warnings {
            let _ = writeln!(output, "Warning: {warning}");
        }
    }

    output.push_str("\nNo changes were made.\n");
    output
}
