use std::collections::HashMap;
use std::ffi::c_void;
use std::mem::{MaybeUninit, size_of};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use windows::Win32::Foundation::{CloseHandle, FILETIME};
use windows::Win32::Globalization::{GetOEMCP, MULTI_BYTE_TO_WIDE_CHAR_FLAGS, MultiByteToWideChar};
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP_STATE_LISTEN, MIB_TCP6ROW_OWNER_PID,
    MIB_TCPROW_OWNER_PID, MIB_UDP6ROW_OWNER_PID, MIB_UDPROW_OWNER_PID,
    TCP_TABLE_OWNER_PID_LISTENER, UDP_TABLE_OWNER_PID,
};
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus, SC_MANAGER_CONNECT,
    SERVICE_PAUSED, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS,
    SERVICE_STOP_PENDING, SERVICE_STOPPED,
};
use windows::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, PROCESS_NAME_FORMAT, PROCESS_QUERY_LIMITED_INFORMATION,
    QueryFullProcessImageNameW,
};
use windows::core::{PCWSTR, PWSTR};

use crate::engine::{PlatformProbe, ProbeError};
use crate::model::{
    AddressFamily, BindErrorKind, BindResult, ListenerEvidence, PortProxyEntry, PortRange,
    ProcessEvidence, Protocol, ServiceState, ServiceStatus,
};
use crate::netsh::{parse_dynamic_range, parse_excluded_ranges, parse_port_proxy};

const ERROR_INSUFFICIENT_BUFFER_CODE: u32 = 122;
const NETSH_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Debug, Clone)]
pub struct WindowsProbe {
    netsh_path: PathBuf,
    user_profile: Option<PathBuf>,
}

impl WindowsProbe {
    #[must_use]
    pub fn new() -> Self {
        let system_root = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        Self {
            netsh_path: system_root.join("System32").join("netsh.exe"),
            user_profile: std::env::var_os("USERPROFILE").map(PathBuf::from),
        }
    }

    fn run_netsh(&self, arguments: &[&str]) -> Result<String, ProbeError> {
        if !self.netsh_path.is_absolute() || !self.netsh_path.is_file() {
            return Err(ProbeError::new(format!(
                "absolute netsh executable was not found at {}",
                self.netsh_path.display()
            )));
        }
        let mut child = Command::new(&self.netsh_path)
            .args(arguments)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|error| ProbeError::new(format!("could not start netsh: {error}")))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| ProbeError::new("could not capture netsh stdout"))?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| ProbeError::new("could not capture netsh stderr"))?;
        let stdout_reader = thread::spawn(move || read_all(stdout));
        let stderr_reader = thread::spawn(move || read_all(stderr));
        let deadline = Instant::now() + NETSH_TIMEOUT;

        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(10));
                }
                Ok(None) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_reader.join();
                    let _ = stderr_reader.join();
                    return Err(ProbeError::new("netsh exceeded the three-second timeout"));
                }
                Err(error) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_reader.join();
                    let _ = stderr_reader.join();
                    return Err(ProbeError::new(format!(
                        "could not wait for netsh: {error}"
                    )));
                }
            }
        };
        let stdout = stdout_reader
            .join()
            .map_err(|_| ProbeError::new("netsh stdout reader panicked"))?
            .map_err(|error| ProbeError::new(format!("could not read netsh stdout: {error}")))?;
        let stderr = stderr_reader
            .join()
            .map_err(|_| ProbeError::new("netsh stderr reader panicked"))?
            .map_err(|error| ProbeError::new(format!("could not read netsh stderr: {error}")))?;
        if !status.success() {
            return Err(ProbeError::new(format!(
                "netsh exited with {}: {}",
                status.code().unwrap_or(-1),
                decode_oem(&stderr).trim()
            )));
        }
        Ok(decode_oem(&stdout))
    }

    fn enrich_process(&self, pid: u32) -> ProcessEvidence {
        // SAFETY: The process handle is opened read-only, every output buffer is sized,
        // all pointers remain valid for each call, and the owned handle is always closed.
        unsafe {
            let Ok(handle) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else {
                return ProcessEvidence {
                    executable: "<unavailable>".to_owned(),
                    path: None,
                    started_at_windows_ticks: None,
                    details_available: false,
                };
            };

            let mut buffer = vec![0_u16; 32_768];
            let mut length = buffer.len() as u32;
            let path_result = QueryFullProcessImageNameW(
                handle,
                PROCESS_NAME_FORMAT(0),
                PWSTR(buffer.as_mut_ptr()),
                &mut length,
            );
            let details_available = path_result.is_ok();
            let path = path_result.ok().map(|()| {
                let raw = String::from_utf16_lossy(&buffer[..length as usize]);
                self.redact_user_profile(&raw)
            });

            let mut creation = FILETIME::default();
            let mut exit = FILETIME::default();
            let mut kernel = FILETIME::default();
            let mut user = FILETIME::default();
            let started_at_windows_ticks =
                GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user)
                    .ok()
                    .map(|()| {
                        ((creation.dwHighDateTime as u64) << 32) | creation.dwLowDateTime as u64
                    });
            let _ = CloseHandle(handle);

            let executable = path.as_deref().map_or_else(
                || "<unavailable>".to_owned(),
                |value| {
                    Path::new(value)
                        .file_name()
                        .and_then(|name| name.to_str())
                        .unwrap_or(value)
                        .to_owned()
                },
            );
            ProcessEvidence {
                executable,
                path,
                started_at_windows_ticks,
                details_available,
            }
        }
    }

    fn redact_user_profile(&self, path: &str) -> String {
        let Some(profile) = self
            .user_profile
            .as_ref()
            .and_then(|profile| profile.to_str())
        else {
            return path.to_owned();
        };
        if let Some(suffix) = path.strip_prefix(profile) {
            return format!("%USERPROFILE%{suffix}");
        }
        if path.len() >= profile.len()
            && path
                .get(..profile.len())
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(profile))
        {
            return format!("%USERPROFILE%{}", &path[profile.len()..]);
        }
        path.to_owned()
    }
}

impl Default for WindowsProbe {
    fn default() -> Self {
        Self::new()
    }
}

impl PlatformProbe for WindowsProbe {
    fn ownership_snapshot(&self, protocol: Protocol) -> Result<Vec<ListenerEvidence>, ProbeError> {
        // SAFETY: The helper follows the documented two-call allocation pattern, uses
        // usize-aligned backing storage, validates the row count against returned bytes,
        // and copies every row before the allocation is released.
        let raw = unsafe {
            match protocol {
                Protocol::Tcp => {
                    let mut rows = query_tcp_v4()?;
                    rows.extend(query_tcp_v6()?);
                    rows
                }
                Protocol::Udp => {
                    let mut rows = query_udp_v4()?;
                    rows.extend(query_udp_v6()?);
                    rows
                }
            }
        };
        let mut process_cache = HashMap::new();
        Ok(raw
            .into_iter()
            .map(|(address, port, pid)| ListenerEvidence {
                protocol,
                address,
                port,
                pid,
                process: Some(
                    process_cache
                        .entry(pid)
                        .or_insert_with(|| self.enrich_process(pid))
                        .clone(),
                ),
            })
            .collect())
    }

    fn excluded_ranges(&self, protocol: Protocol) -> Result<Vec<PortRange>, ProbeError> {
        let protocol_text = protocol.to_string();
        let protocol_arg = format!("protocol={protocol_text}");
        let mut ranges = Vec::new();
        for (version, family) in [("ipv4", AddressFamily::Ipv4), ("ipv6", AddressFamily::Ipv6)] {
            let output = self.run_netsh(&[
                "interface",
                version,
                "show",
                "excludedportrange",
                &protocol_arg,
            ])?;
            ranges.extend(parse_excluded_ranges(&output, protocol, family));
        }
        Ok(ranges)
    }

    fn dynamic_ranges(&self, protocol: Protocol) -> Result<Vec<PortRange>, ProbeError> {
        let protocol_text = protocol.to_string();
        let mut ranges = Vec::new();
        for (version, family) in [("ipv4", AddressFamily::Ipv4), ("ipv6", AddressFamily::Ipv6)] {
            let output = self.run_netsh(&[
                "interface",
                version,
                "show",
                "dynamicportrange",
                &protocol_text,
            ])?;
            ranges.extend(parse_dynamic_range(&output, protocol, family));
        }
        Ok(ranges)
    }

    fn port_proxy_entries(&self) -> Result<Vec<PortProxyEntry>, ProbeError> {
        self.run_netsh(&["interface", "portproxy", "show", "all"])
            .map(|output| parse_port_proxy(&output))
    }

    fn service_status(&self, service_name: &str) -> Result<ServiceStatus, ProbeError> {
        query_service(service_name)
    }

    fn bind(&self, address: IpAddr, port: u16, protocol: Protocol) -> BindResult {
        let socket = SocketAddr::new(address, port);
        let result = match protocol {
            Protocol::Tcp => TcpListener::bind(socket).map(drop),
            Protocol::Udp => UdpSocket::bind(socket).map(drop),
        };
        match result {
            Ok(()) => BindResult::usable(address),
            Err(error) => {
                let os_error = error.raw_os_error();
                let kind = match os_error {
                    Some(10_048) => BindErrorKind::AddressInUse,
                    Some(10_013) => BindErrorKind::PermissionDenied,
                    Some(10_049) => BindErrorKind::AddressUnavailable,
                    _ => match error.kind() {
                        std::io::ErrorKind::AddrInUse => BindErrorKind::AddressInUse,
                        std::io::ErrorKind::PermissionDenied => BindErrorKind::PermissionDenied,
                        std::io::ErrorKind::AddrNotAvailable => BindErrorKind::AddressUnavailable,
                        _ => BindErrorKind::Other,
                    },
                };
                BindResult::failed(address, kind, os_error, error.to_string())
            }
        }
    }
}

fn read_all(mut reader: impl std::io::Read) -> std::io::Result<Vec<u8>> {
    let mut output = Vec::new();
    reader.read_to_end(&mut output)?;
    Ok(output)
}

fn decode_oem(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    // SAFETY: Both calls receive slices whose lengths describe valid allocations.
    unsafe {
        let code_page = GetOEMCP();
        let required =
            MultiByteToWideChar(code_page, MULTI_BYTE_TO_WIDE_CHAR_FLAGS(0), bytes, None);
        if required <= 0 {
            return String::from_utf8_lossy(bytes).into_owned();
        }
        let mut wide = vec![0_u16; required as usize];
        let written = MultiByteToWideChar(
            code_page,
            MULTI_BYTE_TO_WIDE_CHAR_FLAGS(0),
            bytes,
            Some(&mut wide),
        );
        if written <= 0 {
            String::from_utf8_lossy(bytes).into_owned()
        } else {
            String::from_utf16_lossy(&wide[..written as usize])
        }
    }
}

fn query_service(service_name: &str) -> Result<ServiceStatus, ProbeError> {
    // SAFETY: Handles are opened with query-only access, the service name is converted
    // by windows-rs, the status output is initialized, and both handles are closed.
    unsafe {
        let manager = OpenSCManagerW(None, None, SC_MANAGER_CONNECT)
            .map_err(|error| ProbeError::new(format!("could not open SCM: {error}")))?;
        let service_name_wide: Vec<u16> = service_name
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let service = match OpenServiceW(
            manager,
            PCWSTR(service_name_wide.as_ptr()),
            SERVICE_QUERY_STATUS,
        ) {
            Ok(service) => service,
            Err(error) => {
                let _ = CloseServiceHandle(manager);
                return Err(ProbeError::new(format!(
                    "could not open service {service_name}: {error}"
                )));
            }
        };
        let mut status = SERVICE_STATUS::default();
        let query_result = QueryServiceStatus(service, &mut status);
        let _ = CloseServiceHandle(service);
        let _ = CloseServiceHandle(manager);
        query_result
            .map_err(|error| ProbeError::new(format!("could not query {service_name}: {error}")))?;
        let state = match status.dwCurrentState {
            value if value == SERVICE_RUNNING => ServiceState::Running,
            value if value == SERVICE_STOPPED => ServiceState::Stopped,
            value if value == SERVICE_START_PENDING => ServiceState::StartPending,
            value if value == SERVICE_STOP_PENDING => ServiceState::StopPending,
            value if value == SERVICE_PAUSED => ServiceState::Paused,
            _ => ServiceState::Other,
        };
        Ok(ServiceStatus {
            name: service_name.to_owned(),
            state,
        })
    }
}

struct AlignedBuffer {
    words: Vec<MaybeUninit<usize>>,
    byte_len: usize,
}

impl AlignedBuffer {
    fn as_mut_void(&mut self) -> *mut c_void {
        self.words.as_mut_ptr().cast()
    }

    fn as_u8(&self) -> *const u8 {
        self.words.as_ptr().cast()
    }
}

unsafe fn allocate_table(
    mut query: impl FnMut(Option<*mut c_void>, &mut u32) -> u32,
) -> Result<AlignedBuffer, ProbeError> {
    let mut required = 0_u32;
    let first = query(None, &mut required);
    if first != ERROR_INSUFFICIENT_BUFFER_CODE && first != 0 {
        return Err(ProbeError::new(format!(
            "IP Helper sizing call failed with Windows error {first}"
        )));
    }
    if required < size_of::<u32>() as u32 {
        return Err(ProbeError::new("IP Helper returned an invalid table size"));
    }
    let word_count = (required as usize).div_ceil(size_of::<usize>());
    let mut buffer = AlignedBuffer {
        words: vec![MaybeUninit::zeroed(); word_count],
        byte_len: required as usize,
    };
    let second = query(Some(buffer.as_mut_void()), &mut required);
    if second != 0 {
        return Err(ProbeError::new(format!(
            "IP Helper table call failed with Windows error {second}"
        )));
    }
    buffer.byte_len = required as usize;
    Ok(buffer)
}

unsafe fn copy_rows<T: Copy>(buffer: &AlignedBuffer) -> Result<Vec<T>, ProbeError> {
    if buffer.byte_len < size_of::<u32>() {
        return Err(ProbeError::new("IP Helper table was truncated"));
    }
    // SAFETY: The buffer is usize-aligned and has at least a u32 header.
    let count = unsafe { buffer.as_u8().cast::<u32>().read() } as usize;
    let rows_size = count
        .checked_mul(size_of::<T>())
        .and_then(|size| size.checked_add(size_of::<u32>()))
        .ok_or_else(|| ProbeError::new("IP Helper row count overflowed"))?;
    if rows_size > buffer.byte_len {
        return Err(ProbeError::new(format!(
            "IP Helper row count {count} exceeds the {}-byte allocation",
            buffer.byte_len
        )));
    }
    // Windows table layouts place the first 4-byte-aligned row immediately after dwNumEntries.
    let first_row = unsafe { buffer.as_u8().add(size_of::<u32>()).cast::<T>() };
    Ok((0..count)
        // SAFETY: The checked byte calculation above proves every copied row is in bounds.
        .map(|index| unsafe { first_row.add(index).read() })
        .collect())
}

unsafe fn query_tcp_v4() -> Result<Vec<(IpAddr, u16, u32)>, ProbeError> {
    // SAFETY: allocate_table owns and sizes the output passed to the Win32 call.
    let buffer = unsafe {
        allocate_table(|table, size| {
            GetExtendedTcpTable(
                table,
                size,
                true,
                AF_INET.0 as u32,
                TCP_TABLE_OWNER_PID_LISTENER,
                0,
            )
        })?
    };
    // SAFETY: copy_rows validates the count and byte extent.
    let rows: Vec<MIB_TCPROW_OWNER_PID> = unsafe { copy_rows(&buffer)? };
    Ok(rows
        .into_iter()
        .filter(|row| row.dwState == MIB_TCP_STATE_LISTEN.0 as u32)
        .map(|row| {
            (
                IpAddr::V4(Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes())),
                decode_port(row.dwLocalPort),
                row.dwOwningPid,
            )
        })
        .collect())
}

unsafe fn query_tcp_v6() -> Result<Vec<(IpAddr, u16, u32)>, ProbeError> {
    // SAFETY: allocate_table owns and sizes the output passed to the Win32 call.
    let buffer = unsafe {
        allocate_table(|table, size| {
            GetExtendedTcpTable(
                table,
                size,
                true,
                AF_INET6.0 as u32,
                TCP_TABLE_OWNER_PID_LISTENER,
                0,
            )
        })?
    };
    // SAFETY: copy_rows validates the count and byte extent.
    let rows: Vec<MIB_TCP6ROW_OWNER_PID> = unsafe { copy_rows(&buffer)? };
    Ok(rows
        .into_iter()
        .filter(|row| row.dwState == MIB_TCP_STATE_LISTEN.0 as u32)
        .map(|row| {
            (
                IpAddr::V6(Ipv6Addr::from(row.ucLocalAddr)),
                decode_port(row.dwLocalPort),
                row.dwOwningPid,
            )
        })
        .collect())
}

unsafe fn query_udp_v4() -> Result<Vec<(IpAddr, u16, u32)>, ProbeError> {
    // SAFETY: allocate_table owns and sizes the output passed to the Win32 call.
    let buffer = unsafe {
        allocate_table(|table, size| {
            GetExtendedUdpTable(table, size, true, AF_INET.0 as u32, UDP_TABLE_OWNER_PID, 0)
        })?
    };
    // SAFETY: copy_rows validates the count and byte extent.
    let rows: Vec<MIB_UDPROW_OWNER_PID> = unsafe { copy_rows(&buffer)? };
    Ok(rows
        .into_iter()
        .map(|row| {
            (
                IpAddr::V4(Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes())),
                decode_port(row.dwLocalPort),
                row.dwOwningPid,
            )
        })
        .collect())
}

unsafe fn query_udp_v6() -> Result<Vec<(IpAddr, u16, u32)>, ProbeError> {
    // SAFETY: allocate_table owns and sizes the output passed to the Win32 call.
    let buffer = unsafe {
        allocate_table(|table, size| {
            GetExtendedUdpTable(table, size, true, AF_INET6.0 as u32, UDP_TABLE_OWNER_PID, 0)
        })?
    };
    // SAFETY: copy_rows validates the count and byte extent.
    let rows: Vec<MIB_UDP6ROW_OWNER_PID> = unsafe { copy_rows(&buffer)? };
    Ok(rows
        .into_iter()
        .map(|row| {
            (
                IpAddr::V6(Ipv6Addr::from(row.ucLocalAddr)),
                decode_port(row.dwLocalPort),
                row.dwOwningPid,
            )
        })
        .collect())
}

const fn decode_port(network_order: u32) -> u16 {
    (network_order as u16).swap_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_user_profile_prefix_only() {
        let probe = WindowsProbe {
            netsh_path: PathBuf::from(r"C:\Windows\System32\netsh.exe"),
            user_profile: Some(PathBuf::from(r"C:\Users\Burger")),
        };
        assert_eq!(
            probe.redact_user_profile(r"C:\Users\Burger\code\node.exe"),
            r"%USERPROFILE%\code\node.exe"
        );
        assert_eq!(
            probe.redact_user_profile(r"C:\Program Files\node.exe"),
            r"C:\Program Files\node.exe"
        );
    }

    #[test]
    fn network_order_port_is_decoded_explicitly() {
        assert_eq!(decode_port(0xA00F), 4000);
    }
}
