//! Automatic discovery of development servers for the optional desktop UI.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::{Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use sysinfo::{Pid, System};

use crate::engine::PlatformProbe;
use crate::model::{ListenerEvidence, Protocol};
use crate::platform::WindowsProbe;

const HTTP_CONNECT_TIMEOUT: Duration = Duration::from_millis(250);
const HTTP_IO_TIMEOUT: Duration = Duration::from_millis(350);
const MAX_HTTP_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DiscoverySnapshot {
    pub projects: Vec<ProjectGroup>,
    pub other_listeners: Vec<OtherListener>,
    pub warnings: Vec<String>,
    pub scanned_at_unix_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProjectGroup {
    pub root_pid: u32,
    pub name: String,
    pub runtime: String,
    pub project_directory: Option<String>,
    pub command_summary: String,
    pub processes: Vec<ProcessSummary>,
    pub endpoints: Vec<ProjectEndpoint>,
    pub started_at_unix_seconds: u64,
}

impl ProjectGroup {
    #[must_use]
    pub fn all_pids(&self) -> Vec<u32> {
        self.processes.iter().map(|process| process.pid).collect()
    }

    #[must_use]
    pub fn matches_filter(&self, filter: &str) -> bool {
        if filter.trim().is_empty() {
            return true;
        }
        let needle = filter.trim().to_ascii_lowercase();
        self.name.to_ascii_lowercase().contains(&needle)
            || self.runtime.to_ascii_lowercase().contains(&needle)
            || self
                .project_directory
                .as_deref()
                .is_some_and(|path| path.to_ascii_lowercase().contains(&needle))
            || self.endpoints.iter().any(|endpoint| {
                endpoint.port.to_string().contains(&needle)
                    || endpoint
                        .http
                        .as_ref()
                        .and_then(|http| http.title.as_deref())
                        .is_some_and(|title| title.to_ascii_lowercase().contains(&needle))
            })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProcessSummary {
    pub pid: u32,
    pub parent_pid: Option<u32>,
    pub executable: String,
    pub path: Option<String>,
    pub started_at_unix_seconds: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProjectEndpoint {
    pub protocol: Protocol,
    pub port: u16,
    pub addresses: Vec<IpAddr>,
    pub owner_pids: Vec<u32>,
    pub kind: EndpointKind,
    pub url: Option<String>,
    pub http: Option<HttpObservation>,
    pub exposed_to_lan: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EndpointKind {
    Web,
    Http,
    Inspector,
    Runtime,
    Tcp,
    Udp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HttpObservation {
    pub status_code: u16,
    pub content_type: Option<String>,
    pub title: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OtherListener {
    pub protocol: Protocol,
    pub port: u16,
    pub addresses: Vec<IpAddr>,
    pub pid: u32,
    pub executable: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StopResult {
    pub stopped: Vec<u32>,
    pub already_exited: Vec<u32>,
    pub failed: Vec<(u32, String)>,
}

impl StopResult {
    #[must_use]
    pub fn summary(&self) -> String {
        if self.failed.is_empty() {
            format!(
                "Stop signal sent to {} process{}.",
                self.stopped.len(),
                if self.stopped.len() == 1 { "" } else { "es" }
            )
        } else {
            format!(
                "Stopped {}; {} process{} could not be stopped.",
                self.stopped.len(),
                self.failed.len(),
                if self.failed.len() == 1 { "" } else { "es" }
            )
        }
    }
}

#[derive(Debug, Clone)]
struct ProcessRecord {
    pid: u32,
    parent_pid: Option<u32>,
    name: String,
    path: Option<PathBuf>,
    cwd: Option<PathBuf>,
    command: Vec<String>,
    started_at_unix_seconds: u64,
}

#[must_use]
pub fn scan_projects() -> DiscoverySnapshot {
    let probe = WindowsProbe::new();
    let mut warnings = Vec::new();
    let mut listeners = Vec::new();
    for protocol in [Protocol::Tcp, Protocol::Udp] {
        match probe.ownership_snapshot(protocol) {
            Ok(mut evidence) => listeners.append(&mut evidence),
            Err(error) => warnings.push(format!("{protocol} ownership: {error}")),
        }
    }

    let system = System::new_all();
    let processes = collect_processes(&system);
    build_snapshot(listeners, processes, warnings)
}

#[must_use]
pub fn stop_project(root_pid: u32, process_ids: &[u32]) -> StopResult {
    let system = System::new_all();
    let current_pid = std::process::id();
    let mut ordered = process_ids.to_vec();
    ordered.sort_unstable();
    ordered.dedup();
    ordered.sort_by_key(|pid| (*pid == root_pid, *pid));

    let mut result = StopResult {
        stopped: Vec::new(),
        already_exited: Vec::new(),
        failed: Vec::new(),
    };
    for pid in ordered {
        if pid <= 4 || pid == current_pid {
            result.failed.push((pid, "protected process".to_owned()));
            continue;
        }
        let Some(process) = system.process(Pid::from_u32(pid)) else {
            result.already_exited.push(pid);
            continue;
        };
        if is_critical_process(&process.name().to_string_lossy()) {
            result
                .failed
                .push((pid, "Windows critical process".to_owned()));
            continue;
        }
        if process.kill() {
            result.stopped.push(pid);
        } else {
            result
                .failed
                .push((pid, "access denied or process changed".to_owned()));
        }
    }
    result
}

fn collect_processes(system: &System) -> HashMap<u32, ProcessRecord> {
    system
        .processes()
        .iter()
        .map(|(pid, process)| {
            let record = ProcessRecord {
                pid: pid.as_u32(),
                parent_pid: process.parent().map(Pid::as_u32),
                name: process.name().to_string_lossy().into_owned(),
                path: process.exe().map(Path::to_path_buf),
                cwd: process.cwd().map(Path::to_path_buf),
                command: process
                    .cmd()
                    .iter()
                    .map(|argument| argument.to_string_lossy().into_owned())
                    .collect(),
                started_at_unix_seconds: process.start_time(),
            };
            (record.pid, record)
        })
        .collect()
}

fn build_snapshot(
    listeners: Vec<ListenerEvidence>,
    processes: HashMap<u32, ProcessRecord>,
    warnings: Vec<String>,
) -> DiscoverySnapshot {
    let mut grouped: BTreeMap<u32, Vec<ListenerEvidence>> = BTreeMap::new();
    let mut other = Vec::new();

    for listener in listeners {
        let Some(process) = processes.get(&listener.pid) else {
            other.push(listener);
            continue;
        };
        if is_development_process(process) {
            let root = find_project_root(process.pid, &processes);
            grouped.entry(root).or_default().push(listener);
        } else {
            other.push(listener);
        }
    }

    let mut projects: Vec<_> = grouped
        .into_iter()
        .filter_map(|(root_pid, listeners)| build_project(root_pid, listeners, &processes))
        .collect();
    projects.sort_by(|left, right| {
        left.name
            .to_ascii_lowercase()
            .cmp(&right.name.to_ascii_lowercase())
            .then_with(|| left.root_pid.cmp(&right.root_pid))
    });

    DiscoverySnapshot {
        projects,
        other_listeners: collapse_other_listeners(other, &processes),
        warnings,
        scanned_at_unix_ms: now_unix_ms(),
    }
}

fn build_project(
    root_pid: u32,
    listeners: Vec<ListenerEvidence>,
    processes: &HashMap<u32, ProcessRecord>,
) -> Option<ProjectGroup> {
    let root = processes.get(&root_pid)?;
    let project_directory = infer_project_directory(root);
    let runtime = runtime_label(&root.name).to_owned();
    let command_summary = sanitize_command(&root.command);

    let listener_pids: HashSet<u32> = listeners.iter().map(|listener| listener.pid).collect();
    let mut process_ids: BTreeSet<u32> = listener_pids.clone().into_iter().collect();
    process_ids.insert(root_pid);
    for process in processes.values() {
        if is_descendant_of(process.pid, root_pid, processes) && is_development_process(process) {
            process_ids.insert(process.pid);
        }
    }
    let mut process_summaries: Vec<_> = process_ids
        .into_iter()
        .filter_map(|pid| processes.get(&pid))
        .map(|process| ProcessSummary {
            pid: process.pid,
            parent_pid: process.parent_pid,
            executable: process.name.clone(),
            path: process
                .path
                .as_ref()
                .map(|path| path.to_string_lossy().into_owned()),
            started_at_unix_seconds: process.started_at_unix_seconds,
        })
        .collect();
    process_summaries.sort_by_key(|process| (process.pid != root_pid, process.pid));

    let mut endpoints = collapse_project_endpoints(listeners, processes);
    for endpoint in &mut endpoints {
        enrich_http(endpoint);
    }
    endpoints.sort_by_key(|endpoint| (protocol_key(endpoint.protocol), endpoint.port));

    let fallback_title = endpoints
        .iter()
        .filter_map(|endpoint| endpoint.http.as_ref())
        .filter_map(|http| http.title.as_deref())
        .next();
    let name = project_directory
        .as_deref()
        .and_then(project_name_from_directory)
        .or_else(|| fallback_title.map(shorten_page_title))
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| format!("{runtime} on {}", endpoints[0].port));

    Some(ProjectGroup {
        root_pid,
        name,
        runtime,
        project_directory,
        command_summary,
        processes: process_summaries,
        endpoints,
        started_at_unix_seconds: root.started_at_unix_seconds,
    })
}

fn collapse_project_endpoints(
    listeners: Vec<ListenerEvidence>,
    processes: &HashMap<u32, ProcessRecord>,
) -> Vec<ProjectEndpoint> {
    let mut grouped: BTreeMap<(u8, u16), Vec<ListenerEvidence>> = BTreeMap::new();
    for listener in listeners {
        grouped
            .entry((protocol_key(listener.protocol), listener.port))
            .or_default()
            .push(listener);
    }
    grouped
        .into_values()
        .map(|listeners| {
            let protocol = listeners[0].protocol;
            let port = listeners[0].port;
            let addresses: BTreeSet<_> =
                listeners.iter().map(|listener| listener.address).collect();
            let owner_pids: BTreeSet<_> = listeners.iter().map(|listener| listener.pid).collect();
            let owner_commands = listeners
                .iter()
                .filter_map(|listener| processes.get(&listener.pid))
                .flat_map(|process| process.command.iter())
                .map(|argument| argument.to_ascii_lowercase())
                .collect::<Vec<_>>()
                .join(" ");
            let kind = if protocol == Protocol::Udp {
                EndpointKind::Udp
            } else if port == 9229 {
                EndpointKind::Inspector
            } else if owner_commands.contains("control-fd")
                || owner_commands.contains("socket-addr")
            {
                EndpointKind::Runtime
            } else {
                EndpointKind::Tcp
            };
            let exposed_to_lan = addresses
                .iter()
                .any(|address| address.is_unspecified() || !address.is_loopback());
            ProjectEndpoint {
                protocol,
                port,
                addresses: addresses.into_iter().collect(),
                owner_pids: owner_pids.into_iter().collect(),
                kind,
                url: None,
                http: None,
                exposed_to_lan,
            }
        })
        .collect()
}

fn enrich_http(endpoint: &mut ProjectEndpoint) {
    if endpoint.protocol != Protocol::Tcp {
        return;
    }
    let Some(target) = probe_target(&endpoint.addresses, endpoint.port) else {
        return;
    };
    if endpoint.kind == EndpointKind::Inspector || probe_inspector(target) {
        endpoint.kind = EndpointKind::Inspector;
        endpoint.url = None;
        endpoint.http = None;
        return;
    }
    let Some(observation) = probe_http(target) else {
        return;
    };
    let web = observation
        .content_type
        .as_deref()
        .is_some_and(|content_type| content_type.contains("text/html"))
        || observation.title.is_some();
    endpoint.kind = if web {
        EndpointKind::Web
    } else {
        EndpointKind::Http
    };
    endpoint.url = Some(url_for_target(target, endpoint.port));
    endpoint.http = Some(observation);
}

fn probe_target(addresses: &[IpAddr], port: u16) -> Option<SocketAddr> {
    let preferred = addresses
        .iter()
        .copied()
        .find(|address| address.is_loopback())
        .or_else(|| addresses.iter().copied().find(IpAddr::is_unspecified))
        .or_else(|| addresses.first().copied())?;
    let address = match preferred {
        IpAddr::V4(address) if address.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(address) if address.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        address => address,
    };
    Some(SocketAddr::new(address, port))
}

fn probe_http(target: SocketAddr) -> Option<HttpObservation> {
    let bytes = request_http(target, "/")?;
    parse_http_response(&bytes)
}

fn probe_inspector(target: SocketAddr) -> bool {
    request_http(target, "/json/version").is_some_and(|bytes| is_inspector_response(&bytes))
}

fn is_inspector_response(bytes: &[u8]) -> bool {
    let text = String::from_utf8_lossy(bytes);
    text.contains("\"Browser\"") && text.contains("\"Protocol-Version\"")
}

fn request_http(target: SocketAddr, path: &str) -> Option<Vec<u8>> {
    let mut stream = TcpStream::connect_timeout(&target, HTTP_CONNECT_TIMEOUT).ok()?;
    stream.set_read_timeout(Some(HTTP_IO_TIMEOUT)).ok()?;
    stream.set_write_timeout(Some(HTTP_IO_TIMEOUT)).ok()?;
    let request = format!(
        "GET {path} HTTP/1.0\r\nHost: localhost\r\nAccept: text/html,application/json,*/*\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).ok()?;
    let mut bytes = Vec::with_capacity(4096);
    match stream.take(MAX_HTTP_BYTES as u64).read_to_end(&mut bytes) {
        Ok(_) => Some(bytes),
        Err(error)
            if !bytes.is_empty()
                && matches!(
                    error.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
        {
            Some(bytes)
        }
        Err(_) => None,
    }
}

fn parse_http_response(bytes: &[u8]) -> Option<HttpObservation> {
    let text = String::from_utf8_lossy(bytes);
    let (headers, body) = text
        .split_once("\r\n\r\n")
        .or_else(|| text.split_once("\n\n"))?;
    let status_code = headers
        .lines()
        .next()?
        .split_whitespace()
        .nth(1)?
        .parse::<u16>()
        .ok()?;
    let content_type = headers.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.trim()
            .eq_ignore_ascii_case("content-type")
            .then(|| value.trim().to_owned())
    });
    Some(HttpObservation {
        status_code,
        content_type,
        title: extract_html_title(body),
    })
}

fn extract_html_title(body: &str) -> Option<String> {
    let lower = body.to_ascii_lowercase();
    let start = lower.find("<title")?;
    let open_end = lower[start..].find('>')? + start + 1;
    let close = lower[open_end..].find("</title>")? + open_end;
    let title = decode_basic_html_entities(&body[open_end..close])
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    (!title.is_empty()).then_some(title)
}

fn decode_basic_html_entities(value: &str) -> String {
    value
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
}

fn url_for_target(target: SocketAddr, port: u16) -> String {
    if target.ip().is_loopback() {
        format!("http://localhost:{port}/")
    } else if target.is_ipv6() {
        format!("http://[{}]:{port}/", target.ip())
    } else {
        format!("http://{}:{port}/", target.ip())
    }
}

fn collapse_other_listeners(
    listeners: Vec<ListenerEvidence>,
    processes: &HashMap<u32, ProcessRecord>,
) -> Vec<OtherListener> {
    let mut grouped: BTreeMap<(u8, u16, u32), BTreeSet<IpAddr>> = BTreeMap::new();
    for listener in listeners {
        grouped
            .entry((protocol_key(listener.protocol), listener.port, listener.pid))
            .or_default()
            .insert(listener.address);
    }
    grouped
        .into_iter()
        .map(|((protocol, port, pid), addresses)| OtherListener {
            protocol: if protocol == 0 {
                Protocol::Tcp
            } else {
                Protocol::Udp
            },
            port,
            addresses: addresses.into_iter().collect(),
            pid,
            executable: processes.get(&pid).map_or_else(
                || "<unavailable>".to_owned(),
                |process| process.name.clone(),
            ),
        })
        .collect()
}

fn find_project_root(pid: u32, processes: &HashMap<u32, ProcessRecord>) -> u32 {
    let mut current = pid;
    let mut visited = HashSet::new();
    while visited.insert(current) {
        let Some(parent_pid) = processes
            .get(&current)
            .and_then(|process| process.parent_pid)
        else {
            break;
        };
        let Some(parent) = processes.get(&parent_pid) else {
            break;
        };
        if !is_development_process(parent) {
            break;
        }
        current = parent_pid;
    }
    current
}

fn is_descendant_of(
    candidate: u32,
    ancestor: u32,
    processes: &HashMap<u32, ProcessRecord>,
) -> bool {
    let mut current = candidate;
    let mut visited = HashSet::new();
    while visited.insert(current) {
        let Some(parent) = processes
            .get(&current)
            .and_then(|process| process.parent_pid)
        else {
            return false;
        };
        if parent == ancestor {
            return true;
        }
        current = parent;
    }
    false
}

fn is_development_process(process: &ProcessRecord) -> bool {
    let name = process.name.to_ascii_lowercase();
    let path = process
        .path
        .as_ref()
        .map(|path| path.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let command = process
        .command
        .iter()
        .map(|argument| argument.to_ascii_lowercase())
        .collect::<Vec<_>>()
        .join(" ");
    if path.contains(r"\adobe\")
        || path.contains(r"\microsoft\onedrive\")
        || path.contains(r"\openai\codex")
    {
        return false;
    }
    is_runtime_name(&name)
        || [
            "node_modules",
            "npm ",
            "pnpm ",
            "yarn ",
            "vite",
            "next",
            "vinext",
            "webpack",
            "wrangler",
            "uvicorn",
            "django",
            "flask",
            "spring-boot",
            "cargo run",
        ]
        .iter()
        .any(|marker| command.contains(marker))
}

fn is_runtime_name(name: &str) -> bool {
    let normalized = name.to_ascii_lowercase();
    matches!(
        normalized.trim_end_matches(".exe"),
        "node"
            | "workerd"
            | "python"
            | "pythonw"
            | "java"
            | "javaw"
            | "dotnet"
            | "cargo"
            | "rustc"
            | "go"
            | "php"
            | "ruby"
            | "bun"
            | "deno"
            | "wrangler"
    )
}

fn is_critical_process(name: &str) -> bool {
    let normalized = name.to_ascii_lowercase();
    matches!(
        normalized.trim_end_matches(".exe"),
        "system"
            | "registry"
            | "smss"
            | "csrss"
            | "wininit"
            | "services"
            | "lsass"
            | "svchost"
            | "explorer"
    )
}

fn infer_project_directory(process: &ProcessRecord) -> Option<String> {
    process
        .cwd
        .as_deref()
        .filter(|path| useful_project_path(path))
        .map(normalize_project_path)
        .or_else(|| {
            process.command.iter().find_map(|argument| {
                let path = Path::new(argument.trim_matches('"'));
                path.is_absolute()
                    .then(|| normalize_project_path(path))
                    .filter(|path| useful_project_path(Path::new(path)))
            })
        })
}

fn normalize_project_path(path: &Path) -> String {
    let mut candidate = path;
    for ancestor in path.ancestors() {
        if ancestor
            .file_name()
            .is_some_and(|name| name.eq_ignore_ascii_case("node_modules"))
        {
            if let Some(parent) = ancestor.parent() {
                candidate = parent;
            }
            break;
        }
    }
    candidate
        .to_string_lossy()
        .trim_end_matches(['\\', '/'])
        .to_owned()
}

fn useful_project_path(path: &Path) -> bool {
    let value = path.to_string_lossy().to_ascii_lowercase();
    !value.is_empty()
        && !value.starts_with(r"c:\windows")
        && !value.starts_with(r"c:\program files")
        && !value.starts_with(r"c:\program files (x86)")
        && value != r"c:\"
}

fn project_name_from_directory(directory: &str) -> Option<String> {
    let path = Path::new(directory);
    let name = path.file_name()?.to_string_lossy().into_owned();
    if ["app", "demo", "frontend", "backend", "server", "web"]
        .iter()
        .any(|generic| name.eq_ignore_ascii_case(generic))
    {
        return path
            .parent()
            .and_then(Path::file_name)
            .map(|parent| parent.to_string_lossy().into_owned());
    }
    Some(name)
}

fn shorten_page_title(title: &str) -> String {
    for separator in [" — ", " – ", " | ", " - "] {
        if let Some((name, _)) = title.split_once(separator)
            && !name.trim().is_empty()
        {
            return name.trim().to_owned();
        }
    }
    title.trim().to_owned()
}

fn sanitize_command(arguments: &[String]) -> String {
    let mut output = Vec::new();
    let mut redact_next = false;
    for argument in arguments {
        if redact_next {
            output.push("<redacted>".to_owned());
            redact_next = false;
            continue;
        }
        let lower = argument.to_ascii_lowercase();
        let sensitive = ["token", "api-key", "api_key", "secret", "password"]
            .iter()
            .any(|marker| lower.contains(marker));
        if sensitive {
            if let Some((name, _)) = argument.split_once('=') {
                output.push(format!("{name}=<redacted>"));
            } else {
                output.push(argument.clone());
                redact_next = true;
            }
        } else {
            output.push(argument.clone());
        }
    }
    output.join(" ")
}

fn runtime_label(executable: &str) -> &'static str {
    let normalized = executable.to_ascii_lowercase();
    match normalized.trim_end_matches(".exe") {
        "node" => "Node.js",
        "workerd" | "wrangler" => "Cloudflare Workers",
        "python" | "pythonw" => "Python",
        "java" | "javaw" => "Java",
        "dotnet" => ".NET",
        "cargo" | "rustc" => "Rust",
        "go" => "Go",
        "php" => "PHP",
        "ruby" => "Ruby",
        "bun" => "Bun",
        "deno" => "Deno",
        _ => "Development server",
    }
}

const fn protocol_key(protocol: Protocol) -> u8 {
    match protocol {
        Protocol::Tcp => 0,
        Protocol::Udp => 1,
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_millis() as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn process(name: &str, path: &str, cwd: &str, command: &[&str]) -> ProcessRecord {
        ProcessRecord {
            pid: 100,
            parent_pid: None,
            name: name.to_owned(),
            path: Some(PathBuf::from(path)),
            cwd: Some(PathBuf::from(cwd)),
            command: command.iter().map(|value| (*value).to_owned()).collect(),
            started_at_unix_seconds: 1,
        }
    }

    #[test]
    fn classifies_common_development_runtimes_but_not_adobe_node() {
        let node = process(
            "node.exe",
            r"C:\Program Files\nodejs\node.exe",
            r"C:\code\app",
            &["node", "node_modules\\vite\\bin\\vite.js"],
        );
        let adobe = process(
            "node.exe",
            r"C:\Program Files\Common Files\Adobe\node.exe",
            r"C:\Program Files\Common Files\Adobe",
            &["node", "service.js"],
        );

        assert!(is_development_process(&node));
        assert!(!is_development_process(&adobe));
    }

    #[test]
    fn extracts_project_root_before_node_modules() {
        let record = process(
            "node.exe",
            r"C:\Program Files\nodejs\node.exe",
            r"C:\code\quorummesh\node_modules\vinext",
            &[],
        );

        assert_eq!(
            infer_project_directory(&record).as_deref(),
            Some(r"C:\code\quorummesh")
        );
    }

    #[test]
    fn sanitizes_secret_arguments() {
        let command = vec![
            "server.exe".to_owned(),
            "--api-key".to_owned(),
            "do-not-show".to_owned(),
            "--token=also-hidden".to_owned(),
        ];

        assert_eq!(
            sanitize_command(&command),
            "server.exe --api-key <redacted> --token=<redacted>"
        );
    }

    #[test]
    fn parses_http_status_content_type_and_title() {
        let response = b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<html><title>QuorumMesh &amp; Team</title></html>";

        let parsed = parse_http_response(response).unwrap();

        assert_eq!(parsed.status_code, 200);
        assert_eq!(parsed.title.as_deref(), Some("QuorumMesh & Team"));
    }

    #[test]
    fn shortens_product_page_title() {
        assert_eq!(
            shorten_page_title("QuorumMesh — Decisions you can prove"),
            "QuorumMesh"
        );
    }

    #[test]
    fn generic_directory_uses_parent_as_project_name() {
        assert_eq!(
            project_name_from_directory(r"C:\code\weqet\demo").as_deref(),
            Some("weqet")
        );
    }

    #[test]
    fn recognizes_inspector_metadata_without_mistaking_regular_json() {
        let inspector = br#"HTTP/1.1 200 OK

{"Browser":"workerd","Protocol-Version":"1.3"}"#;
        let application = br#"HTTP/1.1 200 OK

{"Browser":"catalogue","version":"1.3"}"#;

        assert!(is_inspector_response(inspector));
        assert!(!is_inspector_response(application));
    }

    #[test]
    fn protects_windows_critical_process_names() {
        assert!(is_critical_process("svchost.exe"));
        assert!(is_critical_process("EXPLORER.EXE"));
        assert!(!is_critical_process("node.exe"));
    }
}
