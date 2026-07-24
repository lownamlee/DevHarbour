use std::io::{self, IsTerminal as _, Read as _, Write as _};
use std::net::IpAddr;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};
use devharbour::model::{DoctorRequest, DoctorStatus, Protocol};
use devharbour::report::render_human;
use devharbour::{PlatformProbe, diagnose};
use tracing::Level;

#[cfg(all(feature = "gui", windows))]
use devharbour::discovery::{DiscoverySnapshot, scan_projects};
#[cfg(windows)]
use devharbour::platform::WindowsProbe;

#[derive(Debug, Parser)]
#[command(
    name = "devharbour",
    version,
    about = "Read-only Windows port diagnosis for developers"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Diagnose why a local port cannot be bound.
    Doctor(DoctorArgs),

    /// List running development projects and their ports.
    #[cfg(all(feature = "gui", windows))]
    Projects(ProjectsArgs),
}

#[derive(Debug, Args)]
struct DoctorArgs {
    /// Port to diagnose.
    port: Option<u16>,

    /// Protocol to diagnose.
    #[arg(long, default_value = "tcp")]
    protocol: Protocol,

    /// Test only this local IP address.
    #[arg(long)]
    host: Option<IpAddr>,

    /// Extract a port from an error message.
    #[arg(long, conflicts_with = "stdin")]
    error: Option<String>,

    /// Read an error message from standard input.
    #[arg(long, conflicts_with = "error")]
    stdin: bool,

    /// Emit schema-versioned JSON only.
    #[arg(long)]
    json: bool,

    /// Include bind details, paths, warnings and collector failures.
    #[arg(long)]
    verbose: bool,
}

#[cfg(all(feature = "gui", windows))]
#[derive(Debug, Args)]
struct ProjectsArgs {
    /// Emit the project snapshot as JSON.
    #[arg(long)]
    json: bool,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Doctor(args) => run_doctor(args),
        #[cfg(all(feature = "gui", windows))]
        Command::Projects(args) => run_projects(args),
    }
}

#[cfg(all(feature = "gui", windows))]
fn run_projects(args: ProjectsArgs) -> ExitCode {
    let snapshot = scan_projects();
    if args.json {
        match serde_json::to_writer_pretty(io::stdout().lock(), &snapshot) {
            Ok(()) => println!(),
            Err(error) => {
                let _ = writeln!(io::stderr(), "error: could not serialize snapshot: {error}");
                return ExitCode::from(3);
            }
        }
    } else {
        print!("{}", render_projects(&snapshot));
    }
    if snapshot.warnings.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(3)
    }
}

#[cfg(all(feature = "gui", windows))]
fn render_projects(snapshot: &DiscoverySnapshot) -> String {
    use std::fmt::Write as _;

    let mut output = String::new();
    let _ = writeln!(
        output,
        "{} development project{} running",
        snapshot.projects.len(),
        if snapshot.projects.len() == 1 {
            ""
        } else {
            "s"
        }
    );
    for project in &snapshot.projects {
        let _ = writeln!(
            output,
            "\n{}  {}  PID {}",
            project.name, project.runtime, project.root_pid
        );
        if let Some(directory) = &project.project_directory {
            let _ = writeln!(output, "  {directory}");
        }
        for endpoint in &project.endpoints {
            let status = endpoint.http.as_ref().map_or_else(
                || format!("{:?}", endpoint.kind),
                |http| format!("{:?}, HTTP {}", endpoint.kind, http.status_code),
            );
            let _ = writeln!(
                output,
                "  {:>5}/{}  {}{}",
                endpoint.port,
                endpoint.protocol,
                status,
                endpoint
                    .url
                    .as_ref()
                    .map_or_else(String::new, |url| format!("  {url}"))
            );
        }
    }
    if !snapshot.warnings.is_empty() {
        output.push_str("\nWarnings:\n");
        for warning in &snapshot.warnings {
            let _ = writeln!(output, "  {warning}");
        }
    }
    output
}

fn run_doctor(args: DoctorArgs) -> ExitCode {
    let level = if args.verbose {
        Level::DEBUG
    } else {
        Level::WARN
    };
    let _ = tracing_subscriber::fmt()
        .with_max_level(level)
        .with_writer(io::stderr)
        .with_ansi(false)
        .without_time()
        .try_init();

    let port = match resolve_port(args.port, args.error.as_deref(), args.stdin) {
        Ok(port) => port,
        Err(message) => {
            let _ = writeln!(io::stderr(), "error: {message}");
            return ExitCode::from(2);
        }
    };
    let request = DoctorRequest {
        port,
        protocol: args.protocol,
        host: args.host,
    };

    #[cfg(windows)]
    let probe = WindowsProbe::new();
    #[cfg(not(windows))]
    {
        let _ = request;
        let _ = writeln!(io::stderr(), "error: DevHarbour v0.1 supports Windows only");
        return ExitCode::from(3);
    }

    #[cfg(windows)]
    {
        let report = diagnose(request, &probe as &dyn PlatformProbe);
        if args.json {
            match serde_json::to_writer_pretty(io::stdout().lock(), &report) {
                Ok(()) => {
                    println!();
                }
                Err(error) => {
                    let _ = writeln!(io::stderr(), "error: could not serialize report: {error}");
                    return ExitCode::from(3);
                }
            }
        } else {
            print!("{}", render_human(&report, args.verbose));
        }
        match report.status {
            DoctorStatus::Usable => ExitCode::SUCCESS,
            DoctorStatus::Unavailable => ExitCode::from(1),
            DoctorStatus::Indeterminate => ExitCode::from(3),
        }
    }
}

fn resolve_port(
    explicit: Option<u16>,
    error: Option<&str>,
    read_stdin: bool,
) -> Result<u16, String> {
    if let Some(port) = explicit {
        return nonzero_port(port);
    }
    if let Some(error) = error {
        return extract_port(error)
            .ok_or_else(|| "no port was found in --error".to_owned())
            .and_then(nonzero_port);
    }
    if read_stdin {
        let mut input = String::new();
        io::stdin()
            .read_to_string(&mut input)
            .map_err(|error| format!("could not read stdin: {error}"))?;
        return extract_port(&input)
            .ok_or_else(|| "no port was found on stdin".to_owned())
            .and_then(nonzero_port);
    }
    if io::stdin().is_terminal() {
        eprint!("Paste a bind/listen error: ");
        let _ = io::stderr().flush();
        let mut input = String::new();
        io::stdin()
            .read_line(&mut input)
            .map_err(|error| format!("could not read input: {error}"))?;
        return extract_port(&input)
            .ok_or_else(|| "no port was found in the error".to_owned())
            .and_then(nonzero_port);
    }
    Err("provide a port, --error, or --stdin".to_owned())
}

fn nonzero_port(port: u16) -> Result<u16, String> {
    if port == 0 {
        Err("port must be between 1 and 65535".to_owned())
    } else {
        Ok(port)
    }
}

fn extract_port(input: &str) -> Option<u16> {
    let bytes = input.as_bytes();
    let mut candidates = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index].is_ascii_digit() {
            let start = index;
            while index < bytes.len() && bytes[index].is_ascii_digit() {
                index += 1;
            }
            if let Ok(value) = input[start..index].parse::<u16>() {
                let prefix = &input[..start];
                let previous = prefix
                    .chars()
                    .rev()
                    .find(|character| !character.is_whitespace());
                let context = prefix.to_ascii_lowercase();
                let likely_port = previous == Some(':')
                    || context.ends_with("port")
                    || context.ends_with("port=");
                candidates.push((value, likely_port));
            }
        } else {
            index += 1;
        }
    }
    candidates
        .iter()
        .rev()
        .find(|(_, likely)| *likely)
        .or_else(|| candidates.last())
        .map(|(port, _)| *port)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_node_eaddrinuse_port() {
        assert_eq!(extract_port("Error: listen EADDRINUSE :::4000"), Some(4000));
    }

    #[test]
    fn extracts_explicit_port_label() {
        assert_eq!(extract_port("cannot bind port 8080"), Some(8080));
    }

    #[test]
    fn ignores_out_of_range_numbers() {
        assert_eq!(extract_port("build 999999 failed"), None);
    }
}
