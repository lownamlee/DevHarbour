# DevHarbour

DevHarbour is a function-first, read-only Windows port doctor. It explains the cases where a development server says a port is busy even though Task Manager or Process Explorer cannot show an owning process.

The first release deliberately has no TUI, desktop app, elevation or repair button. It collects evidence, performs temporary bind checks, and tells you what Windows knows without changing the machine.

## What it diagnoses

- TCP listeners and UDP endpoints, including their PID and executable
- IPv4/IPv6 and loopback/wildcard scope conflicts
- Windows excluded port ranges, including administered exclusions
- Configured dynamic port ranges
- Windows `portproxy` rules
- WinNAT and Host Network Service (HNS) status
- Listener races that occur while evidence is being collected
- Verified alternative ports, including an option outside the dynamic range when practical

DevHarbour does **not** terminate processes, restart services, edit networking settings, elevate, inspect command lines, or collect environment variables.

## Usage

```powershell
devharbour doctor 4000
devharbour doctor 8080 --protocol tcp
devharbour doctor 5353 --protocol udp
devharbour doctor 4000 --host 127.0.0.1
devharbour doctor --error "Error: listen EADDRINUSE :::4000"
Get-Clipboard | devharbour doctor --stdin
devharbour doctor 4000 --json
devharbour doctor 4000 --verbose
```

With no `--host`, DevHarbour tests `127.0.0.1`, `0.0.0.0`, `::1`, and `::` independently.

### Exit codes

| Code | Meaning |
|---:|---|
| `0` | The requested binding is currently usable |
| `1` | It is unavailable and diagnosis completed |
| `2` | Invalid command usage |
| `3` | The result is indeterminate because required evidence could not be collected |

`--json` writes only the versioned report to stdout. Verbose diagnostic logs and usage errors go to stderr, making the command safe to pipe into other tools.

## Example: a Windows exclusion with no owning process

```text
[BLOCKED] Port 4000 is unavailable for TCP.

Port 4000 is not owned by another application.
Windows reserved ports 3997-4096 for IPv4 tcp.
Windows reserved ports 3997-4096 for IPv6 tcp.
That is why a process viewer may not show an owning process.

WinNAT: running
hns: running

Verified alternatives:
  4097   nearest available
  15001  outside the configured dynamic range

No changes were made.
```

Alternative ports are verified through real bind attempts. The check is point-in-time and does not reserve a port.

## Install from source

Official v0.1 support is Windows 10 build 19045 or newer and Windows 11 x64.

Prerequisites:

1. Visual Studio 2022 Build Tools with `Microsoft.VisualStudio.Workload.VCTools`
2. Rust 1.97.1 with the `x86_64-pc-windows-msvc` target

```powershell
git clone https://github.com/LowNamLee/DevHarbour.git
cd DevHarbour
cargo build --release
.\target\release\devharbour.exe doctor 4000
```

Release ZIPs are not code-signed in v0.1. Windows SmartScreen may therefore show an unfamiliar-app warning. Verify the published SHA-256 checksum before running a downloaded binary.

## How it works

The reusable library exposes:

```rust
diagnose(DoctorRequest, PlatformProbe) -> DoctorReport
```

The diagnosis engine is pure and receives all operating-system evidence through `PlatformProbe`. This keeps precedence and recommendation logic deterministic in tests and leaves a small API for a future MCP server or UI.

The Windows collector:

1. Captures owner-PID TCP/UDP tables with `GetExtendedTcpTable` and `GetExtendedUdpTable`.
2. Reads excluded ranges, dynamic ranges and port-proxy entries using the absolute `%SystemRoot%\System32\netsh.exe`.
3. Queries WinNAT and HNS through read-only Service Control Manager APIs.
4. Attempts temporary binds.
5. Captures owner tables again and rejects unstable ownership as a race.
6. Verifies every suggested alternative using another bind.

All unsafe code is isolated in [`src/platform/windows.rs`](src/platform/windows.rs), where table buffers are aligned, the documented two-call sizing pattern is used, and row counts are checked before access.

## Privacy and safety

Human output shows an executable basename and PID. Verbose/JSON reports may include the executable path, but the current user-home prefix is replaced with `%USERPROFILE%`. Command lines and environment variables are never collected.

See [SECURITY.md](SECURITY.md) for the trust boundary and vulnerability reporting guidance.

## Development

```powershell
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --release
```

The integration suite opens temporary TCP/UDP endpoints. It does not modify excluded ranges, service state, WinNAT, HNS, Docker or WSL.

## Roadmap

Only after v0.1 diagnosis is reliable:

- v0.2: a narrowly scoped, separately elevated WinNAT helper with explicit confirmation and before/after verification
- Docker/WSL enrichment and development-server session recording
- Git/repository mapping and MCP integration
- TUI or desktop UI

## License

MIT © Low Nam Lee

