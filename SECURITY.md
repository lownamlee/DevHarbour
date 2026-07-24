# Security policy

## Supported versions

Security updates are provided for the latest tagged release.

## Reporting a vulnerability

Please do not open a public issue for a vulnerability that could expose local process information or enable code execution. Use GitHub's private vulnerability reporting for this repository. Include the DevHarbour version, Windows build, reproduction steps and whether the behavior occurs without elevation.

## Port-doctor trust boundary

`devharbour doctor` is diagnosis-only:

- It never requests elevation.
- It never kills a process or restarts a service.
- It never changes excluded/dynamic ranges, port-proxy rules, firewall state, WinNAT, HNS, Docker or WSL.
- It executes only the absolute `%SystemRoot%\System32\netsh.exe`, never a PATH-resolved program or command shell.
- Each `netsh` call has a three-second timeout.
- It does not collect process command lines or environment variables.
- User-home path prefixes are redacted as `%USERPROFILE%`.

The Windows IP Helper API returns variable-length tables. Unsafe access is isolated to the Windows collector, uses aligned storage, validates the returned row count against the allocation, and copies validated rows into safe Rust data structures.

## Desktop dashboard trust boundary

`devharbour-gui` and `devharbour projects` add local development-process discovery:

- Scanning is read-only, non-elevated and limited to local process/listener metadata.
- HTTP identification requests are sent only to addresses already listening on the local machine and have short timeouts and response-size limits.
- Process command arguments are used locally for runtime/project classification. Common secret-bearing arguments are masked before a launch summary is rendered or serialized. Environment variables are never read.
- The GUI never stops a process automatically. **Stop project** requires a confirmation dialog naming the project, its ports and process count.
- Stop is limited to the discovered development process tree. DevHarbour refuses PID 0–4, its own PID and known Windows-critical process names.
- Stop is currently forceful. Unsaved in-memory work in the target development server can be lost.
- The dashboard never restarts services or modifies ports, firewall rules, WinNAT, HNS, Docker or WSL.

## Output considerations

A JSON doctor report contains local PIDs, listening addresses, service status and possibly redacted executable paths. A JSON project snapshot additionally contains project folders, process paths and a masked launch summary. Review either format before posting publicly. Alternative ports are verified at a point in time and are not reserved; another process can claim one immediately afterward.
