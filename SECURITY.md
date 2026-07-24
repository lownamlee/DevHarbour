# Security policy

## Supported versions

Security updates are provided for the latest tagged release.

## Reporting a vulnerability

Please do not open a public issue for a vulnerability that could expose local process information or enable code execution. Use GitHub's private vulnerability reporting for this repository. Include the DevHarbour version, Windows build, reproduction steps and whether the behavior occurs without elevation.

## v0.1 trust boundary

DevHarbour v0.1 is diagnosis-only:

- It never requests elevation.
- It never kills a process or restarts a service.
- It never changes excluded/dynamic ranges, port-proxy rules, firewall state, WinNAT, HNS, Docker or WSL.
- It executes only the absolute `%SystemRoot%\System32\netsh.exe`, never a PATH-resolved program or command shell.
- Each `netsh` call has a three-second timeout.
- It does not collect process command lines or environment variables.
- User-home path prefixes are redacted as `%USERPROFILE%`.

The Windows IP Helper API returns variable-length tables. Unsafe access is isolated to the Windows collector, uses aligned storage, validates the returned row count against the allocation, and copies validated rows into safe Rust data structures.

## Output considerations

A JSON report contains local PIDs, listening addresses, service status and possibly redacted executable paths. Review it before posting publicly. Alternative ports are verified at a point in time and are not reserved; another process can claim one immediately afterward.

