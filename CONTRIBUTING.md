# Contributing

DevHarbour is function-first. Changes to diagnosis precedence or Windows collection need evidence and tests before presentation-layer work.

## Local checks

```powershell
cargo fmt --check
cargo clippy --all-features --all-targets -- -D warnings
cargo test --all-features
cargo build --release --all-features
```

Please preserve these invariants:

- port diagnosis remains read-only and non-elevated;
- project scanning never terminates a process without explicit GUI confirmation;
- stop remains scoped to the discovered development-process tree and refuses protected processes;
- all unsafe code stays inside `src/platform/windows.rs`;
- JSON stdout contains no human report text or diagnostic logs;
- numeric `netsh` tables remain parseable when headings are translated;
- every recommended port is verified with an actual bind;
- common secret-bearing command arguments are masked before rendering or serialization;
- environment variables are never collected.

The GUI deliberately uses native `eframe`/`egui` and `sysinfo`. Do not add Tokio, SQLite, Tauri, React, regex-based parsing, or a configuration-file format without an accepted design change.
