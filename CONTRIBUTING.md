# Contributing

DevHarbour is function-first. Changes to diagnosis precedence or Windows collection need evidence and tests before presentation-layer work.

## Local checks

```powershell
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --release
```

Please preserve these v0.1 invariants:

- diagnosis remains read-only and non-elevated;
- all unsafe code stays inside `src/platform/windows.rs`;
- JSON stdout contains no human report text or diagnostic logs;
- numeric `netsh` tables remain parseable when headings are translated;
- every recommended port is verified with an actual bind;
- no process command lines or environment variables are collected.

Do not add Tokio, sysinfo, SQLite, Tauri, React, regex-based parsing, or a configuration-file format without an accepted design change.

