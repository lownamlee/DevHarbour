# JSON report schema v1

`devharbour doctor PORT --json` emits one `DoctorReport` object to stdout.

The stable top-level fields in schema version 1 are:

- `schema_version`
- `request`
- `status`
- `primary_cause` when known
- `bind_results`
- `listeners`
- `excluded_ranges`
- `dynamic_ranges`
- `services`
- `port_proxy_entries`
- `recommendations`
- `warnings`
- `collector_failures`
- `collected_at_unix_ms`

Consumers must check `schema_version` before interpreting the remaining fields. Enum values use `snake_case`; protocols and address families use lowercase values.

Executable paths replace a matching current-user home prefix with `%USERPROFILE%`. The report never contains process command lines or environment variables.

