# Provider interface

Providers expose detection, validation, capabilities, listing, planning, apply, verification, and rollback through `internal/dns.Provider`. No provider name conditionals are permitted outside provider construction in `internal/app`.

Supported adapters and record types:

| Provider | Types | Notes |
| --- | --- | --- |
| Pi-hole (`pihole`) | A, AAAA | Custom DNS via the Pi-hole v6 REST API (`dns.hosts` config; session `sid` header auth). Planning rejects other types. |
| AdGuard Home (`adguard`) | A, AAAA, CNAME | Rewrites API; basic auth from the configured secret reference. |
| Technitium (`technitium`) | A, AAAA, CNAME, PTR, SRV, TXT | Zone-aware: each record is added to its own zone, so PTR records land in the reverse zone. |
| RFC 2136 (`rfc2136`) | A, AAAA, CNAME, PTR, SRV, TXT | Dynamic updates with optional TSIG; listing uses AXFR. Updates are single-message (atomic per record). |
| Hosts file (`hostsfile`) | A, AAAA | Managed block appended/updated in place; unmanaged lines and sibling names on shared lines are preserved. Lines whose first field is not an IP are ignored. |

Capability advertisements gate planning: `labdns doctor` reports a critical failure when an enabled `domain.create_*` record type is unsupported by the configured provider, and each provider's `Plan` rejects unsupported desired types before any mutation.

All adapters are covered by mock HTTP/DNS fixture tests with synthetic data. Live end-to-end tests (`-tags e2e`, env-gated) against real Pi-hole/AdGuard Home containers were verified 2026-12-12 (see TODO.md).
