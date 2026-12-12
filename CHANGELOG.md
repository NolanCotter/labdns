# Changelog

## Unreleased

- Correct Go module and imports to `github.com/NolanCotter/labdns`.
- AdGuard Home, Technitium, RFC 2136 (optional TSIG), and hosts-file provider adapters, each covered by mock/synthetic fixture tests; Pi-hole adapter now lists and plans AAAA records and rejects unsupported types.
- Daemon reconciliation (`labdns daemon`, `--once`), stale-record lifecycle with grace period and approval-gated prune, `doctor` capability checks, and `repair` for interrupted transactions.
- Advanced desired records: AAAA, PTR (single configured `ptr_zone`), SRV, and TXT behind `domain.create_*` flags. Docker discovery records published ports at their LAN-reachable public value for SRV targets and honors `tcp://` socket endpoints.
- Operational TUI over the shared application layer (discover/plan/apply/doctor), consistent JSON/YAML CLI output tags, backup/export hardening.
- Safety: exact-value direct-DNS verification instead of substring matching; zone-boundary filtering on provider listings; canonicalized ownership keys; quiet daemon ticks no longer silently adopt unmanaged records; RFC2136 SRV range validation; hosts-file lines with non-IP first fields are ignored.
- Initial Docker-to-Pi-hole reconciliation vertical slice.
