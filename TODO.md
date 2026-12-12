# LabDNS delivery plan

- [x] Foundation: Go module (`github.com/NolanCotter/labdns`), typed config/domain models, SQLite migrations, audit journal, CLI and TUI shell.
- [x] First vertical slice: Docker discovery, safe LAN target selection, naming, Pi-hole records, planning, transactional apply, direct DNS verification and rollback.
- [x] AdGuard Home complete adapter (detect/validate/list/plan/apply/verify/rollback, basic-auth via secret ref), covered by mock-HTTP fixture tests.
- [x] Daemon (`labdns daemon`, `--once` single pass), stale-record lifecycle (mark stale after discovery absence, grace period, prune only with approval/`automatic_deletes`), doctor and repair commands.
- [x] Technitium, RFC2136 (optional TSIG) and hosts-file adapters, each with mock/synthetic fixture tests.
- [x] Advanced records: AAAA, PTR (single configured `ptr_zone`), SRV and TXT generation behind `domain.create_*` flags, gated by provider capabilities in doctor/planning.
- [x] Operational TUI wired to the application layer (discover/plan/apply-shown-plan/doctor), backup/export commands, CI (fmt/vet/test/build) and GoReleaser release workflows.
- [x] Safety hardening: exact-value direct-DNS verification (no substring matching), zone-boundary filtering on provider listings, invalid hosts-file lines ignored, RFC2136 SRV range validation, canonicalized ownership keys, and no silent adoption of unmanaged records on quiet daemon ticks.

## Remaining gaps

- [ ] Live Docker-based end-to-end suite against real Pi-hole/AdGuard Home instances. Adapters are verified against mock HTTP fixtures with synthetic data only; no live DNS service has been exercised, and Pi-hole's auth transport against a live instance is unverified.
- [ ] Secret storage beyond `env:NAME`: keyring/encrypted-file resolvers are planned (`internal/secrets` currently supports environment references only).
- [ ] Naming templates: `naming.service_template`/`host_template` are reserved config and currently ignored; names are always `<label>.<zone>` with the configured collision strategy.
- [ ] `verification.system_resolver` is reserved and ignored (no system-resolver or split-horizon diagnostics yet).
- [ ] PTR generation covers only the single configured `ptr_zone`; with `ptr_zone: in-addr.arpa`, IPv6 PTR records are skipped rather than placed in `ip6.arpa`.
- [ ] CNAME records are supported by the AdGuard/Technitium/RFC2136 adapters but the application layer never generates them (no config surface yet).
- [ ] Multi-port SRV: only the first port per service/protocol produces an SRV record (records are keyed by name+type).

## Verification notes

`gofmt`, `go vet ./...`, `go test ./...`, and `go build ./cmd/labdns` are executed on the remote build host (`nolan@10.0.0.9`) in an isolated mirror using synthetic fixtures only — no live DNS or host configuration is touched. See README.md "Development".
