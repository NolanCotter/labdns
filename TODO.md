# LabDNS delivery plan

- [x] Foundation: Go module (`github.com/NolanCotter/labdns`), typed config/domain models, SQLite migrations, audit journal, CLI and TUI shell.
- [x] First vertical slice: Docker discovery, safe LAN target selection, naming, Pi-hole records, planning, transactional apply, direct DNS verification and rollback.
- [x] AdGuard Home complete adapter (detect/validate/list/plan/apply/verify/rollback, basic-auth via secret ref), covered by mock-HTTP fixture tests.
- [x] Daemon (`labdns daemon`, `--once` single pass), stale-record lifecycle (mark stale after discovery absence, grace period, prune only with approval/`automatic_deletes`), doctor and repair commands.
- [x] Technitium, RFC2136 (optional TSIG) and hosts-file adapters, each with mock/synthetic fixture tests.
- [x] Advanced records: AAAA, PTR (family-selected reverse zone, see below), SRV and TXT generation behind `domain.create_*` flags, gated by provider capabilities in doctor/planning.
- [x] Operational TUI wired to the application layer (discover/plan/apply-shown-plan/doctor), backup/export commands, CI (fmt/vet/test/build) and GoReleaser release workflows.
- [x] Safety hardening: exact-value direct-DNS verification (no substring matching), zone-boundary filtering on provider listings, invalid hosts-file lines ignored, RFC2136 SRV range validation, canonicalized ownership keys, and no silent adoption of unmanaged records on quiet daemon ticks.

## Remaining gaps

- [x] Live Docker-based end-to-end suite against real Pi-hole/AdGuard Home instances (`-tags e2e` tests, env-gated URLs/credentials). Verified 2026-12-12 against `adguard/adguardhome:latest` (digest `sha256:bf07bd1f…`) and `pihole/pihole:latest` (Pi-hole core v6.6, FTL v6.9). The live run exposed that Pi-hole v6 removed the legacy `/admin/api.php` interface; the Pi-hole adapter now uses the v6 REST API (session `sid` header auth, `dns.hosts` config read-modify-write).
- [x] Secret storage beyond `env:NAME`: `file:/path` (private file, mode 0600 or stricter required) and `keyring:NAME` (via `secret-tool`) resolvers in `internal/secrets`.
- [x] Naming templates: `naming.service_template`/`host_template` are Go text/templates (`{{ .Service }}`, `{{ .Host }}`, `{{ .Zone }}`) rendered by the naming engine; rendered names must stay inside the configured zone.
- [x] `verification.system_resolver`: system-resolver checks run alongside direct-DNS verification as warn-only split-horizon diagnostics (never rollback triggers), plus a doctor probe of the configured zone.
- [x] PTR generation picks the reverse zone by address family: a custom `ptr_zone` suffix-match still wins, and the `in-addr.arpa`/`ip6.arpa` roots select each other so IPv6 PTR records land in `ip6.arpa`.
- [x] CNAME generation: `domain.create_cname` plus the `labdns.cname` service label (comma-separated alias labels) produces CNAME aliases to the service's primary name, gated by provider capabilities.
- [x] Multi-port SRV: one SRV record per distinct published port; SRV/TXT planning matches by exact value within the RRset.

## Verification notes

`gofmt`, `go vet ./...`, `go test ./...`, and `go build ./cmd/labdns` are executed on the remote build host (`nolan@10.0.0.9`) in an isolated mirror using synthetic fixtures only — no live DNS or host configuration is touched. See README.md "Development".
