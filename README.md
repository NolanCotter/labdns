# LabDNS

LabDNS discovers homelab services and safely reconciles readable internal DNS names: Docker discovery → planning → provider records → direct DNS verification → transactional rollback.

LabDNS manages DNS records; it does **not** create reverse-proxy routes or TLS certificates. A Docker bridge address is generally not routable by LAN clients, so LabDNS only proposes host-published or host-network services. It will not overwrite unmanaged records without explicit adoption, and automatic stale deletion is disabled unless `reconciliation.automatic_deletes` is explicitly enabled. `home.arpa` is the default because `.local` is reserved for multicast DNS.

## Quick start

```sh
go build -o labdns ./cmd/labdns
./labdns init
# Edit labdns.yaml: configure the provider, secret reference, host LAN address, and DNS server.
export LABDNS_PIHOLE_TOKEN='…'
./labdns discover
./labdns plan
./labdns apply
```

Non-interactive runs require an explicit approval:

```sh
labdns apply --config ./labdns.yaml --non-interactive --approve --json
```

Use `labdns tui` for the interactive dashboard (discover, plan, apply the shown plan, doctor). CLI and TUI share the same configuration and application layer.

## Providers and records

`labdns providers` lists the adapters compiled into the binary:

| Provider type | Adapter record types |
| --- | --- |
| `pihole` | A, AAAA |
| `adguard` | A, AAAA, CNAME |
| `technitium` | A, AAAA, CNAME, PTR, SRV, TXT |
| `rfc2136` | A, AAAA, CNAME, PTR, SRV, TXT |
| `hostsfile` | A, AAAA |

The application layer generates A (`domain.create_ipv4`), AAAA (`create_ipv6`), TXT (`create_txt`), SRV (`create_srv`), and PTR (`create_ptr` with `domain.ptr_zone`) records when enabled. It does not currently generate CNAME records, even where an adapter supports them. `labdns doctor` fails when the configured provider cannot serve an enabled record type, and planning rejects unsupported types before anything is mutated. Note that a single `ptr_zone` is configured: IPv6 PTR records are only generated when that zone covers the `ip6.arpa` reverse tree.

## Reconciliation, daemon, stale records

`labdns daemon` runs periodic discover → plan → (apply) → (prune) passes honoring `reconciliation.automatic_updates` and `reconciliation.automatic_deletes`; `labdns daemon --once` runs a single pass. Services that disappear mark their positively managed records stale; after `reconciliation.stale_grace_period` they become eligible for deletion. Inspect with `labdns stale`, delete with `labdns prune --approve` (or `--dry-run` to preview). A quiet daemon tick only syncs stale marking — matching content alone never adopts a pre-existing unmanaged record; adoption is always explicit via `labdns adopt`.

`labdns doctor` checks configuration, state integrity, provider detection/authentication/capabilities, and direct-DNS reachability. `labdns repair` interrupts stale running transactions and re-checks database integrity. State can be snapshotted with `labdns backup --output FILE` (refuses to overwrite) and exported with `labdns export` (JSON or YAML).

## Architecture

```text
Docker Engine ──> discovery ──> naming + safe target selection ──> planner
                                                               │
SQLite state <── audit/transaction <── DNS provider <──────────┘
                                       │
                         provider check + direct DNS query ───> verification
```

Pi-hole custom-DNS records do not reliably carry arbitrary ownership tags, so LabDNS stores positive ownership in SQLite using provider, zone, name, and type (canonicalized case-insensitively). Matching content alone never means a record is managed.

## Verification

`apply` queries the configured DNS server after the provider mutation and compares exact answer values per record type. Provider acceptance alone is not success. Configure `verification.direct_dns_server` as `host:port`; `labdns verify` re-checks the desired set against the provider. With `verification.system_resolver: true` (the default), the same desired set is also checked through the OS system resolver as a warn-only split-horizon diagnostic: divergence from the authoritative answer is reported but never rolls back a direct-verified apply.

## Development

```sh
go mod tidy
go fmt ./...
go test ./...
go vet ./...
go build ./cmd/labdns
```

Provider adapters are covered by mock HTTP/DNS fixture tests using synthetic data only. Live end-to-end tests against real Pi-hole/AdGuard Home containers live behind the `e2e` build tag and environment-gated URLs/credentials (`LABDNS_E2E_ADGUARD_URL`, `LABDNS_E2E_PIHOLE_URL`, …); they were verified against current images on 2026-12-12 (see [TODO.md](TODO.md)). Secret references support `env:NAME`, `file:/path` (mode 0600 or stricter), and `keyring:NAME` (via `secret-tool`); naming templates (`naming.service_template`/`host_template`) are rendered by the naming engine.
