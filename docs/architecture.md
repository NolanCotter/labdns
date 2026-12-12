# Architecture

The CLI and TUI invoke `internal/app`, which is responsible for discovery, desired-record generation, provider lookup, ownership overlay, planning, transaction execution, and verification. Providers implement `internal/dns.Provider`; no provider name conditionals are permitted outside provider construction. SQLite persists transactions, audit events, and ownership for providers without metadata support.

Apply registers provider rollback input immediately through the transaction journal flow. Any mandatory direct-DNS verification failure invokes provider rollback in reverse operation order.

The daemon (`internal/daemon`) is a thin periodic loop around `App.ReconcileOnce`: failed passes are reported and the loop continues on the next tick; only context cancellation stops it. The TUI (`internal/tui`) holds a backend interface over the same application layer and can only apply a plan that was created and displayed in the current session. Desired-record generation emits A/AAAA plus optional TXT, SRV, and PTR records behind `domain.create_*` flags; `labdns doctor` cross-checks those flags against the provider's advertised capabilities.
