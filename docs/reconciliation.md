# Reconciliation

Reconciliation runs as a single pass (`App.ReconcileOnce`), used both by `labdns daemon --once` and the periodic `labdns daemon` loop:

1. Discover services and build the desired record set.
2. List provider records for every desired zone and overlay positive ownership from SQLite.
3. Plan changes with the provider's planner. Unmanaged records that differ are conflicts, never overwrites.
4. If the plan is actionable and `reconciliation.automatic_updates` is enabled, apply it transactionally (direct-DNS verification, rollback on failure). If actionable but automatic updates are off, the pass reports `pending` and changes nothing.
5. If the plan has no actionable changes, only stale marking is synced — no transaction and no ownership adoption. Matching content alone never adopts a pre-existing unmanaged record during a quiet tick; adoption requires an explicit apply or `labdns adopt`.
6. Managed records absent from the desired set are marked stale with the current timestamp (preserving any earlier stale timestamp).
7. If `reconciliation.automatic_deletes` is enabled, records whose stale timestamp is at least `reconciliation.stale_grace_period` old are pruned transactionally. The CLI equivalent, `labdns prune`, additionally requires `--approve` (preview with `--dry-run`).

`labdns stale` lists records eligible under the grace period. Successful applies and prunes write audit events and update ownership transactionally in SQLite; ownership keys are stored canonicalized (lowercase zone/name, uppercase type).
