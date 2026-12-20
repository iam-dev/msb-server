# Audit retention implementation plan

**Goal** — Implement [versioned retention settings](../specs/2026-12-20-audit-retention.md) with the existing Rust service, SQLite, React dashboard and CLI.

- [x] In `server/tests/retention.rs` reproduce missing defaults, override handling, authorization, stale writes and pruning. Wire optional startup flags through `server/src/main.rs`, `lib.rs`, `control/resources.rs` and `store.rs`. Read and prune under one store transaction, covering separate windows, idle databases and pending debits. Verify with `cargo test --locked -p msb-server --test retention`.
- [x] Test restart and long-window accounting in `server/src/control/gateway/tests.rs`. In `gateway/accounting.rs` remove the fixed 30-day deletion on admission. Recover interrupted calls only at service startup under the exclusive database lease. Verify with focused Rust gateway tests.
- [x] In `web/tests` reproduce missing Settings controls, confirmation and stale handling. Add the separate form and API types under `web/src`. Check with `npm run build`, `npm test` and Chromium.
- [x] Exercise the compiled service in both demo modes using `scripts/smoke.py`. Cover changing settings through the embedded dashboard in an admin journey. Document the two windows, flag precedence, irreversibility and API. Review the integrated changes.

The restart test uses a disposable database with synthetic records. The idle worker must delete expired calls, retain the original recent charge and use the saved policy when a host flag is removed. Track the full workspace tests and all three CI packages on [PR #10](https://github.com/iam-dev/msb-server/pull/10). Live VM approval still requires host evidence.
