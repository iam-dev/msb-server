# Audit retention implementation plan

**Goal** — Implement [versioned retention settings](../specs/2026-12-20-audit-retention.md) with the existing Rust service, SQLite, React dashboard and CLI.

- [ ] In `server/tests/retention.rs` reproduce missing defaults, override handling, authorization, stale writes and pruning. Wire optional startup flags through `server/src/main.rs`, `lib.rs`, `control/resources.rs` and `store.rs`. Read and prune under one store transaction, covering separate windows, idle databases and pending debits. Verify with `cargo test --locked -p msb-server --test retention`.
- [ ] Test restart and long-window accounting in `server/src/control/gateway/tests.rs`. In `gateway/accounting.rs` remove the fixed 30-day deletion on admission. Recover interrupted calls only during initial control startup. Verify with focused Rust gateway tests.
- [ ] In `web/tests` reproduce missing Settings controls, confirmation and stale handling. Add the separate form and API types under `web/src`. Check with `npm run build`, `npm test` and Chromium.
- [ ] Exercise the compiled service in both demo modes using `scripts/smoke.py`. Cover changing settings through the embedded dashboard in an admin journey. Document the two windows, flag precedence, irreversibility and API. Review the integrated changes and verify release checks on PR #10.
