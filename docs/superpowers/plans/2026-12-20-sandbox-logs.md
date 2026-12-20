# Sandbox logs implementation plan

**Goal** — Implement [sandbox logs and access visibility](../specs/2026-12-20-sandbox-logs.md) behind the existing authorization boundary. Start from PR #10 at `782b6a5`. Retain the live runtime gates.

- [ ] In `server/tests` reproduce missing per-sandbox refusal history and missing admin log read notices. Test owner, foreign user, admin, mixed records, tied timestamps, limited projection, retention, stopped and deleted workloads. Wire the route in `server/src/control/mod.rs`, the indexed query and log access recording in `control/guest.rs` and the index in `control/store.rs`. Run locked server tests.
- [ ] In `web/tests` reproduce missing refusal data, independent errors and pause/resume with Chromium. Add the separate panel under Logs in `web/src/pages/sandboxes.tsx`. Test with the production web build and a single browser worker.
- [ ] In `scripts/smoke.py` exercise the missing CLI command and owner-visible admin log access. Add `msbctl sandbox gateway-refusals ID` to `cli/src/main.rs`. Update `docs/api.md` and `docs/user-guide/server.md`. Run the demo smoke tests against compiled clients.
- [ ] Review the integrated changes. Verify formatting, both Rust configurations, web build, component tests, Chromium, offline Python tests and CI packages. Keep live hardware checks separate.
- [ ] Reproduce a reassigned username receiving another account's Overview history. Replace username filtering with indexed, ID-based audit reads in `control/lifecycle.rs`. Stop writing the duplicate cache, honor retention, test malformed requests in `control/gateway/tests.rs`, and verify refusal history before and after pruning.
