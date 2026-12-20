# Sandbox logs implementation plan

**Goal** — Implement [sandbox logs and access visibility](../specs/2026-12-20-sandbox-logs.md) behind the existing authorization boundary. Start from PR #10 at `782b6a5`. Retain the live runtime gates.

- [x] In `server/tests` reproduce missing per-sandbox refusal history and missing admin log read notices. Test owner, foreign user, admin, mixed records, tied timestamps, limited projection, retention, stopped and deleted workloads. Wire the route in `server/src/control/mod.rs`, the indexed query and log access recording in `control/guest.rs` and the index in `control/store.rs`. Run locked server tests.
- [x] Reproduce a reassigned username receiving another account's Overview history. Replace username filtering with indexed, ID-based audit reads in `control/lifecycle.rs`. Stop writing the duplicate cache, honor retention, test malformed requests in `control/gateway/tests.rs`, and verify refusal history before and after pruning.
- [x] In `web/tests` reproduce missing refusal data, independent errors and pause/resume with Chromium. Add the separate panel under Logs in `web/src/pages/sandboxes.tsx`. Test with the production web build and a single browser worker.
- [x] Add a fake stop pause. Reproduce the stale stop reply and false access notice after runtime read failure. Recheck authorization before committing the notice and returning output. Reload the persisted sandbox for the stop reply. All four focused server tests passed after these changes.
- [x] Exercise failed refreshes in Chromium. A paused panel must issue no retries after HTTP 503. All 20 browser scenarios, ten component tests and 15 offline Python tests passed.
- [x] Add the CLI command, cover foreign access and the owner notice in `scripts/smoke.py`, and update the API and user guides.
- [x] Review the integrated changes independently. Verify the fixes for both log access findings.

## Release verification

Track locked workspace tests, builds without the SDK, demo smoke results and package checks in [PR #10](https://github.com/iam-dev/msb-server/pull/10). Keep hardware approval in the separate [proof matrix](../../proofs/RESULTS.md).
