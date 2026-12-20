# Launch cancellation implementation plan

**Goal** — Implement [managed launch cancellation](../specs/2026-12-20-launch-cancellation.md) in the Rust service, React dashboard and CLI.

- [ ] In `server/tests/control.rs` pause a fake create, check the inventory attempt ID, reject a stale ID and confirm that a valid cancellation completes before releasing the pause. Assert the CPU reservation persists through Stopping, no activation occurs, and cleanup retains only disk after confirmation. Exercise authorization, audit, external workloads and late or failed runtime calls. Run `cargo test --locked -p msb-server --test control cancel` before and after changing `server/src/control/{mod,lifecycle}.rs`. Use the existing activation transaction and cleanup paths.
- [ ] In `web/tests` write Chromium tests for managed Starting, stale cancellation and hidden actions. In `web/src/pages/sandboxes.tsx` and `web/src/lib/api.ts` send the viewed attempt and refresh detail, overview and list on settlement. Test with `npm run build` and `npx playwright test --workers=1` in `web`.
- [ ] In `cli/tests` check a loopback request for the exact ID, attempt and verb, including failure handling. Implement the subcommand in `cli/src/main.rs`. Run `cargo test --locked -p msbctl`.
- [ ] Review each change, combine the worktrees, document API and operator behavior, and verify in the integrated workspace with Rust, Chromium, compiled journeys and package smoke checks. Keep deployment gated on live host proofs.

- [ ] In `server/tests/control.rs` insert repeated maximum prompt and output observations. Reproduce the failing list and detail requests. Replace the overflow-prone sums in `server/src/control/lifecycle.rs` with bounded counters and recheck both endpoints using `cargo test --locked -p msb-server --test control sandbox_usage`.
