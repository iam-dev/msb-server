# Gateway usage implementation plan

**Goal** — Implement [gateway rate and model allowances](../specs/2026-12-20-gateway-usage.md) from PR #10 at `a6e204a`.

- [x] In `server/tests` seed calls across users, models and time windows. Demonstrate missing counters. Implement scoped rollups in `server/src/control/gateway.rs`, `gateway/accounting.rs` and `resources.rs`. Exercise pending calls, errors, expired usage, grants and admin scope with locked Rust tests.
- [x] In `web/tests` reproduce the missing counters in Chromium. Update the client types and `web/src/pages/resources.tsx` with labeled rate, requests, errors and rolling allowances. Cover caps, unknown metrics and regular user isolation. Build and test the dashboard.
- [x] Review the combined changes. Exercise compiled clients, document the API and user-facing behavior, and test the Rust counters, Chromium and offline scripts.

Track full workspace results and all three platform packages in [PR #10](https://github.com/iam-dev/msb-server/pull/10). Live VM approval requires separate host evidence.
