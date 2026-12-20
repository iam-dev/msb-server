# Team controls implementation plan

**Goal** — Finish [team administration and history](../specs/2026-12-20-team-controls.md) in the Rust service and embedded dashboard. Work from `6f918eb` in independent branches.

- [x] In `server/tests` first demonstrate that per-user and group overrides are missing. Add the team quota handlers under `server/src/control` and resolve capacity inside the existing reservation transaction. Cover multiple memberships, overrides, reset, owner isolation, role checks and host limits.
- [x] In `web/tests` exercise editing group and user limits, clearing overrides and local mode. Implement scoped forms on Users with clear inheritance guidance. Test and show last use and administrative revocation for API tokens.
- [x] Reproduce a missing retained audit event in `server/tests`. Implement bounded cursor search in `server/src/accounts.rs` and `store.rs`. Test tied timestamps, literal matching, expired cursors and admin isolation.
- [x] Exercise audit paging, search, reset and version references in Chromium. Move the Audit page to its own module. Keep query state isolated by instance.
- [x] Verify combined behavior against the compiled service. Run locked Rust workspace tests, web build, component and Chromium tests, demo smoke and offline Python checks. Review the diff independently, update API and operator guides, and verify PR CI. Keep live proof acceptance separate.
