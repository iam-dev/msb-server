# Concurrent settings implementation plan

Follow the [concurrent administrator edits specification](../specs/2026-12-20-settings-concurrency.md).

- [x] Reproduce stale capacity saves in `server/tests/retention.rs`. Extend the transactional version check in `server/src/control/resources.rs`. Check malformed versions, legacy requests, mixed retention writes and unchanged audit history with `cargo test --locked -p msb-server --test retention`.
- [x] In `web/tests/retention.spec.ts`, reproduce a stale capacity response followed by a failed refresh. Update `web/src/pages/settings.tsx` and the existing retention component to share conflict handling where useful. Check retries, fresh drafts and unversioned compatibility with the production build and Chromium.
- [x] Add `web/journeys/settings.spec.ts` with two independent admin sign-ins. Run against the old embedded binary, then repeat against the integrated binary. Describe the request contract and user recovery in the API, testing and operator guides.
- [x] Review the integrated changes. Confirm that a failed refresh cannot expose stale settings after navigation or a retry while offline.

The old build accepted the stale update with HTTP 200. The new journey verifies HTTP 409 for both conflicts and checks that a subsequent save preserves the other administrator’s changes. A separate local check ran 20 batches of eight simultaneous writes against a disposable service. Each batch produced one successful update and one audit event.

Track the workspace, Chromium journeys and platform package checks on [PR #10](https://github.com/iam-dev/msb-server/pull/10). Live VM validation remains separate.
