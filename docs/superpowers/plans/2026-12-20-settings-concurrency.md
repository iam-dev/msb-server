# Concurrent settings implementation plan

Follow the [concurrent administrator edits specification](../specs/2026-12-20-settings-concurrency.md).

- [ ] Reproduce stale capacity saves in `server/tests/retention.rs`. Extend the transactional version check in `server/src/control/resources.rs`. Check malformed versions, legacy requests, mixed retention writes and unchanged audit history with `cargo test --locked -p msb-server --test retention`.
- [ ] In `web/tests/retention.spec.ts`, reproduce a stale capacity response followed by a failed refresh. Update `web/src/pages/settings.tsx` and the existing retention component to share conflict handling where useful. Check retries, fresh drafts and unversioned compatibility with the production build and Chromium.
- [ ] Add `web/journeys/settings.spec.ts` with two independent admin sign-ins. Run against the old embedded binary, then repeat against the integrated binary. Describe the request contract and user recovery in the API, testing and operator guides.
- [ ] Review the integrated changes, run the workspace, dashboard and package checks, and update [PR #10](https://github.com/iam-dev/msb-server/pull/10). Keep live gates closed.
