# Image cache implementation plan

Follow the [image cache specification](../specs/2026-12-20-image-cache.md).

- [ ] In `server/tests/control.rs` or its test modules reproduce false success and unsafe error mapping. Update `server/src/control/guest.rs` to audit dispatch and result, test write failures and re-run the protected digest and alias cases with `cargo test --locked -p msb-server --test control image`.
- [ ] Cover the list, pull, remove and prune CLI requests and failures in `cli/tests`. Implement the commands in `cli/src/main.rs`. Run `cargo test --locked -p msbctl`.
- [ ] Reproduce stale and pending image operations in `web/tests`. Update `web/src/pages/images.tsx` with accessible feedback, confirmation and safe retry. Verify with a production build and Chromium.
- [ ] Add a compiled-service image administration journey and extend `scripts/smoke.py` in both modes. Update the operator, API and testing guides. Review the integrated changes and track full workspace, browser and package verification on [PR #10](https://github.com/iam-dev/msb-server/pull/10).
