# Playwright user journey plan

Follow the [journey specification](../specs/2026-12-20-playwright-journeys.md).

- [ ] Add isolated server fixtures and shared form helpers under `web/journeys`. Use a separate Playwright configuration, an npm script and CI after the embedded build.
- [ ] Cover the local developer loop in `local.spec.ts`, including session isolation, persistence after restart, and deletion.
- [ ] Cover administrator and member sessions, capacity, versioned policy changes and sandbox controls in `admin.spec.ts`.
- [ ] Cover provider, model and session management in `gateway.spec.ts`. Use a reserved example domain and no upstream requests.
- [ ] Run journeys against the final binary, review independently, repeat to check isolation, and document prerequisites and coverage. Verify existing unit, browser, offline, Rust and packaged checks.
