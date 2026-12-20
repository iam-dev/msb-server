# msb-server Integration Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal** — Run the same sandbox operations from the embedded dashboard and CLI with server-side authorization and independently verifiable safety gates.

**Architecture** — One Rust service mounts the product routes behind authentication. SQLite owns durable decisions and the runtime adapter owns SDK calls. The browser and CLI consume the same versioned HTTP and WebSocket API.

**Tech stack** — Rust 1.97.0, axum 0.8, Tokio, SQLite, React, Vite, Tailwind, shadcn/ui, TanStack Query and Table, xterm.js.

**Spec** — [Integration design](../specs/2026-12-20-integration-design.md) and [revision 2.2](../specs/2026-12-17-msb-server-design.md), especially sections 12–14.

## Global constraints

- Pin microsandbox to `=0.8.5`. Any pin change requires a new M0 campaign.
- Server deployment requires Linux/KVM. Local deployment targets Linux/KVM and macOS on Apple Silicon. Keep instance credentials and state separate.
- Keep the real SDK as the normal adapter. Require explicit `--demo` for simulation. Fail closed on missing capabilities.
- Use `/api/v1` for control traffic. Keep the guest listener separate. Exclude credentials, terminal contents and request bodies from audit and logs.
- The [roadmap](2026-12-17-msb-server-roadmap.md) defines acceptance. Parallel software checks do not establish hardware guarantees or sign off the M0 decision record.

## Integration evidence

Tasks marked complete here describe software checks only. The [approval matrix](../../proofs/RESULTS.md) and [owner decisions](../../proofs/DECISIONS.md) track live acceptance separately.

- All ten proofs are registered. The offline suite checks report completeness, duplicate and reassigned paths, secret leak detection and evidence for delayed VM creation.
- [Control tests](../../../server/tests/control.rs) cover startup with a missing runtime ID, a late VM, conflicting provider publication, local external workloads and server quarantine. One provider test checks a committed reservation directly. Another pauses a simulated create while conflicting and compatible providers are published. Live concurrency still requires verification.
- [Gateway tests](../../../server/src/control/gateway/tests.rs) exercise a loopback HTTP provider and real listener pair. They check token isolation, model mapping, stream revocation and accounting. The production client requires HTTPS.
- [Auth tests](../../../server/tests/auth.rs) verify credential invalidation across restore. [Client smoke tests](../../../scripts/smoke.py) cover both modes, binary transfers, foreign WebSocket refusal and disabling a running workload.
- [Browser tests](../../../web/tests/dashboard.spec.ts) use API fixtures. [Embedded smoke](../../../web/smoke.mjs) uses the compiled server in demo mode. The production SDK contract and 30-minute real terminal test require virtualization. Use the [live acceptance guide](../../developer-guide/live-acceptance.md).

## Review focus

1. A late reply after an instance switch must never repopulate the new dashboard.
2. A process crash between launch and confirmation must preserve the slot and port.
3. Publishing a new provider while a launch is pending must preserve mandatory denials.
4. A provider key divided across streaming chunks must never reach the client.
5. Restoring a backup taken before revocation must leave the revoked token unusable.

---

## Work boundaries

Use the paths below to separate changes. Within each task write the named regression first, run the listed command to reproduce the failure, then repeat after implementation. Commit each passing unit independently. The integration owner resolves the workspace manifest and lockfile once all crates are present. Track hardware acceptance separately.

### 1. Establish evidence for the runtime contract

**Files** — `proofs/src/proofs/mod.rs`, the proof modules, `proofs/src/main.rs`, `docs/proofs/RESULTS.md` and `docs/proofs/DECISIONS.md`.

- [x] Keep P0-1, P0-3 and P0-4 in the registry. Follow the [M0 task plan](2026-12-17-m0-technical-proofs.md) for P0-2, P0-5, P0-6, P0-10, P1-7, P1-8 and P2-9, including the negative controls.
- [x] Exercise Task 14 completeness against missing, duplicate and mixed-revision reports. Run `cargo test --locked -p msb-proofs` and require zero failures. Commit proof implementations and reporting separately.
- [ ] On eligible hosts follow Task 14's campaign, cleanup and evidence review. Carry each adopted fallback into the relevant task. Require owner review of the matrix before accepting deployment. A missing platform report leaves this step open.

### 2. Mount authenticated routes and durable state

**Files** — `server/Cargo.toml`, `server/src/lib.rs`, `server/src/main.rs`, `server/tests/auth.rs`.

- [x] Test `mode_isolation` with two databases. Assert local account routes return 404, a server token fails locally, and missing CSRF or a foreign Origin rejects a cookie write. Test audit storage failure rolls back a grant but allows revocation and records a retry.
- [x] Implement `AppState::open(path, mode, authority)` and `app(state, protected_extra_routes: axum::Router<AppState>)`. Expose the identity and administration operations in the integration design, using Argon2id, expiring sessions and hashed bearer credentials. Add host-only `init-admin`, `serve` and `local` entry points.
- [x] Run `cargo test -p msb-server` with both modes. Verify a non-loopback local bind fails. Commit the storage and authentication boundary.

### 3. Connect the runtime and lifecycle

**Files** — `server/runtime/src/lib.rs`, `server/src/lib.rs`, `server/tests/control.rs`.

- [x] Pause `one_slot` during the first create and submit a competing start, expecting one successful launch. In `interrupted_launch` reopen the DB before the runtime reports a late creation and assert neither port nor capacity is reusable. Confirm stopped inventory releases CPU and retains disk.
- [x] Implement inventory, image operations and managed `create(&LaunchConfig)` and `start(id, Some(&config))` on both adapters. Preserve local external configuration via `start(id, None)`. Test unknown workloads are quarantined only in server mode.
- [x] Persist template and policy versions, grants, caps and launch intent before SDK work. Compile mandatory restrictions first. Recheck live grants before activation. Run reconciliation on startup and periodically, including idle and lifetime stops.
- [x] Run `cargo test -p msb-runtime -p msb-server`. Commit after the deterministic adapter tests pass.
- [ ] Repeat the runtime contract on KVM for live acceptance.

### 4. Enforce gateway and secret boundaries

**Files** — `server/src/control/gateway.rs`, `server/src/lib.rs`, `server/src/control/gateway/tests.rs`.

- [x] In `provider_publication_during_create_rechecks_the_network_generation`, pause a launch and try to enable a reachable provider. Confirm the refusal preserves the generation. Publish an unreachable provider and confirm the compatible launch records the new generation.
- [x] In `split_echo` feed the streaming decoder a synthetic provider key split at each byte offset. Assert that the completed frame is rejected with a safe error. Test concurrent quota exhaustion, absent usage, conformance drift and mid-stream revocation.
- [x] Wire model probes, encrypted write-only provider keys, port ownership and per-start tokens to the gateway. Use transactional reservation, bounded upstream requests, streaming usage and cancellation. Require the strict OpenCode template for the built-in flow.
- [x] Test that rotation leaves the running secret version intact and that normal stops and recovery clear simulated runtime bindings. Validate destinations against policy. Expose metadata only.
- [x] Run `cargo test -p msb-server` against fake upstreams. Commit gateway and secret operations separately.
- [ ] Require P0-1, P0-3, P0-5 and P1-7 evidence before claiming live coverage. Inspect received bytes, logs and errors for leaked credentials.

### 5. Exercise the same workload through both clients

**Files** — `server/src/lib.rs`, `cli/src/main.rs`, `web/src/main.tsx`, `web/package.json`, `web/vite.config.ts`.

- [x] Test foreign owner access to terminal, files and logs, including a direct WebSocket handshake. Expect refusal before SDK access. Test a binary upload round trip and a 132 × 43 terminal resize.
- [x] Implement the guest I/O contract, instance-scoped CLI credentials with mode 0600, lifecycle commands and administrative operations. Confirm an instance switch sends no existing bearer credential to a new origin.
- [x] Implement Overview, Sandboxes, Images and Models plus the role-appropriate management pages from section 6.10. Embed the compiled assets. Test policy editor round trips, write-only forms and user-scoped image associations.
- [x] In a browser test delay instance A's overview, switch to B, resolve A's response and assert only B's rows remain and A's terminal is closed. Cover sign-in, start, terminal, theme and accessibility in both modes.
- [x] Run `cargo test -p msbctl -p msb-server`. In `web/` run `npm ci`, `npm test`, `npm run build` and `npx playwright test --workers=1` with the test service. Commit each client after its checks pass.
- [ ] Verify the 30-minute idle terminal on a live host separately.

### 6. Verify restore and release

**Files** — `server/src/main.rs`, `server/tests/auth.rs`, `Cargo.toml`, `Cargo.lock`, `.github/workflows/ci.yml`, `README.md`.

- [x] Test `restore_after_revocation` by issuing credentials, taking a backup, revoking them and restoring. Assert all old sessions and tokens fail, the password can sign in afresh and unmatched inventory is quarantined.
- [x] Implement online SQLite backup and offline restore with credential generation advancement. Document service-account isolation, TLS proxy configuration, encrypted runtime storage, separate master key recovery and excluded sandbox disks.
- [x] Build web assets first, then run `cargo test --workspace --locked` locally and `cargo build --release --workspace --locked` in CI. Require zero failures and working embedded assets. Commit the release wiring.
- [ ] Verify Linux x86_64, Linux arm64 and macOS arm64 artifacts on target hosts. Record proof results and unresolved gates alongside the clean-install OpenCode and revocation tests. Keep optional remote-local linking separate from first-release instance switching.
