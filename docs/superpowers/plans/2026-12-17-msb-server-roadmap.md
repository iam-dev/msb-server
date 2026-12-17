# msb-server build roadmap

**Spec:** `docs/superpowers/specs/2026-12-17-msb-server-design.md`
(revision 2.2; sections 12, 13 and 14 win over earlier text).

This is the map of the ten milestones. Each milestone gets its own
task-level plan in this folder, written when the milestone before it is
done, because the results of milestone 0 can change milestones 2 to 5.
Milestone 0's plan exists now: `2026-12-17-m0-technical-proofs.md`.

**Pinned dependency:** microsandbox 0.8.5, commit
`06b3695d2b63ca9d2cf3b1a0379f7264a6c100ac`. Raising the pin reruns
milestone 0.

**Gate:** milestone 1 may run alongside milestone 0. Milestone 2 may
scaffold alongside it (the fake runtime, image types, the contract test
suite), but the `runtime` trait is not finalized until proofs P0-6,
P0-10 and P1-8 have results. Milestones 3 to 9 do not start until
milestone 0's decision record is signed off by the owner. If P0-1 or P0-3 fails, milestone 4 does not start in server
mode without an explicit architectural decision (spec 12.A).

```
0 proofs (creates the workspace) ─────────► gates 3..9
1 skeleton ──► 2 runtime ──► 3 lifecycle ──┬─► 4 gateway ──────┐
                                           ├─► 5 secrets ──────┤
                                           └─► 6a terminal,    │
                                               files, CLI base ┤
                                    4,5,6a ──► 6b CLI coverage ┤
                                                               └► 7 dashboard ─► 8 ship ─► 9 linking (optional)
```

Milestones 4, 5 and 6a are independent of each other and may run in
parallel once 3 is done.

## Milestone 0: technical proofs

- **Depends on:** nothing.
- **Owns:** creating the git repository and the Cargo workspace.
- **Delivers:** a `msb-proofs` program that runs ten proofs against real
  microVMs and prints a pass/fail matrix; a decision record.
- **Acceptance:** every expected check has a recorded outcome on
  Linux/KVM, with none missing or skipped among mandatory checks; P0-10
  also on Apple Silicon; every proof's verdict is `Pass` or
  `FallbackVerified`, or the decision record carries an owner decision
  for it.
- **Automated tests:** the harness's own unit tests; the proofs
  themselves, which become the end-to-end regression set in milestone 8.
- **Demo:** on a KVM host, as an unprivileged account, with a filled-in
  `proofs/fixtures.toml`: `msb-proofs all --fixtures proofs/fixtures.toml`
  then `msb-proofs report --run <id>`, ending in the matrix.

## Milestone 1: skeleton

- **Depends on:** nothing (may run alongside 0).
- **Delivers:** the `server` crate added to the existing workspace; `store` with migrations; `serve` and
  `local` modes; accounts, groups, Argon2id, cookie sessions with CSRF,
  API tokens, `init-admin`; loopback token for local mode; `audit` with
  redaction and fail-closed writes, plus the fallback log of 12.C.
- **Acceptance:** an admin can be created on the host, sign in, create a
  user and a group, issue and revoke an API token; every one of those is
  in the audit log; a forced audit write failure refuses an ordinary
  action and does not refuse a revocation; `serve` refuses a
  non-loopback bind without the flag; `local` binds only 127.0.0.1; a
  local and a server instance on one machine use separate databases and
  a session or API token from one is refused by the other (spec 13.7);
  every session and token carries the credential generation and is
  refused after it changes (spec 13.5).
- **Automated tests:** unit tests for `authz` and `audit`; API tests for
  every route in both modes, including that server-only routes do not
  exist in local mode.
- **Demo:** sign in with `curl`, create a user, read the audit log.

## Milestone 2: runtime adapter, images, local discovery

- **Depends on:** 1 to scaffold; P0-6, P0-10 and P1-8 results to
  finalize the trait.
- **Delivers:** the `runtime` trait and its two implementations
  (microsandbox, fake); image list, pull, remove, prune; in local mode,
  discovery of existing sandboxes shown as "external".
- **Acceptance:** local mode lists sandboxes created with plain `msb`
  and can stop, start and delete them without changing their saved
  configuration; images show reference, digest, size, architecture and
  what uses them; within the `server` crate, no module other than
  `runtime` imports microsandbox (checked in CI; the `msb-proofs` crate
  is exempt).
- **Automated tests:** the same contract test suite run against the fake
  and, on a KVM host, against the real runtime.
- **Demo:** `msb run alpine` in one terminal, then see and stop it
  through the API.

## Milestone 3: templates, policies, admission, lifecycle, reconciliation

- **Depends on:** 2; P0-2, P0-4, P0-6.
- **Delivers:** versioned templates and policies; the policy compiler
  with mandatory rules first; the pure gate; the lifecycle state machine
  with transactional reservation, launch intent, recheck, conservative
  recovery and quarantine (spec 6.4, 6.5, 12.C).
- **Acceptance:** two simultaneous starts against one remaining slot
  yield exactly one sandbox; a stopped sandbox restarted after its
  policy was tightened cannot reach what it could before; killing the
  server mid-launch leaves no unmanaged running VM after restart; any
  unrecognized sandbox in the service account's catalog is quarantined;
  starts are refused while inventory is untrusted; a reservation is held
  until the runtime confirms the VM is gone; the sequence "launch
  begins, mandatory rules change, launch finishes" never activates a
  sandbox that is incompatible with the published rules (spec 14.1); every launch records
  the fields listed at the end of spec 6.4.
- **Automated tests:** unit tests for the gate (each refusal reason),
  the compiler (precedence in every ordering), the state machine (every
  transition and every interrupted transition); deterministic
  concurrency tests for the last slot and for the policy-generation
  race; the
  P0-2, P0-4 and P0-6 proofs kept as end-to-end tests.
- **Demo:** start a sandbox from a template with `curl`, tighten the
  policy, restart, show the destination is now refused.

## Milestone 4: gateway, identity, accounting, revocation, OpenCode

- **Depends on:** 3; P0-1, P0-3, P1-7. Blocked in server mode if P0-1
  or P0-3 failed, until the owner decides (12.A).
- **Delivers:** providers and models; a gateway listener per sandbox;
  per-start session tokens; live grant checks; reservation-based token
  accounting; stream cancellation on revocation; provider activation
  blocked while a running sandbox could reach its hosts (12.B); the
  built-in OpenCode template on a strict allow-list.
- **Acceptance:** OpenCode in a sandbox completes a streamed,
  tool-using turn through the gateway; sandbox B cannot use sandbox A's
  port or token; disabling the user cuts a stream in progress and stops
  the sandbox; limits are hard: no sequence of requests, including
  simultaneous ones against the last allowance and interrupted streams,
  ends above the limit (spec 13.3); after a server restart, surviving
  gateway sandboxes are stopped with their workspace intact and need a
  fresh start (spec 13.2); a gateway port is never given to another
  sandbox until its previous owner is confirmed stopped, and an
  uncertain stop or a server crash keeps the port reserved (spec 14.3);
  hard limits are offered only for models that passed the conformance
  probe, and refused for others (spec 14.2); no gateway response, error
  or log line ever contains a provider key, including when a provider
  echoes it (spec 14.4); a provider cannot be activated while any
  sandbox, including one still starting, could reach its hosts, and
  sandboxes that could not are left running (spec 14.1); the provider key appears nowhere in the guest,
  API responses, logs or audit.
- **Automated tests:** unit tests for checks and accounting, including
  interrupted streams; API tests against a fake provider; P0-1, P0-3
  and P1-7 as end-to-end tests; a mid-stream revocation test.
- **Demo:** open OpenCode, ask it something, revoke the session
  mid-answer.

## Milestone 5: secrets

- **Depends on:** 3; P0-5.
- **Delivers:** encrypted, versioned, write-only secrets under a master
  key from a file; binding to templates; removal from microsandbox's
  store on stop; "restart out-of-date".
- **Acceptance:** the guest sees only a placeholder; a receiver the test
  controls confirms, server-side, that it got the real value, and
  returns only "matched"; the real value is sent only to an allowed host
  and only in the `authorization` header; stored values are removed
  after a crash or interrupted launch as well as a normal stop; the
  secret form states that destinations are trusted (spec 13.4); a
  template whose policy does not allow a secret's hosts is rejected;
  after unbind and stop, the value is absent from microsandbox's store;
  no API route returns a value.
- **Automated tests:** unit tests for encryption and versioning; API
  tests for write-only behaviour; P0-5 as an end-to-end test.
- **Demo:** bind a token, call a receiver you control from the guest;
  the guest shows the placeholder and the receiver's own log shows
  "credential matched". No echo service: an echo would hand the value
  back to the guest.

## Milestone 6: terminal, files, CLI

Two parts. **6a** depends on 3 and P1-8: terminal, files, and `msbctl`
for sign-in, instances and everything milestones 1 to 3 offer. **6b**
depends on 4, 5 and 6a: `msbctl` coverage of gateway and secret
operations.

- **Delivers:** terminal over WebSocket with resize; file browse,
  upload, download, edit, delete (while stopped only if P0-10 showed it
  is possible, spec 13.6); folder mounts in local mode; `msbctl`.
- **Acceptance:** a terminal session survives a resize, and a 30-minute
  idle in a dedicated integration test (P1-8 covers only 120 seconds);
  `msbctl` keeps each instance's credentials separately, with file mode
  0600, and never sends one instance's token to another; an admin entering another user's sandbox is audited
  and visible to the owner; a user cannot open another user's terminal
  or files; `msbctl` performs every user and admin operation the API
  offers, against a local and a server instance.
- **Automated tests:** API tests for authorization on every terminal
  and file route; CLI tests against the fake runtime; P1-8 end to end.
- **Demo:** `msbctl sandbox start`, `msbctl term`, `msbctl cp`.

## Milestone 7: dashboard and instance switching

- **Depends on:** 3, 4, 5, 6.
- **Delivers:** the shadcn dashboard of spec 6.10 embedded in the
  binary: Overview, Sandboxes, Images, Models, Gateway, Templates,
  Policies, Secrets, Users, Audit, Settings; the instance switcher.
- **Acceptance:** Overview shows actual use and reserved capacity as
  separate figures (12.E); a regular user sees no other user's sandbox
  details, refusals or image associations anywhere; switching instance
  never shows one instance's data under another's name and each has its
  own sign-in; switching clears cached data, closes open WebSockets and
  discards responses to requests still in flight for the previous
  instance; the policy editor round-trips with the raw text view;
  local mode hides the multi-user pages.
- **Automated tests:** component tests for the policy editor and forms;
  browser tests for sign-in, start, terminal, and for what a regular
  user can and cannot see; an accessibility check on each page.
- **Demo:** the whole flow in a browser, in both modes.

## Milestone 8: deployment, recovery, integration tests, documentation

- **Depends on:** 7.
- **Delivers:** release builds for Linux x86_64/arm64 and macOS arm64; a
  systemd unit and install guide (service account, encrypted volume, TLS
  proxy, master key); backup and restore commands; the end-to-end suite
  wired to run on a KVM host; admin and user guides.
- **Acceptance:** a fresh host goes from nothing to a working OpenCode
  session by following the guide only; a restore from backup invalidates
  every browser session, API token and gateway session, including a
  token that was valid in the backup but revoked afterwards (spec 13.5),
  and quarantines what it cannot match; every anti-goal in
  spec section 2 has a named passing test.
- **Automated tests:** the full end-to-end suite; a backup-restore test.
- **Demo:** install on a clean VM, back up, wipe, restore.

## Milestone 9 (optional): instance linking

- **Depends on:** 8.
- **Delivers:** spec 6.11: a local instance linked to a server, with
  server approval and the server's gateway, token-only identity.
- **Acceptance:** a local sandbox gets no access to the organization's
  gateway, keys or quota without server approval (the server cannot
  stop the person using some other LLM from their own machine); usage is
  metered on the server; the server shows it as
  "remote-local" with the limits of this mode stated.
- **Automated tests:** API tests with two instances; revocation test.
- **Demo:** approve, use, revoke, from two machines.
