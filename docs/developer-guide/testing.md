# Testing

The workspace tests, dashboard checks and demo smoke tests run without
microVMs. Live SDK contracts and the proof campaign require separate runs.
Use the [live acceptance guide](live-acceptance.md) to collect the real SDK,
30-minute terminal and campaign evidence on eligible hosts.

## Commands

```bash
cargo test --locked --workspace     # workspace tests
cargo test --locked verdict         # tests whose name matches
cargo build --release --locked -p msb-proofs
```

Run `cargo test --locked` before you finish any change.

## Product tests

- `server/tests/` exercises authentication, authorization, control routes and
  host commands. `server/src/control/gateway/tests.rs` covers gateway behavior.
- `server/runtime/tests/contract.rs` checks the simulator and includes ignored
  live SDK tests. See [Local development](local-development.md) for those commands.
- `web/src/` contains component and client tests. `web/tests/` exercises
  the dashboard with Playwright. `web/smoke.mjs` and `scripts/smoke.py`
  exercise the embedded service with the demo runtime.

## Playwright user journeys

Run these commands from the repository root with Node.js 22.12 or newer
and the pinned Rust toolchain. Build the dashboard before compiling the
server so the binary contains the assets under test.

```bash
(cd web && npm ci && npx playwright install chromium && npm run build)
MSB_REQUIRE_DASHBOARD=1 cargo build --locked -p msb-server
cd web
npm run test:journeys
```

To select one journey, run for example
`npm run test:journeys -- admin.spec.ts --headed`. Set `CHROMIUM_PATH` to
use an installed browser or `MSB_SERVER_BIN` to use an absolute path to a
different build. Run `npm run test:journeys -- --repeat-each=2` to check
that each test starts from an empty instance.

| Test under `web/journeys/` | What the browser verifies |
| --- | --- |
| `local.spec.ts` | Local launch link, cookie isolation, policy and template creation, terminal and logs, file editing across a stop and restart, deletion and sign-out |
| `admin.spec.ts` | Admin and member sign-in in separate browser contexts, membership, retention confirmation and reload, capacity refusal, template grants, policy history, stopping another user's sandbox, account disablement and audit |
| `images.spec.ts` | Pulling two tags, cancelling and confirming removal, pruning twice, retaining a stopped sandbox’s image and matching the audit result to its request |
| `settings.spec.ts` | Two administrators editing capacity and retention concurrently, stale submissions, confirmation against the latest policy and a fresh save verified after reload |
| `gateway.spec.ts` | Write-only provider credentials, model limits, template selection, active sessions, revocation, stopping the sandbox and disabling the provider |

Each test starts its own loopback `msb-server --demo` process with a
temporary database and key. Playwright drives the embedded UI without API
mocks. The team fixture creates the initial administrator through the host
command. The tests never probe an upstream provider. Terminal and file
operations exercise the simulator. Keep traces and recordings private if
you enable them locally because they may include test credentials.

## Proof harness tests

Use `cargo test --locked -p msb-proofs` to run the harness tests separately.
These cover evidence handling without starting guest VMs.

| File | What its tests cover |
|---|---|
| `harness.rs` | The verdict rule step by step, inventory matching on id, path and kind, report rendering |
| `guest.rs` | `classify_probe` against captured BusyBox output for each probe kind, script building, refused inputs |
| `probe.rs` | `decide_denied` and `decide_allowed` over every combination of results, policy builders |
| `host.rs` | Preflight decisions, isolation checks, proof-name parsing, cleanup selection, deadline and panic handling |
| `listener.rs` | The receiver's endpoints, token handling, redaction |
| `host_net.rs` | The refuse decisions, state file parsing, rollback decisions |
| `fixtures.rs` | Loading and validating the fixtures file |
| `main.rs` | Command parsing, manifest selection and exit codes |
| `proofs/` | Proof inventories and interpretation of evidence |
| `report/tests.rs` | Missing and duplicate runs, incompatible metadata, path declarations and matrix acceptance |

When you add a classification rule, add a test with the real output of the tool, copied
from a run. Do not write the output from memory: BusyBox versions differ in what they
print.

## CI

`.github/workflows/ci.yml` runs on every pull request and on pushes to `main`.

| Job | Runs |
|---|---|
| `verify` | Dashboard tests and build, SDK import boundary, locked Rust workspace tests, embedded server and CLI build, demo smoke tests and Playwright |
| `build` | Release builds on Linux x86_64, Linux arm64 and macOS arm64. Each runner extracts its archive outside the checkout, starts `msb-proofs --help` and runs both demo modes with the packaged server and CLI before upload. The smoke test fetches the JavaScript and CSS referenced by the embedded dashboard and verifies their content types. |

A successful CI run covers the software checks. Live guest behavior still needs
the [hardware campaign](../user-guide/getting-started.md).

`.github/dependabot.yml` opens grouped patch updates for Cargo, GitHub Actions and the
Rust toolchain twice a month. It skips version updates of `microsandbox`.

## Checks that need a KVM host

These exist in the binary and have not been run anywhere yet. Run them on a disposable
Linux host, as an unprivileged user unless stated.

### `smoke`, then `cleanup` twice

```bash
msb-proofs smoke
msb-proofs cleanup
msb-proofs cleanup
```

`smoke` creates one sandbox, runs `echo ok`, prints what `verify_tools` found and leaves
the sandbox behind on purpose. The first `cleanup` must remove it. The second must print
`nothing to remove`. To check that cleanup leaves foreign sandboxes alone, create a
sandbox of your own that is not named `proof-*` before you start, and confirm it is still
there afterwards.

### `probe-selftest`

```bash
msb-proofs probe-selftest
```

It runs `assert_denied` five ways against one host listener and exits `0` only if each
case gives the stated outcome.

| Case | Setup | Expected |
|---|---|---|
| a | Subject denies the target, control allows it | Pass |
| b | Subject allows the target | Fail |
| e | Subject has only an unrelated domain rule on that port, control allows | Pass |
| c | Listener stopped, control allows by host group | Skipped |
| d | Listener stopped, control allows by a domain rule | Skipped |

Cases e and d cover the situation where the gateway accepts the handshake before it
decides.

### `host-net up` and `down`

```bash
sudo msb-proofs host-net up
sudo msb-proofs host-net down
sudo msb-proofs host-net down
```

Check that `up` refuses on a host that already has the address, that the second `down`
does nothing, and that a rollback failure keeps the state file. Use a machine you can
throw away.

### Recording the results

Record the host, pinned versions, commands and observed results. Keep the
[initial execution notes](../superpowers/plans/2026-12-17-m0-tasks-1-3-execution-notes.md)
as historical context. For a full campaign, collect the Linux reports and the
Apple Silicon P0-10 report, then [generate the matrix](../user-guide/reports.md).
Track owner review in the [decision record](../proofs/DECISIONS.md).

## Related

- [Local development](local-development.md)
- [Security](security.md)
- [Commands](../user-guide/commands.md)

## Release safety checks

Use these tests to review the server-mode failure cases in [the design](../superpowers/specs/2026-12-17-msb-server-design.md#2-goals-non-goals-anti-goals). The simulator can check decisions and bookkeeping. Network isolation, guest-visible data and durable credential removal still require live evidence.

| Risk | Repeatable software check | Required live evidence |
| --- | --- | --- |
| Credential exposure | `write_only_and_destination_validation`, `split_echo_is_blocked_at_each_transport_byte_offset`, `managed_bindings_cleanup_failure_retains_the_port_and_capacity_until_retry` | Verify authorization-only delivery, absence from the guest and host-store erasure after stop and crash. |
| A user widens egress or mounts a server folder | The team flow in `scripts/smoke.py` supplies an allow rule and default allow to an isolated template, checks effective rules and requests a host mount. | Try the denied destination after a policy change and restart. |
| Direct access to a gateway provider | `provider_during_start_checks_the_reserved_policy_before_publishing` | Verify mandatory denial at the guest network boundary. |
| Cross-sandbox gateway use | `gateway_only_forwards_the_owning_token_and_resolves_the_model_alias` | Test the listener from a second VM with both tokens. |
| Access after revocation | `revoking_a_live_gateway_stream_keeps_the_unreported_reservation_charged`, `disabling_provider_interrupts_a_probe_before_its_next_request`, team disable in `scripts/smoke.py` | Interrupt a tool-using OpenCode turn. Confirm the guest stops. |
| A workload escapes control | `unrecognized_running_inventory_is_quarantined_only_on_the_server`, `interrupted_launch_retains_reservations_until_the_late_vm_is_stopped` | Kill the service mid-launch and verify recovery against the live catalog. |
| A failed check permits a grant | `audit_failure_rolls_back_ordinary_changes_and_retries_revocation_event`, `audit_outage_allows_only_strict_resource_revocations`, `stale_conformance_never_selects_an_unusable_capped_model` | Repeat audit failure and recovery in the deployment. |

The opt-in runner has offline fixture tests. Run them with
`python3 -B -m unittest discover -s scripts -p 'test_*.py'`.
