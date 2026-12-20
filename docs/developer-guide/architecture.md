# Architecture

## Control service

The dashboard in `web/` and the `msbctl` client in `cli/` share the
[control API](../api.md). Both use the service for lifecycle decisions
and guest I/O. The simulator and SDK share the `msb-runtime` interface.

| Path | Responsibility |
|---|---|
| `server/src/main.rs` | Local and server startup, admin bootstrap, backup and restore |
| `server/src/lib.rs`, `auth.rs`, `accounts.rs` | Router composition, request authentication and account management |
| `server/src/store.rs`, `audit.rs`, `server/migrations/` | SQLite state, migrations, session generations and audit events |
| `server/src/control/` | Protected routes, resources, admission, lifecycle, reconciliation, guest access, metrics and gateway |
| `server/runtime/src/` | Runtime interface and validation, `sdk.rs` for microsandbox and `fake.rs` for explicit demo mode |
| `web/src/`, `server/build.rs`, `server/src/web.rs` | React pages and components, Vite asset snapshot and same-origin serving |

The SDK adapter is the default. In this development build, managed server
launches, managed restarts, secrets and gateway launches require live
proof approval. See [Running the control service](../user-guide/server.md)
for the demo flow and [Security](security.md) for review boundaries.

## Proof harness

```
msb-proofs (main.rs)
  ├─ preflight ───────────── host.rs        is there KVM and a pinned runtime?
  ├─ run / all
  │    ├─ fixtures.rs        load and validate the fixture hosts
  │    ├─ host.rs            make a run context, resolve the image digest
  │    ├─ proofs/mod.rs      the manifest: which proofs, where, with what fixtures
  │    ├─ host.rs            run one proof under a deadline, then clean up
  │    │    └─ a proof ───── probe.rs, guest.rs, listener.rs
  │    └─ harness.rs         record checks, decide the verdict, render the report
  ├─ report ──────────────── report.rs      validate campaign and write RESULTS.md
  ├─ cleanup ─────────────── host.rs
  ├─ receiver ────────────── listener.rs
  └─ host-net up / down ──── host_net.rs
```

The harness links the microsandbox library directly. P0-10 additionally launches the pinned `msb` CLI with an isolated home to test discovery and management across processes.

## Module map

| File | What it holds |
|---|---|
| `main.rs` | The command line, dispatch, exit codes, the hidden `smoke` command |
| `harness.rs` | `Check`, `Kind`, `Outcome`, paths, the expected-check inventory, the verdict rule, Markdown rendering |
| `host.rs` | Preflight, the pinned runtime, `local_ctx`, `ProofCx`, image resolution, time limits, `run_proof`, cleanup |
| `guest.rs` | What runs inside a sandbox: probe scripts, `classify_probe`, `verify_tools`, HTTP helpers |
| `probe.rs` | `Probe`, `assert_denied`, `assert_allowed`, policy builders, control sandboxes, `probe-selftest` |
| `listener.rs` | Host-side listeners, the secret receiver, the client for a remote receiver |
| `host_net.rs` | The stand-in metadata service and its state file |
| `fixtures.rs` | The fixtures file, its validation |
| `proofs/mod.rs` | Registry for all ten proof implementations, required platforms, fixture modes and path declarations |
| `report.rs` | Load JSON files, check completeness against the registry and render the campaign matrix |

## The manifest

`proofs::registry()` is the single list of what a complete campaign is. Each `ProofDef`
has an id, a title, whether it is mandatory, an image family, its runs, a function that
returns the expected checks, and the proof's entry point.

A `RunSpec` names an operating system, whether the run counts for approval, and what
fixtures it needs: controlled, any declared, or none. A run whose fixture need is not met
is reported as skipped, with its inventory listed as not evaluated.

All ten proofs have a Linux approval run. P0-10 adds an Apple Silicon
approval run. P0-1 on Apple Silicon is supplementary. The campaign reader
recomputes verdicts against the inventories and validates path names and
roles against `declared_paths`. See [Reports](../user-guide/reports.md)
for input layout, output and exit conditions.

## How one proof runs

`host::run_proof` does the following.

1. It spawns the proof as a task and waits at most `PROOF_DEADLINE`, 30 minutes.
2. A panic becomes a skipped Required check named `panicked`. An expired deadline becomes
   one named `deadline`. Either way the report lists the proof's inventory as not
   evaluated, so the verdict is `Inconclusive` and never a pass.
3. Unless `--keep` was given, it removes everything the run created, whatever happened.

Inside, a proof opens a `Scope`, declares its paths, and records checks through it. At the
end, `ProofReport::verdict` compares the recorded checks with the inventory and applies
the rule described in [Reports](../user-guide/reports.md).

## Time limits

| Constant | Value | Used for |
|---|---|---|
| `PULL_LIMIT` | 600 s | Image pull and sandbox create |
| `LIFECYCLE_LIMIT` | 120 s | Stop, kill, remove, list |
| `GUEST_LIMIT` | 30 s | A command inside a sandbox |
| `PROBE_LIMIT` | 5 s | A host-side connection attempt |
| `PROBE_HELPER_LIMIT` | 10 s | One probe script inside a sandbox |
| `PROOF_DEADLINE` | 30 min | A whole proof |

Sandbox create uses the pull limit because each proof home has its own image cache, so a
create can include a pull.

## Isolation of proof state

A proof run must not see or change the operator's own sandboxes, secrets or keyring.

- Every sandbox, volume and secret lives under `proof_homes_root()`:
  `$XDG_STATE_HOME/msb-proofs`, or `~/.local/state/msb-proofs`.
- `host::local_ctx` builds the microsandbox context for a proof home and then checks what
  the library actually resolved. The home and data paths must be inside the proof home,
  the secret store must be the file store, and the profile must be single-tenant. If
  managed configuration or an environment variable overrode any of these, it returns an
  error instead of a context.
- The runtime binary and firmware are resolved once and pinned for the process, so
  preflight and the proofs use the same ones.
- Sandbox names have the form `proof-p<n>-<digits>-<8 hex>-<role>`. `cleanup` acts only on
  names that parse as that form, and only inside the proof homes.
- The `<8 hex>` part is the run id. `new_run_dir` reserves it atomically with a file in
  `run-ids/` under the proof homes root, which every run on the host shares. It also
  refuses an id that an existing proof home carries or whose report directory exists, and
  creates the run's directory exclusively. `write_report` creates files and never replaces
  one.
- Cleanup returns `Cleaned`, with what it removed and which homes it kept. A home is kept
  when it holds foreign entries, and a kept home still holds the run's own state.
- `run_proof` returns the report together with a `CleanupStatus`. `Failed` and `Incomplete`
  (a kept home) never change the verdict; `main.rs` turns both into exit code `4`.

## Probes

Guest probes use BusyBox tools. The expected reply depends on the destination.

| Kind | What it sends | Connected means |
|---|---|---|
| `Marker` | A raw HTTP request over `nc` to a harness listener on the host | Status 200 with the body exactly `marker:<port>` |
| `Https` | An HTTPS request with `wget` to a fixture host | Any HTTP status other than 403 |
| `IdentityGateway` | A request to the P0-3 test gateway | HTTP 401 with the test gateway's marker |
| `RawTcp` | Sends initial bytes over `nc` | At least one byte came back |
| `TlsTcp` | Sends a TLS ClientHello without an HTTP request | A complete ServerHello with TLS interception disabled |
| `DnsTcp` | Sends a length-prefixed DNS query over TCP | A valid DNS reply with the matching transaction ID |

`guest::classify_probe` turns the script's exit code and output into one of three results.

- Connected: bytes arrived from the real peer.
- Not connected: there is positive evidence of a denial. For `Marker`, that is no bytes at
  all, or a 403 with exactly the four headers the microsandbox gateway sends. For
  `RawTcp`, no bytes and a failing `nc`.
- Could not evaluate: anything else. A truncated or foreign body, an unexpected status, a
  missing tool, a name that did not resolve, or options the tool rejected.

The third result exists because of how microsandbox 0.8.5 handles domain rules. When a
policy has any domain rule, the gateway completes the guest's TCP handshake before it
knows the hostname and decides afterwards. A probe that only checks whether a connection
opened would report success for a connection the policy denies.

`Marker` uses raw HTTP over `nc` so that the whole response is visible. BusyBox `wget`
prints only the status line of an error response, which is why an `Https` 403 cannot be
classified.

## Deciding a denial

`probe::decide_denied` takes three results: the control probe before, the subject probe,
and the control probe after.

1. If the subject connected, the check fails. The controls are not consulted.
2. If either control probe could not be evaluated, the check is skipped.
3. If the subject probe could not be evaluated, the check is skipped.
4. If either control probe did not connect, the check is skipped: the target may be down.
5. Otherwise the subject was denied while the target was reachable, and the check passes.

A skipped common Required check prevents a passing verdict. For path-specific checks, see [Reports](../user-guide/reports.md).

## The receiver

`listener.rs` holds the secret receiver. It stores a digest of the value it expects and
compares incoming values in constant time. Its check endpoint returns
`{"matched":true|false}` only. Admin endpoints return 404 without the token. The `Debug`
output of a recorded request redacts the `Authorization` header.

`RemoteReceiver` is the client for a receiver an operator runs elsewhere. It accepts only
`https` addresses unless the address is loopback.

## `host-net`

`host_net.rs` gives a host without a cloud metadata service something that answers at
`169.254.169.254:80`.

`up` checks first and refuses on any evidence that the address is already in use. It then
adds the address to `lo`, starts a listener and writes a state file atomically. It reports
success only when that listener is still running and `GET /` on the address returns
`STAND_IN_BODY`. The state
names the address and the listener's process id and start time. `down` reads the state and
undoes only what it records. It identifies the listener by both process id and start time,
so a recycled process id is not killed.

If `up` fails after adding the address, it tries to remove it. The state file is deleted
only once the address is confirmed gone. If removal fails, the record stays so `down` can
still undo it, and the error reports both failures.

## Related

- [Security](security.md)
- [Writing a proof](writing-a-proof.md)
- [Concepts](../user-guide/concepts.md)
