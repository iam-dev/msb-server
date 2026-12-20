# Security

## Product boundaries

The service authenticates the dashboard and CLI on the same
[control API](../api.md). Review authorization in the server for every
resource, file request and terminal upgrade. Treat guest input and provider
responses as untrusted. Keep the SDK boundary in `server/runtime/`, provider
keys and secret values out of logs, and local instance credentials separate
from team credentials.

`--demo` exercises a simulator. It cannot establish real network isolation,
secret handling or crash recovery. The [campaign matrix](../proofs/RESULTS.md)
and [decision record](../proofs/DECISIONS.md) track evidence and live
deployment decisions. Keep unsupported operations gated.

## Invariants and where they live

| Invariant | Enforced in |
|---|---|
| A `Pass` requires the complete inventory, passing common Required checks and a satisfied primary path when paths exist | `harness.rs`, `ProofReport::verdict` |
| A check on an undeclared path, or a Required check missing from the inventory, makes the verdict `Inconclusive` | `harness.rs`, step 0 of `verdict` |
| A failed Required check is shown in the report whatever the verdict | `harness.rs`, `failed_required` and `render_markdown` |
| A complete matrix requires the registered platform reports, consistent metadata, declared paths and expected checks | `report.rs`, `completeness` |
| A probe is "connected" only on bytes from the real peer | `guest.rs`, `classify_probe` |
| A probe is "not connected" only on positive evidence. Anything ambiguous is "could not evaluate" | `guest.rs`, `classify_probe` |
| A subject that connected is a `Fail`, whatever the control probes did | `probe.rs`, `decide_denied` |
| A denial counts only when a control sandbox reached the same target before and after | `probe.rs`, `assert_denied` |
| A panic or an expired deadline in a proof gives `Inconclusive` | `host.rs`, `run_proof` |
| Proof state stays inside the proof homes, with a file secret store and the single-tenant profile | `host.rs`, `local_ctx` and `check_isolation` |
| Cleanup touches only `proof-*` names inside the proof homes, and fails if it cannot see a directory | `host.rs`, `cleanup_all` and `proof_homes_in` |
| A real secret is never sent to a public fixture | `fixtures.rs`: public mode has no receiver |
| The receiver never returns the secret, in a response, an error or a log line | `listener.rs` |
| A remote receiver off loopback is reached over `https` only | `listener.rs`, `RemoteReceiver` |
| `host-net down` removes only what `host-net up` recorded | `host_net.rs`, the state file |

## Rules from the design that the proofs must respect

These come from the design reviews and bind every proof written from here on.

- If P0-1 or P0-3 fails, gateway identity is not quietly downgraded. The shared-server
  gateway needs an explicit architectural decision before work on it continues.
- Never pass a real provider credential into a guest, and never echo one back to it.
- Mandatory security proofs do not rely on public test services.
- The proof suite runs under the privilege model intended for production wherever it can.
  That means an unprivileged account, with `sudo` only for `host-net`.

## Threat model of the harness itself

The harness runs on an operator's machine with that operator's rights. Its sandboxes run
images and commands the harness chose, so the guest is not hostile. The risks are
different ones:

- Reporting a guarantee that does not hold. The invariants above address this.
- Damaging the operator's own microsandbox state. Isolation of proof state addresses this.
- Leaving the host changed after a run. Cleanup and the `host-net` state file address this.
- Leaking a secret used as a test value. The receiver design addresses this.

## Review checklist

Before you approve a change, check that:

- No new code path turns an error, a timeout or an unreadable result into `Pass` or into
  "not connected".
- Every new Required check is in the proof's inventory, with the same id, path and kind.
- Every path a check names is declared.
- A new probe distinguishes a denial from a target that is down.
- Nothing prints, logs or stores a secret value. Check `Debug` implementations too.
- New host-side changes are recorded so they can be undone, and undoing them twice is safe.
- Anything that could not be run on a KVM host is listed as not run.

## Not yet verified

No guest-side behaviour has run on a KVM host. That includes the probe scripts under the
image's BusyBox, pulling by digest, the gateway reaching listeners on host loopback, and
`host-net up` and `down`. Until those have run, treat the probe classification as tested
against captured output only. The
[execution notes](../superpowers/plans/2026-12-17-m0-tasks-1-3-execution-notes.md) keep the
full list.

## Related

- [Architecture](architecture.md)
- [Testing](testing.md)
- [Design, section 3: trust model](../superpowers/specs/2026-12-17-msb-server-design.md)
