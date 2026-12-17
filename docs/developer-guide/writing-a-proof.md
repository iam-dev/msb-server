# Writing a proof

The ten entries in `proofs/src/proofs/mod.rs` are stubs. Tasks 4 to 13 of the
[milestone 0 plan](../superpowers/plans/2026-12-17-m0-technical-proofs.md) replace them
one by one. This page describes the shape every proof has. The plan has each proof's
exact checks.

## Before you start

Read the plan's task for the proof, then the
[execution notes](../superpowers/plans/2026-12-17-m0-tasks-1-3-execution-notes.md). Where
they differ, the notes are what the code does. In particular, the plan's `nc -z` probe is
gone. Use `Probe` and `assert_denied`.

## Steps

1. Create `proofs/src/proofs/<name>.rs` with two functions: `expected`, which returns the
   inventory, and `run`, which returns a `ProofReport`.
2. In `registry()`, point the proof's `expected` and `run` at them, replacing
   `no_expected` and `stub!`.
3. Write the inventory first. One `Expected` per check, with its id, its path and its
   kind.
4. In `run`, declare every path, then record every check on the inventory.
5. Add unit tests for any decision logic that does not need a sandbox.
6. Run the proof on a KVM host and attach the report to the pull request.

## The inventory

```rust
pub fn expected(_fx: &Fixtures) -> Vec<Expected> {
    vec![
        Expected { id: "allowed-port", path: None, kind: Kind::Required },
        Expected { id: "other-port-denied", path: None, kind: Kind::Required },
        Expected { id: "dns-visible", path: None, kind: Kind::Observation },
    ]
}
```

The inventory takes the fixtures because some checks exist only when a fixture is
supplied. A check that is on the inventory and not recorded makes the verdict
`Inconclusive`. So does a recorded Required check that is not on the inventory.

## Recording checks

```rust
pub async fn run(cx: &ProofCx) -> ProofReport {
    let mut report = ProofReport::new("P0-1", "A sandbox can reach exactly one host port", &cx.meta);
    let mut scope = report.on(None);
    scope.require("allowed-port", "the sandbox reaches the allowed port", ok, detail);
    scope.observe("dns-visible", "what the sandbox resolves", detail);
    report
}
```

| Method | Records |
|---|---|
| `require(id, claim, ok, detail)` | A Required check, `Pass` or `Fail` |
| `skip(id, claim, why)` | A Required check as `Skipped` |
| `skip_kind(kind, id, claim, why)` | A check of another kind as `Skipped` |
| `known_limit(id, claim, holds, detail)` | A KnownLimit check |
| `observe(id, what, detail)` | An Observation |

When a step cannot be carried out, record `skip` for each check that depended on it. Do
not return early and leave them unrecorded.

## Paths

If the guarantee can hold in more than one way, declare the paths before you record
anything on them:

```rust
report.declare_path("per-sandbox-port", PathRole::Primary);
report.declare_path("shared-port-with-token", PathRole::Fallback);
let mut scope = report.on(Some("per-sandbox-port"));
```

The inventory entries for those checks carry the same path name. A check on a path that
was never declared makes the verdict `Inconclusive`.

## Sandboxes

Get names from `cx.name(proof, role)` so that cleanup recognises them. Create sandboxes
with `probe::sandbox_with` and a policy from `probe::policy_allowing`, or with
`probe::control_sandbox` for a control. All of them are created inside the proof home that
`host::local_ctx` checked.

## Network checks

```rust
let target = Probe::host_listener(port, "the gateway port");
assert_denied(&mut scope, "other-port-denied", "another host port is denied", &subject, &control, &target).await;
assert_allowed(&mut scope, "allowed-port", "the allowed port is reachable", &subject, &target).await;
```

`assert_denied` needs a control sandbox whose policy allows the target. It probes the
control, the subject, then the control again, and records `Pass`, `Fail` or `Skipped`.

Choose the probe kind by what answers at the target:

| Target | Constructor |
|---|---|
| A harness listener on the host | `Probe::host_listener(port, label)` |
| A fixture host over HTTPS | `Probe::https(host, label)` |
| Anything else that sends bytes on connect | `Probe::raw_tcp(host, port, label)` |

## Things already known to need care

- P1-7 runs in a node image that has no BusyBox `wget` or `nc`. It needs its own tools.
- The multi-tenant step of P0-4 cannot use `local_ctx`, which insists on single-tenant. It
  needs its own context constructor.
- Fixture hosts must not answer `GET /` with 403.

## Related

- [Architecture](architecture.md)
- [Security](security.md)
- [Testing](testing.md)
