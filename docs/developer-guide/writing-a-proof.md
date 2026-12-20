# Writing a proof

All ten proofs in `proofs/src/proofs/mod.rs` have implementations.
Use the [milestone 0 plan](../superpowers/plans/2026-12-17-m0-technical-proofs.md)
for the intended checks and the registry for the current run requirements.

## Before you start

Read the plan's task for the proof, then the
[execution notes](../superpowers/plans/2026-12-17-m0-tasks-1-3-execution-notes.md). Where
they differ, the notes are what the code does. In particular, the plan's `nc -z` probe is
gone. Use `Probe` and `assert_denied`.

## Steps

1. Create `proofs/src/proofs/<name>.rs` with two functions: `expected`, which returns the
   inventory, and `run`, which returns a `ProofReport`.
2. Register the module in `proofs/src/proofs/mod.rs`. In `registry()` supply
   the ID, title, mandatory flag, image family, run specifications and both
   function pointers. Register any paths in `declared_paths` as well.
3. Write the inventory first. One `Expected` per check, with its id, its path and its
   kind.
4. In `run`, declare every path, then record every check on the inventory.
5. Add unit tests for any decision logic that does not need a sandbox.
6. Test the registry and campaign reader with `cargo test --locked -p msb-proofs`. Run the proof on each platform in its run specifications and review the resulting JSON.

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

This example assumes the probe produced `ok`, `detail` and `dns_result`.
It records the missing control so this incomplete run cannot pass.

```rust
pub async fn run(cx: &ProofCx) -> ProofReport {
    let mut report = ProofReport::new("P0-1", "A sandbox can reach exactly one host port", &cx.meta);
    let mut scope = report.on(None);
    scope.require("allowed-port", "the sandbox reaches the allowed port", ok, &detail);
    scope.skip("other-port-denied", "another host port is denied", "control unavailable");
    scope.observe("dns-visible", "what the sandbox resolves", dns_result);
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
report.declare_path("default-level", PathRole::Primary);
report.declare_path("debug-level", PathRole::Fallback);
let mut scope = report.on(Some("default-level"));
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
let allowed = Probe::host_listener(port, "the gateway port");
let other = Probe::host_listener(other_port, "another host port");
assert_denied(&mut scope, "other-port-denied", "another host port is denied", &subject, &control, &other).await;
assert_allowed(&mut scope, "allowed-port", "the allowed port is reachable", &subject, &allowed).await;
```

`assert_denied` needs a control sandbox whose policy allows the target. It probes the
control, the subject, then the control again, and records `Pass`, `Fail` or `Skipped`.

Choose the probe kind by what answers at the target:

| Target | Constructor |
|---|---|
| A harness listener on the host | `Probe::host_listener(port, label)` |
| A fixture host over HTTPS | `Probe::https(host, label)` |
| A non-HTTP target that answers the first payload | `Probe::raw_tcp(host, port, label)` |
| A TLS listener on 443 with interception disabled | `Probe::tls_tcp(host, label)` |
| A DNS-over-TCP resolver | `Probe::dns_tcp(host, port, label)` |

## Things already known to need care

- P1-7 uses the Node image preparation check in `host.rs`. Keep BusyBox
  assumptions in the Alpine checks.
- P0-4 sets the multi-tenant profile on a sandbox builder for its observation.
  Keep the proof home's isolation checks in place.
- P0-1 and P0-3 have no fallback paths. A token alone cannot establish
  shared-server gateway identity.
- Fixture hosts must not answer `GET /` with 403.

## Related

- [Architecture](architecture.md)
- [Security](security.md)
- [Testing](testing.md)
