# Developer guide

This guide is for contributors who change the proof harness or write the remaining
proofs. The harness decides whether the msb-server design can be built as specified, so
the main rule is that it must never report a guarantee as proved when it was not.

## Start here

1. Build and run the unit tests: [Local development](local-development.md).
2. Read how a run is put together: [Architecture](architecture.md).
3. Read the rules every change must keep: [Security](security.md).
4. Run `cargo test --locked` before you open a pull request: [Testing](testing.md).

## Pages

| Page | What it covers |
|---|---|
| [Local development](local-development.md) | Prerequisites, commands, the workspace layout, working without KVM |
| [Architecture](architecture.md) | The module map, how a proof runs, probes, isolation of proof state |
| [Security](security.md) | The invariants, where each is enforced, a review checklist |
| [Testing](testing.md) | Unit tests, what CI runs, the checks that need a KVM host |
| [Writing a proof](writing-a-proof.md) | Replacing a stub: inventory, paths, checks, probes |

## Ground rules

- The [design](../superpowers/specs/2026-12-17-msb-server-design.md) is the authority. The
  [milestone 0 plan](../superpowers/plans/2026-12-17-m0-technical-proofs.md) argues from
  it, and the
  [execution notes](../superpowers/plans/2026-12-17-m0-tasks-1-3-execution-notes.md) amend
  the plan where the code differs.
- Do not raise the microsandbox pin in `proofs/Cargo.toml` as a routine update. Raising it
  means running milestone 0 again.
- Never run `host-net up`, `host-net down` or `cleanup` on a machine you care about to
  test a change. Use a disposable host.

## Related

- [User guide](../user-guide/README.md)
- [Architecture](architecture.md)
- [Security](security.md)
