# Developer guide

Use this guide to work on the control service, runtime adapters, CLI,
dashboard or proof harness. The product and the proof harness share the
microsandbox version pin. The harness independently checks which guarantees
hold on live hosts.

## Start here

1. Build and run the unit tests: [Local development](local-development.md).
2. Follow the service and proof harness in [Architecture](architecture.md).
3. Read the rules every change must keep: [Security](security.md).
4. Run `cargo test --locked` before you open a pull request: [Testing](testing.md).

## Pages

| Page | What it covers |
|---|---|
| [Local development](local-development.md) | Prerequisites, commands, the workspace layout, working without KVM |
| [Architecture](architecture.md) | The module map, how a proof runs, probes, isolation of proof state |
| [Security](security.md) | The invariants, where each is enforced, a review checklist |
| [Testing](testing.md) | Unit tests, what CI runs, the checks that need a KVM host |
| [Live acceptance](live-acceptance.md) | Linux/KVM runner, Apple Silicon P0-10, evidence assembly and review |
| [Writing a proof](writing-a-proof.md) | Registering a proof, defining expected checks and selecting probes |

## Ground rules

- The [design](../superpowers/specs/2026-12-17-msb-server-design.md) is the authority. The
  [milestone 0 plan](../superpowers/plans/2026-12-17-m0-technical-proofs.md) argues from
  it, and the
  [execution notes](../superpowers/plans/2026-12-17-m0-tasks-1-3-execution-notes.md) amend
  the plan where the code differs.
- Do not raise the microsandbox pin in `proofs/Cargo.toml` or `server/runtime/Cargo.toml`
  as a routine update. Raising it means running milestone 0 again.
- Never run `host-net up`, `host-net down` or `cleanup` on a machine you care about to
  test a change. Use a disposable host.

## Related

- [Integration design](../superpowers/specs/2026-12-20-integration-design.md)
- [Control API](../api.md)
- [User guide](../user-guide/README.md)
- [Architecture](architecture.md)
- [Security](security.md)
