# msb-server

A self-hosted control server and dashboard for
[microsandbox](https://github.com/superradcompany/microsandbox), modelled on NVIDIA
OpenShell's gateway and the community OpenShell WebUI.

> [!IMPORTANT]
> The server does not exist yet. This repository holds the design, the build roadmap and
> the first part of milestone 0: `msb-proofs`, a program that tests the microsandbox
> behaviour the design depends on. P0-1 is implemented and unit-tested; the other nine
> proofs are still stubs. No proof has a live verdict yet, so every run still ends
> `Inconclusive` until P0-1 runs on a KVM host with controlled fixtures.

> [!NOTE]
> msb-server is an independent project. It is not affiliated with or supported by the
> microsandbox authors or by NVIDIA.

**[Status](#status) · [Quickstart](#quickstart) · [Docs](docs/README.md) · [Design](docs/superpowers/specs/2026-12-17-msb-server-design.md) · [Roadmap](docs/superpowers/plans/2026-12-17-msb-server-roadmap.md) · [Development](#development)**

## What it will be

microsandbox runs untrusted workloads in local microVMs and has no daemon: whoever runs
`msb` or the SDK on a machine decides the sandbox's network policy and secrets. There is
no central control point and no dashboard.

msb-server is planned as one program that starts and manages the sandboxes on the machine
it runs on, with a web dashboard. It has two modes:

- Server mode, on a shared Linux host. The server is the only way to get a sandbox. Admins
  manage users, configuration, secrets, an LLM gateway and network policy. An OpenCode
  sandbox with LLM access starts only when the server agrees.
- Local mode, on one person's machine and bound to loopback, for seeing and managing that
  machine's sandboxes from the same dashboard.

The [design](docs/superpowers/specs/2026-12-17-msb-server-design.md) has the details,
including the trust model and what is out of scope for the first version.

## Status

The build has ten milestones, listed in the
[roadmap](docs/superpowers/plans/2026-12-17-msb-server-roadmap.md). Milestone 0 comes
first because the rest of the design is conditional on its results.

| Part | State |
|---|---|
| Design, revision 2.2 | Approved for build planning |
| Milestone 0, tasks 1 to 4: workspace, harness, host checks, fixtures, listeners, probes, P0-1 | Built and unit-tested (164 tests). Nothing that needs a microVM has run yet: P0-1 has no live verdict |
| Milestone 0, tasks 5 to 14: the other nine proofs, the report command, the decision record | Not started |
| Milestones 1 to 9: the server, gateway, secrets, CLI, dashboard | Not started. Milestones 3 to 9 wait for the owner's sign-off on the proof results |

The dependency is pinned to microsandbox `0.8.5`. Raising the pin means running
milestone 0 again.

## Quickstart

You need Rust (the version in `rust-toolchain.toml` is installed for you by `rustup`) and,
to do more than run the unit tests, a Linux host with `/dev/kvm` and the microsandbox
runtime at the pinned version.

```bash
git clone https://github.com/iam-dev/msb-server
cd msb-server
cargo test --locked          # the harness's unit tests; no VM needed
cargo run -p msb-proofs -- preflight
```

`preflight` prints what it found and exits `0` when the host can run microVMs, or `2` with
one `problem:` line per thing that is missing.

On a host that passes preflight:

```bash
cargo run -p msb-proofs -- all --public-fixtures
```

Today this exits `3` with every proof `Inconclusive`: nine proofs are stubs, and on Linux
P0-1's approval run needs controlled fixtures. A KVM host with `proofs/fixtures.toml` is
what lets P0-1 actually run its checks.

P0-1's `metadata-denied` check also needs a positive control: the metadata address must
answer with the dedicated stand-in's marker (`sudo msb-proofs host-net up` on a host with no
metadata service). On a host with an existing metadata service that does not answer the
marker, the check is skipped and P0-1 stays `Inconclusive`.
[Getting started](docs/user-guide/getting-started.md) covers the rest.

## Development

```bash
cargo build                  # debug build
cargo test --locked          # unit tests
cargo build --release --locked -p msb-proofs   # the binary you copy to a KVM host
```

The Cargo workspace has one member, `proofs/`. See the
[developer guide](docs/developer-guide/README.md) for the module map, the rules a proof
must follow and what CI runs.

## Docs

| Guide | For |
|---|---|
| [User guide](docs/user-guide/README.md) | Running `msb-proofs` on a KVM host and reading its reports |
| [Developer guide](docs/developer-guide/README.md) | Working on the harness and writing the remaining proofs |
| [Design](docs/superpowers/specs/2026-12-17-msb-server-design.md) | What msb-server is meant to be, and why |
| [Roadmap](docs/superpowers/plans/2026-12-17-msb-server-roadmap.md) | The ten milestones and what gates each one |
