# msb-server

A self-hosted control server and dashboard for
[microsandbox](https://github.com/superradcompany/microsandbox), modelled on NVIDIA
OpenShell's gateway and the community OpenShell WebUI.

## Development build

The workspace contains the Rust control service, embedded React dashboard,
`msbctl` client and `msb-proofs` harness. The simulator lets you exercise the
control plane without KVM. Production use requires [live proof acceptance](docs/superpowers/plans/2026-12-17-msb-server-roadmap.md).
Real managed server starts, gateway and secret launches remain gated.

```sh
(cd web && npm ci && npm run build)
cargo run --locked -p msb-server -- local --demo --no-open
```

[Dashboard, CLI and operations](docs/user-guide/server.md) · [API](docs/api.md) ·
[Design](docs/superpowers/specs/2026-12-17-msb-server-design.md) ·
[Integration plan](docs/superpowers/plans/2026-12-20-integration.md)

## Proof harness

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

Public fixtures can help diagnose a host. Approval requires controlled fixtures,
complete observations and owner review. An inconclusive run exits with code 3.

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

The workspace includes `proofs/`, `server/`, `server/runtime/` and `cli/`. See the
[developer guide](docs/developer-guide/README.md) for the module map, the rules a proof
must follow and what CI runs.

## Docs

| Guide | For |
|---|---|
| [User guide](docs/user-guide/README.md) | Running `msb-proofs` on a KVM host and reading its reports |
| [Developer guide](docs/developer-guide/README.md) | Working on the proof harness |
| [Design](docs/superpowers/specs/2026-12-17-msb-server-design.md) | What msb-server is meant to be, and why |
| [Roadmap](docs/superpowers/plans/2026-12-17-msb-server-roadmap.md) | The ten milestones and what gates each one |
