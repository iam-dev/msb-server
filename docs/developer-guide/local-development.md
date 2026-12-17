# Local development

How to build the harness, run its tests and work on it on a machine with or without KVM.

## Prerequisites

| Tool | Notes |
|---|---|
| `rustup` | `rust-toolchain.toml` pins Rust 1.97.0. `rustup` installs it on first use |
| `git` | `proofs/build.rs` embeds the current commit in the binary |
| A KVM host | Only for anything that starts a sandbox. Unit tests do not |

## Layout

```
Cargo.toml              workspace, one member
rust-toolchain.toml     pinned Rust version
proofs/
  Cargo.toml            package msb-proofs
  build.rs              embeds the commit
  fixtures.example.toml template for controlled fixtures
  fixtures.public.toml  public stand-ins
  src/                  the harness (see Architecture)
  out/                  reports, git-ignored
docs/                   these guides, the design and the plans
```

`proofs/fixtures.toml`, `proofs/out/` and `target/` are git-ignored.

## Commands

```bash
cargo build                                    # debug build
cargo test --locked                            # all unit tests
cargo test --locked classify                   # tests whose name matches
cargo run -p msb-proofs -- preflight           # host check
cargo run -p msb-proofs -- --help              # subcommands and flags
cargo build --release --locked -p msb-proofs   # binary for a KVM host
```

The build prints a future-incompatibility notice for `proc-macro-error2`. It comes from a
dependency and is not caused by this crate.

## Working without KVM

Most of the harness is plain logic and is tested without a VM: the verdict rule, report
rendering, probe classification, fixture validation, the receiver, name parsing and the
`host-net` decisions. On a machine with no `/dev/kvm`:

- `cargo test --locked` passes.
- `preflight` exits `2` and names the missing device.
- `all` exits `3` with every proof `Inconclusive`.

What cannot be checked there is listed in [Testing](testing.md). When you change
something that only shows on a KVM host, say so in the pull request, and do not describe
it as verified.

## Running on a KVM host

Build the release binary and copy it over, or build on the host. The commit is embedded at
build time, so reports name the right commit either way. Reports are written under the
directory you run from unless you pass `--out`.

## Common problems

| Problem | Cause |
|---|---|
| `cargo build` fails on a version of `microsandbox` other than 0.8.5 | The dependency is pinned with `=0.8.5`. Do not loosen it |
| A test that should fail on an unreadable directory passes | You are running as root, which can read anything. The existing tests use a path that is a plain file for this case |
| A unit test reads your own microsandbox configuration | One `local_ctx` test is not hermetic. It is on the list of deferred minor findings in the execution notes |

## Related

- [Architecture](architecture.md)
- [Testing](testing.md)
- [Getting started](../user-guide/getting-started.md)
