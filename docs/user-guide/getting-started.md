# Getting started

This page takes you from a fresh clone to a first run of `msb-proofs`.

## Prerequisites

| You need | Why |
|---|---|
| Linux with `/dev/kvm`, and a user who can open it read-write | microsandbox runs each sandbox in a microVM |
| The microsandbox runtime, version `0.8.5` | The harness is built against exactly this version and refuses another |
| `rustup` | It installs the Rust version named in `rust-toolchain.toml` |
| Outbound HTTPS | Sandboxes pull the `alpine:3.22` image, and some proofs contact the fixture hosts |

Install the runtime by following the
[microsandbox documentation](https://docs.microsandbox.dev/getting-started/introduction).

macOS on Apple Silicon is accepted by preflight. One proof, P0-10, has a run there. All
approval runs are on Linux.

Run the proofs as an ordinary user. Only `host-net up` and `host-net down` need `sudo`.

## Build

```bash
git clone https://github.com/iam-dev/msb-server
cd msb-server
cargo build --release --locked -p msb-proofs
```

The binary is `target/release/msb-proofs`. The examples below call it `msb-proofs`.

## Check the host

```bash
msb-proofs preflight
```

It prints the operating system, the architecture, whether the host can run VMs, and the
runtime it found. Each thing that is wrong gets a `problem:` line. The exit code is `0`
with no problems and `2` otherwise. [Troubleshooting](troubleshooting.md) lists the
problems and their fixes.

## Run the proofs

With public stand-in hosts, for a first look:

```bash
msb-proofs all --public-fixtures
```

With hosts you control, which is what an approval run needs:

```bash
cp proofs/fixtures.example.toml proofs/fixtures.toml
# edit proofs/fixtures.toml
msb-proofs all --fixtures proofs/fixtures.toml
```

To run one proof, give its id:

```bash
msb-proofs run P0-1
```

Reports go to `proofs/out/<run id>/`, relative to the directory you ran from. Change that
with `--out`.

> [!NOTE]
> P0-1 is implemented; the other nine proofs are still stubs. On Linux, P0-1's approval run
> needs controlled fixtures (`--fixtures proofs/fixtures.toml`): with public stand-ins or no
> fixtures it records its full inventory as skipped and the verdict is `Inconclusive`. P0-1
> has not yet been run on a KVM host with controlled fixtures, so it has no live verdict.

### What P0-1 needs

- Linux with KVM and the microsandbox runtime at the pinned version.
- Controlled fixtures, because the manifest marks P0-1's approval run as needing them.
- A positive control for the metadata address. `metadata-denied` asks a control sandbox
  (whose policy allows `169.254.169.254:80`) to reach it before the subject is asked to
  fail. The harness accepts only the dedicated stand-in as that control: it answers exactly
  `marker:80`, which is what `sudo msb-proofs host-net up` serves on a host with no
  metadata service. A cloud metadata service, or any other answer, leaves the check
  `Skipped`.
- A host service on the LAN address, and a LAN address the host owns.

A skipped Required check makes the verdict `Inconclusive`, so a P0-1 report with a skipped
`metadata-denied` is not an approval even when every other check passed.

## Clean up

Sandboxes and stored secrets are removed at the end of a run unless you pass `--keep`. To
remove what an interrupted run left behind:

```bash
msb-proofs cleanup
```

It removes only sandboxes whose names start with `proof-`, and only inside the harness's
own state directory. It prints one `removed` line per sandbox, or `nothing to remove`.

## Related

- [Concepts](concepts.md)
- [Commands](commands.md)
- [Fixtures](fixtures.md)
