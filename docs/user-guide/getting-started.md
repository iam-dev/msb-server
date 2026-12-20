# Getting started

Use `msb-proofs` to collect evidence on real hardware. For the dashboard and CLI, see [Running the control service](server.md).

## Prerequisites

| You need | Why |
|---|---|
| Linux with `/dev/kvm`, and a user who can open it read-write | microsandbox runs each sandbox in a microVM |
| The microsandbox runtime and `msb` CLI, version `0.8.5` | The harness is built against exactly this version and refuses another |
| `rustup` | It installs the Rust version named in `rust-toolchain.toml` |
| Outbound HTTPS | The harness resolves `alpine:3.22` and `node:24-bookworm-slim`. P1-7 installs OpenCode via npm. Other proofs contact fixture hosts |

Install the runtime by following the
[microsandbox documentation](https://docs.microsandbox.dev/getting-started/introduction).

All ten proofs have a Linux approval run. P0-10 also needs an approval run on
macOS with Apple Silicon. P0-1 on macOS is supplementary.

Run the proofs as an ordinary user. Only `host-net up` and `host-net down` need `sudo`.

## Build

```bash
git clone https://github.com/iam-dev/msb-server
cd msb-server
cargo build --release --locked -p msb-proofs
export PATH="$PWD/target/release:$PATH"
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

For a diagnostic run on Linux, use public stand-ins. This can start real VMs.
P0-1 through P0-5 and P2-9 require controlled fixtures and will be skipped.

```bash
msb-proofs all --public-fixtures
```

For an approval campaign, build from the same clean Git commit on both
platforms. On Linux, configure [controlled fixtures](fixtures.md), including
the HTTPS receiver for P0-5, and prepare the metadata control described below.
Collect all Linux reports together. Running individual proofs creates
separate run IDs that cannot be combined into one Linux approval run.

```bash
cp proofs/fixtures.example.toml proofs/fixtures.toml
# Edit proofs/fixtures.toml to name your hosts and receiver.
msb-proofs all --fixtures proofs/fixtures.toml
```

For a single Linux diagnostic with those settings, use
`msb-proofs run P0-1 --fixtures proofs/fixtures.toml`.

On Apple Silicon, run the following for the macOS approval entry.

```bash
msb-proofs run P0-10
```

Each invocation prints its run ID and output directory, normally
`proofs/out/<run-id>/`. Follow [Reports](reports.md) to transfer the Mac
JSON file and generate the matrix using the Linux run ID. The
[decision record](../proofs/DECISIONS.md) tracks pending review.

### What P0-1 needs

- Linux with KVM and the microsandbox runtime at the pinned version.
- Controlled fixtures, because the manifest marks P0-1's approval run as needing them.
- A positive control for the metadata address. `metadata-denied` asks a control sandbox
  (whose policy allows `169.254.169.254:80`) to reach it before the subject is asked to
  fail. The harness accepts only the dedicated stand-in as that control: it answers exactly
  `marker:80`, which is what `sudo msb-proofs host-net up` serves on a host with no
  metadata service. A cloud metadata service, or any other answer, leaves the check
  `Skipped`.
- A host LAN address on which the harness can bind its test listener.

A skipped Required check makes the verdict `Inconclusive`, so a P0-1 report with a skipped
`metadata-denied` is not an approval even when every other check passed.

## Clean up

If you ran `sudo msb-proofs host-net up`, run `sudo msb-proofs host-net down`
even after a failed campaign. This removes the stand-in separately from guest cleanup.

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
