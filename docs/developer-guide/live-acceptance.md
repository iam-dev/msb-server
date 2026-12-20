# Live acceptance on Linux/KVM

The opt-in runner executes the real SDK contract, the 30-minute idle PTY check
and all ten Linux approval proofs. Collect the Apple Silicon P0-10 report
separately to complete the campaign. Allow at least 30 minutes for the PTY and
additional time for image pulls, fixture checks and the proofs.

## Prepare a disposable Linux host

1. Use a dedicated test host and an unprivileged account that can open
   `/dev/kvm` read-write. Install the pinned microsandbox runtime and CLI
   (0.8.5), the pinned Rust toolchain, Git and Python 3.11 or later. Give the
   host registry, npm and fixture access as described in [Getting started](../user-guide/getting-started.md).
2. Start from a clean Git checkout. Record its full commit and use the same
   revision on the Apple Silicon host. Use a clean test account without
   production workloads, keys, or managed runtime settings that would
   redirect the test catalogs.
3. Configure [controlled fixtures](../user-guide/fixtures.md) including the
   HTTPS receiver and its owner-only admin token file. Use the proof's synthetic
   values. Keep the token file outside the repository and keep authorization
   headers out of fixture and proxy logs. Keep credentials out of fixture URLs.
4. Arrange the P0-1 metadata stand-in with the host administrator following
   [the metadata fixture instructions](../user-guide/fixtures.md#metadata-and-p0-1).
   Use a host free of an existing metadata service. Arrange for the same
   administrator to remove the stand-in after the run, including failed runs.
   Run the acceptance script and the proof suite as the unprivileged account.

## Build and run

From the repository root, build both executables in a fresh target directory.
The second command prints the path of the SDK-enabled `contract` test
executable. Use that path for `contract_bin` below.

```bash
build_dir=$(mktemp -d /var/tmp/msb-live-build.XXXXXX)
cargo build --locked --release -p msb-proofs --target-dir "$build_dir"
cargo test --locked -p msb-runtime --features sdk --test contract \
  --target-dir "$build_dir" --no-run
```

```bash
proofs_bin="$build_dir/release/msb-proofs"
contract_bin='/absolute/path/printed/by/cargo/contract-<hash>'
fixtures="$PWD/proofs/fixtures.toml"
evidence_parent=$(mktemp -d /var/tmp/msb-live.XXXXXX)
live="$evidence_parent/linux"
python3 scripts/live_acceptance.py --run-live \
  --proofs-bin "$proofs_bin" --contract-bin "$contract_bin" \
  --fixtures "$fixtures" --out "$live"
```

`--out` takes a new directory under an existing parent. Use a fresh path for
any retry to preserve the original evidence. The runner requires `msb-proofs
preflight` to confirm usable KVM and runtime 0.8.5 before any guest work.
It runs each ignored test by its exact name and checks that one test passed.
The terminal session must survive resize and a real-time 30-minute idle.
The proof step uses one `all --fixtures` invocation so every Linux report
belongs to the same run.

| Result | Meaning |
| --- | --- |
| Exit `0` | Both SDK tests passed, `all` returned `0`, all ten Linux reports match the checkout and pin, and the scoped cleanup check succeeded. |
| Exit `1` | A live check or evidence check fell short. Use `summary.json` for the step and exit status, then inspect the available reports. |
| Exit `2` | The invocation or local setup was refused. |
| Exit `130` | The operator interrupted the run. Review cleanup before retrying. |

`$live/summary.json` records the Linux run ID when available, the checkout
commit, host architecture and kernel, test durations and step results.
`$live/reports/<linux-run-id>/` holds the harness JSON, including any
nonpassing proof reports. Child stdout and stderr are excluded from the
runner's evidence summary. Keep the bundle private until you review the report
contents. A preflight failure can be diagnosed on the host by running
`"$proofs_bin" preflight` directly.

## Clean up the Linux host

The runner invokes scoped proof cleanup after the campaign, then requires a
second invocation to report `nothing to remove`. The proof homes are under
`$live/proof-state/msb-proofs`. If cleanup is incomplete or the runner was
interrupted, wait for the test process to exit and use the same scoped path.

```bash
XDG_STATE_HOME="$live/proof-state" TMPDIR="$live/sdk-tmp" "$proofs_bin" cleanup
XDG_STATE_HOME="$live/proof-state" TMPDIR="$live/sdk-tmp" "$proofs_bin" cleanup
```

The SDK tests use separate temporary catalogs under `$live/sdk-tmp` and
normally stop and delete their test sandbox. After a test failure or
interruption, inspect any retained SDK catalog using the installed
microsandbox tools pointed at that catalog. Confirm that its
`runtime-contract` sandbox has stopped and clean it up before retiring the
catalog. Preserve any state that the harness reports it could not clean up
until the host administrator confirms recovery.

Have the administrator tear down the metadata stand-in using `host-net down`
through the same privileged procedure used for setup. Verify that the
stand-in address and listener are gone and that the proof receiver has no
remaining test state. Record any residue before reusing the machine.

## Collect the Apple Silicon report

On an Apple Silicon test host, build `msb-proofs` in a fresh target directory
from the same clean Git revision. Use the unprivileged test account and verify
that preflight reports `macos`, VM support and runtime 0.8.5. Run the approval
variant of P0-10 after preflight succeeds.

```bash
mac_build=$(mktemp -d /var/tmp/msb-live-build.XXXXXX)
cargo build --locked --release -p msb-proofs --target-dir "$mac_build"
mac_proofs="$mac_build/release/msb-proofs"
mac_evidence=$(mktemp -d /var/tmp/msb-live-mac.XXXXXX)
XDG_STATE_HOME="$mac_evidence/state" "$mac_proofs" preflight
```

```bash
XDG_STATE_HOME="$mac_evidence/state" "$mac_proofs" run P0-10 \
  --out "$mac_evidence/reports"
```

Run `XDG_STATE_HOME="$mac_evidence/state" "$mac_proofs" cleanup` even if the
proof fails, and repeat to confirm `nothing to remove`. Preserve
`P0-10-macos-aarch64.json` and the Mac preflight and cleanup outcomes. The Mac
run ID may differ from the Linux ID.

## Assemble and review the evidence

On the Linux host or a review machine with the controlled fixtures file,
copy the Apple Silicon JSON into the Linux run's `mac/` subdirectory. Keep
both original report sets. Use the eight-character Linux ID from
`summary.json` and the path to the Mac report in the commands below.
Generate the matrix under a fresh directory, since `msb-proofs report`
writes `docs/proofs/RESULTS.md` relative to its working directory.

```bash
linux_run_id='<Linux ID from summary.json>'
mac_report='/absolute/path/to/P0-10-macos-aarch64.json'
mkdir "$live/reports/$linux_run_id/mac"
cp "$mac_report" "$live/reports/$linux_run_id/mac/"
matrix_dir=$(mktemp -d "$live/matrix.XXXXXX")
(cd "$matrix_dir" && "$proofs_bin" report --run "$linux_run_id" \
  --out "$live/reports" --fixtures "$fixtures")
```

Review `$matrix_dir/docs/proofs/RESULTS.md` using the [campaign report rules](../user-guide/reports.md).
Review fallback paths, failed or skipped Required checks, and Known Limits
with the owner. Record the dispositions in the [decision record](../proofs/DECISIONS.md)
and keep deployment gated on that review. The M8 clean-install OpenCode and
restore checks are tracked separately in the [roadmap](../superpowers/plans/2026-12-17-msb-server-roadmap.md#milestone-8-deployment-recovery-integration-tests-documentation).

## Test the runner offline

Run the Python tests against stand-ins for Git, the SDK test executable and
`msb-proofs`.

```bash
python3 -B -m unittest discover -s scripts -p 'test_live_acceptance.py'
```
