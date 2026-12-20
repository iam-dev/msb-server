# Reports

Where a run's results are written and how to read a verdict.

## Where they go

Each run gets a run id and writes its reports to `<out>/<run id>/`. `<out>` is `proofs/out`
unless you pass `--out`. The directory is git-ignored.

A run reserves its run id for the whole host, in `run-ids/` under the proof homes
directory, so two runs at the same time cannot share one even with different `--out`
directories. It also never reuses a run id whose directory already exists under `<out>`,
or that a proof home left on the host still carries. It creates its own directory and
never writes over a report that is already there.

The reservation is released when the run ends with nothing of its own left on the host.
After `--keep`, a crash or a cleanup problem it stays until `msb-proofs cleanup` has
removed the run's homes.

Every report records what it ran on: the operating system and architecture, the
microsandbox runtime it used, the image digest and the commit the binary was built from.
The commit is embedded at build time, so it stays correct when you copy the binary to
another machine.

The harness resolves each image tag when preparing the first runnable proof
in its family. Reports record the digest used for that family.

## How a verdict is reached

The rule is applied in this order. The first step that matches decides.

1. A check has an outcome its kind cannot have (for example a Required check that is only
   `Recorded`), a check or an inventory entry names a path that was never declared, or a
   Required check was recorded that the inventory does not list: `Inconclusive`.
2. A check on the inventory is missing from the report: `Inconclusive`.
3. A Required check that belongs to no path failed: `Fail`.
4. A Required check that belongs to no path did not pass, for example because it was
   skipped: `Inconclusive`.
5. The proof declares no paths: `Pass` if it has at least one Required check, otherwise
   `Inconclusive`.
6. The primary path is satisfied: `Pass`. If not, and a fallback path is satisfied:
   `FallbackVerified`.
7. Every declared path failed: `Fail`. Otherwise: `Inconclusive`.

After step 2, only Required checks are consulted. KnownLimit and Observation checks
appear in the report and do not change the verdict, as long as they are well formed.

A report names a selected path only next to `Pass` or `FallbackVerified`. The verdict and
the selected path are decided together, so an `Inconclusive` or `Fail` report never shows
one.

## Reading `Inconclusive`

`Inconclusive` means the run did not establish the guarantee and did not refute it. Common
causes:

- The host failed preflight, or image preparation failed. Check the report notes.
- A probe could not be evaluated, for example because a tool was missing in the image or a
  host answered in a way the harness could not classify.
- A control probe did not connect, so a denial could not be told from an outage.
- A fixture the proof needs was not supplied.

A failed Required check is always listed in the report under "Failed checks", even when
steps 1 or 2 make the verdict `Inconclusive`. Read that section before you conclude that
nothing went wrong.

## The results matrix

A complete campaign contains eleven approval reports. Use the ten JSON files
from one Linux `all` invocation and the Apple Silicon P0-10 JSON file. Keep the
originals. Copy the Mac file to `proofs/out/<linux-run-id>/mac/` on the machine
where you will assemble the results. The Mac run ID may differ. You can also
include the supplementary macOS P0-1 JSON from
`msb-proofs run P0-1 --public-fixtures --supplementary`.

From the repository root, replace the example ID with the eight lowercase
hexadecimal characters printed by the Linux run.

```bash
msb-proofs report --run c0ffee00 --fixtures proofs/fixtures.toml
```

The command reads JSON files in that run directory and one subdirectory
level below it. Use `--out` to change the parent of the run directory.
The command **replaces `docs/proofs/RESULTS.md` in the working directory**
even for incomplete evidence. It leaves the JSON and [decision record](../proofs/DECISIONS.md)
untouched.

Check **Completeness** for missing or duplicate reports, invalid JSON, fixture
mismatches, dirty commits, unexpected paths and inventory errors. Approval
reports from Linux and macOS must share the same full, clean Git commit.
The macOS report must identify Apple Silicon (`aarch64` or `arm64`).
Within each OS, reports must agree on run ID, SDK and runtime versions,
and digest per image family. Supplementary evidence appears separately.

Exit `0` requires a complete campaign and a `Pass` or `FallbackVerified` for
every mandatory approval entry. P1-7, P1-8 and P2-9 must have reports, but
their verdicts do not determine this exit code. Review those verdicts and
the selected fallback paths individually before making deployment decisions.
Exit `1` means completeness or mandatory verdicts fell short. Exit `2`
indicates a command error. Generating the matrix never authorizes launches.

## Related

- [Concepts](concepts.md)
- [Commands](commands.md)
- [Troubleshooting](troubleshooting.md)
