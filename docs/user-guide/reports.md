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

Sandboxes are created from an image digest, not a tag. The tag is resolved once at the
start of the run and the digest it resolved to is what the report names.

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

From step 2 on, only Required checks are consulted. KnownLimit and Observation checks
appear in the report and do not change the verdict, as long as they are well formed.

A report names a selected path only next to `Pass` or `FallbackVerified`. The verdict and
the selected path are decided together, so an `Inconclusive` or `Fail` report never shows
one.

## Reading `Inconclusive`

`Inconclusive` means the run did not establish the guarantee and did not refute it. Common
causes:

- The proof is still a stub and recorded no checks. Nine of the ten proofs are stubs; P0-1
  is implemented.
- A probe could not be evaluated, for example because a tool was missing in the image or a
  host answered in a way the harness could not classify.
- A control probe did not connect, so a denial could not be told from an outage.
- A fixture the proof needs was not supplied.

A failed Required check is always listed in the report under "Failed checks", even when
steps 1 or 2 make the verdict `Inconclusive`. Read that section before you conclude that
nothing went wrong.

## The results matrix

`msb-proofs report` will combine stored reports into one pass/fail matrix and check that a
campaign is complete. It is not implemented yet.

## Related

- [Concepts](concepts.md)
- [Commands](commands.md)
- [Troubleshooting](troubleshooting.md)
