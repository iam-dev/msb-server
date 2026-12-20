# Concepts

The words the harness uses, and what each one means when you read a report.

## Proof

A proof tests one piece of microsandbox behaviour that the msb-server design relies on.
There are ten. Each has an id, a title and an image family it runs in.

| Id | Title | Mandatory | Image |
|---|---|---|---|
| P0-1 | A sandbox can reach exactly one host port | yes | alpine |
| P0-2 | Restart with changed policy, secrets, environment and credentials | yes | alpine |
| P0-3 | Gateway identity isolation | yes | alpine |
| P0-4 | Mandatory rules win; what single-tenant gives up | yes | alpine |
| P0-5 | Secret binding, rotation and removal | yes | alpine |
| P0-6 | Crash and orphan recovery | yes | alpine |
| P0-10 | Local mode on Linux and Apple Silicon | yes | alpine |
| P1-7 | OpenCode against a gateway | no | node |
| P1-8 | Interactive terminal with resize | no | alpine |
| P2-9 | Denied-connection feed | no | alpine |

All ten run on Linux. P0-10 also runs on Apple Silicon for approval. The
additional P0-1 run on Apple Silicon is supplementary. A complete campaign
includes even the nonmandatory Linux reports. The mandatory verdicts
determine whether the complete matrix meets the P0 requirement. A failure
of P0-1 or P0-3 requires an explicit owner decision on shared gateway identity.

## Check

A proof is made of checks. A check has an id, a claim in words, an outcome and a detail
line with the evidence.

Checks come in three kinds:

| Kind | Meaning |
|---|---|
| Required | Must pass for the proof to pass |
| KnownLimit | Records a limit the design already accepts. It does not affect the verdict |
| Observation | Records what was seen. It does not affect the verdict |

A check ends in one of four outcomes: `Pass`, `Fail`, `Skipped` or `Recorded`.

## Expected-check inventory

Each proof declares in advance every check it should produce. The harness compares the
checks a run recorded against that list. A check that is missing, or a Required check
that is not on the list, makes the verdict `Inconclusive`. This stops a proof that
silently did less than it should from being read as a pass.

## Path

Some guarantees can be met in more than one way. A proof can then declare a primary path
and one or more fallback paths, and tag checks with the path they belong to. The verdict
says which path held.

## Verdict

One per proof:

| Verdict | Meaning |
|---|---|
| `Pass` | Every Required check passed, on the primary path if paths are declared |
| `FallbackVerified` | A fallback passed while the primary failed or could not be established |
| `Fail` | A common Required check failed, or every declared path failed |
| `Inconclusive` | The report is incomplete or malformed, or the evidence leaves the result undecided |

[Reports](reports.md) goes through the rule in order.

## Probe

Most network checks work by having a sandbox try to reach something. A probe counts as
connected only when the sandbox received bytes from the real peer. A completed TCP
handshake alone proves nothing, because the microsandbox gateway can complete the
handshake itself before it decides whether to allow the connection.

A probe has three possible results: connected, not connected, and could not evaluate.
Before a denial is recorded as a pass, a second sandbox that is allowed to reach the same
target probes it, once before and once after. If that control probe does not connect, the
check is `Skipped`, because a target that is simply down would otherwise look like a
working denial.

## Fixture

A fixture is a host outside the sandbox that a proof needs: a stand-in for an LLM
provider, a sibling host under the same domain, and a control host on a different domain.
See [Fixtures](fixtures.md).

## Related

- [Reports](reports.md)
- [Fixtures](fixtures.md)
- [Architecture](../developer-guide/architecture.md)
