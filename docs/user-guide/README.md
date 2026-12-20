# User guide

Start with [Running the control service](server.md) for the dashboard,
`msbctl`, local and team modes, and backup and restore. The explicit
`--demo` runtime simulates guest operations without a VM.

## Live proof campaign

The separate `msb-proofs` program checks microsandbox behavior. Follow
[Getting started](getting-started.md) for host setup and the
[live acceptance guide](../developer-guide/live-acceptance.md) for the
Linux/KVM campaign and Apple Silicon P0-10 run. Then
[assemble the reports](reports.md) for review. The [results matrix](../proofs/RESULTS.md)
and [decision record](../proofs/DECISIONS.md) track live acceptance.

## All pages

| Page | What it covers |
|---|---|
| [Running the control service](server.md) | Dashboard, CLI, configuration and operations |
| [Control API](../api.md) | HTTP and WebSocket interface shared by both clients |
| [Getting started](getting-started.md) | Prerequisites, preflight, the first run, cleaning up |
| [Concepts](concepts.md) | The ten proofs, checks and their kinds, paths, verdicts |
| [Commands](commands.md) | `preflight`, `run`, `all`, `cleanup`, `report`, `receiver`, `host-net`, global flags, exit codes |
| [Fixtures](fixtures.md) | Controlled and public fixtures, the fixtures file, the secret receiver |
| [Reports](reports.md) | Where reports are written, what a verdict means, what `Inconclusive` tells you |
| [Troubleshooting](troubleshooting.md) | Common problems and how to fix them |

## Related

- [Developer guide](../developer-guide/README.md)
- [microsandbox documentation](https://docs.microsandbox.dev/getting-started/introduction)
