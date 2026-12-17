# msb-server documentation

msb-server is a planned control server and dashboard for
[microsandbox](https://github.com/superradcompany/microsandbox). What exists today is
`msb-proofs`, the program that tests the microsandbox behaviour the design depends on.
These docs explain how to run it and how to work on it.

> [!NOTE]
> The server, the gateway, the CLI and the dashboard are not built yet, so there is no
> guide for them. The [design](superpowers/specs/2026-12-17-msb-server-design.md) describes
> what they will do.

## Pick your guide

| Guide | For | Start with |
|---|---|---|
| [User guide](user-guide/README.md) | Anyone running the proofs on a KVM host and reading the results | [Getting started](user-guide/getting-started.md) |
| [Developer guide](developer-guide/README.md) | Contributors who change the harness or write the remaining proofs | [Local development](developer-guide/local-development.md) |

## Quick links

- Check a host and run the proofs: [Getting started](user-guide/getting-started.md)
- Proof, check, path and verdict explained: [Concepts](user-guide/concepts.md)
- Every subcommand, flag and exit code: [Commands](user-guide/commands.md)
- Something not working: [Troubleshooting](user-guide/troubleshooting.md)
- How the harness is put together: [Architecture](developer-guide/architecture.md)
- Rules every change must keep: [Security](developer-guide/security.md)

## Project documents

| Document | What it is |
|---|---|
| [Design](superpowers/specs/2026-12-17-msb-server-design.md) | The specification, revision 2.2 |
| [Roadmap](superpowers/plans/2026-12-17-msb-server-roadmap.md) | The ten milestones and their gates |
| [Milestone 0 plan](superpowers/plans/2026-12-17-m0-technical-proofs.md) | The fourteen tasks of the technical proofs |
| [Execution notes, tasks 1 to 3](superpowers/plans/2026-12-17-m0-tasks-1-3-execution-notes.md) | What was built, where it differs from the plan, and what has not run |
