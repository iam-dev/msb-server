# msb-server documentation

Start with [the dashboard and CLI guide](user-guide/server.md) or
the [control API reference](api.md). The guides below also cover the
separate live proof campaign required before deploying workloads.

## Start here

- [Try the local demo](../README.md#try-the-dashboard-without-a-vm) with a
  simulated guest and an embedded dashboard.
- [Set up a team instance](user-guide/server.md#team-mode) to explore user
  access, quotas and audit history.
- [Run the five browser journeys](developer-guide/testing.md#playwright-user-journeys)
  against the compiled demo server.
- [Collect live acceptance evidence](developer-guide/live-acceptance.md)
  on Linux/KVM and Apple Silicon. Check the [results matrix](proofs/RESULTS.md)
  and [owner decisions](proofs/DECISIONS.md) before planning deployment.

## Pick your guide

| Guide | For | Start with |
|---|---|---|
| [User guide](user-guide/README.md) | Operators using the dashboard, CLI or proof harness | [Running the control service](user-guide/server.md) |
| [Developer guide](developer-guide/README.md) | Contributors to the service, dashboard, CLI and proof harness | [Local development](developer-guide/local-development.md) |

## Quick links

- [Check a proof host](user-guide/getting-started.md) and [configure fixtures](user-guide/fixtures.md)
- [Proof concepts](user-guide/concepts.md) and [commands](user-guide/commands.md)
- [Assemble and interpret campaign results](user-guide/reports.md)
- [Troubleshooting](user-guide/troubleshooting.md)
- [Architecture](developer-guide/architecture.md), [testing](developer-guide/testing.md) and [security](developer-guide/security.md)

## Project documents

| Document | What it is |
|---|---|
| [Design](superpowers/specs/2026-12-17-msb-server-design.md) | The specification, revision 2.2 |
| [Integration design](superpowers/specs/2026-12-20-integration-design.md) | Service boundaries and safety gates |
| [Campaign results](proofs/RESULTS.md) and [decision record](proofs/DECISIONS.md) | Evidence and outstanding decisions for live deployment |
| [Roadmap](superpowers/plans/2026-12-17-msb-server-roadmap.md) | The ten milestones and their gates |
| [Milestone 0 plan](superpowers/plans/2026-12-17-m0-technical-proofs.md) | The fourteen tasks of the technical proofs |
| [Execution notes, tasks 1 to 3](superpowers/plans/2026-12-17-m0-tasks-1-3-execution-notes.md) | What was built, where it differs from the plan, and what has not run |
