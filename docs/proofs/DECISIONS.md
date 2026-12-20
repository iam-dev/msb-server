# Milestone 0 decision record

The approval campaign is pending. Every decision below reflects missing VM evidence. Failed and skipped Required checks and Known Limits will come from the campaign reports. See the [results matrix](RESULTS.md) and [design spec](../superpowers/specs/2026-12-17-msb-server-design.md).

## P0-1 · A sandbox can reach exactly one host port

### Result

Linux/KVM is inconclusive pending the approval run. No check outcomes are available.

### What it means for the design

Sections 6.6, 6.7 and 12.A rely on an isolated host port for the gateway. Section 14.3 reserves that port until the sandbox is confirmed gone.

### Decision

Owner decision required.

### Changes to carry into later milestones

Milestones 3 and 4 need the verified host reachability and port lifetime behavior before selecting a gateway deployment design.

## P0-2 · Restart with changed policy, secrets, environment and credentials

### Result

Linux/KVM is inconclusive pending the approval run. No check outcomes are available.

### What it means for the design

Sections 6.4, 6.5, 6.8 and 13.2 depend on how persistence and replacement behave across launches.

### Decision

Owner decision required.

### Changes to carry into later milestones

Milestones 3 through 5 need the selected workspace persistence path and the evidence for policy, environment, secret and credential replacement.

## P0-3 · Gateway identity isolation

### Result

Linux/KVM is inconclusive pending the approval run. No check outcomes are available.

### What it means for the design

Sections 6.7, 12.A and 14.3 require isolation of gateway access between sandboxes and safe reassignment of a gateway port.

### Decision

Owner decision required.

### Changes to carry into later milestones

Milestone 4 needs an owner-approved gateway identity design based on the isolation and port-reuse results.

## P0-4 · Mandatory rule precedence and deployment profiles

### Result

Linux/KVM is inconclusive pending the approval run. No check outcomes are available.

### What it means for the design

Sections 6.6, 13.1 and 14.1 depend on mandatory rules taking precedence over tenant policy and on the capabilities of the deployment profile.

### Decision

Owner decision required.

### Changes to carry into later milestones

Milestone 3 needs the verified rule ordering and any restrictions on the policy editor or compiler.

## P0-5 · Secret binding, rotation and removal

### Result

Linux/KVM is inconclusive pending the approval run. No check outcomes are available.

### What it means for the design

Sections 6.8 and 13.4 require host-side secret storage and enforceable destination binding across lifecycle changes.

### Decision

Owner decision required.

### Changes to carry into later milestones

Milestone 5 needs the verified secret source, rotation and cleanup behavior, including the storage model for a stopped sandbox.

## P0-6 · Crash and orphan recovery

### Result

Linux/KVM is inconclusive pending the approval run. No check outcomes are available.

### What it means for the design

Sections 6.4 and 12.C require reliable discovery, quarantine and confirmation that a runtime has exited before releasing capacity.

### Decision

Owner decision required.

### Changes to carry into later milestones

Milestones 2 and 3 need the verified launch and reconciliation path, including how inventory trust and confirmed absence are represented.

## P0-10 · Local mode on Linux and Apple Silicon

### Result

Linux/KVM and macOS/Apple Silicon are inconclusive pending their approval runs. No check outcomes are available.

### What it means for the design

Sections 6.9, 6.11, 12.D, 13.6 and 13.7 require local discovery, management, mounts, terminal and file access, and credential isolation.

### Decision

Owner decision required.

### Changes to carry into later milestones

Milestones 2 and 6 need the discovery, terminal and mount behavior from both platforms. Section 13.6 depends on the `files-stopped` observation.

## P1-7 · OpenCode against a gateway

### Result

Linux/KVM is inconclusive pending the approval run. No check outcomes are available.

### What it means for the design

Sections 6.7, 13.3 and 14.2 depend on OpenCode accepting the gateway's chat completions format, streamed tool output and a length-limited response. Provider enforcement has separate milestone 4 conformance checks.

### Decision

Owner decision required.

### Changes to carry into later milestones

Milestone 4 needs the verified OpenCode configuration, response fields, tool exchange and failure behavior.

## P1-8 · Interactive terminal with resize

### Result

Linux/KVM is inconclusive pending the approval run. No check outcomes are available.

### What it means for the design

Sections 6.9 and 6.12 depend on reliable PTY attachment, resize, detachment and exit reporting through the relay.

### Decision

Owner decision required.

### Changes to carry into later milestones

Milestone 6 needs the observed attachment and exit behavior before choosing between the SDK relay and the SSH fallback described in section 8.

## P2-9 · Denied-connection feed

### Result

Linux/KVM is inconclusive pending the approval run. No check outcomes or debug-volume measurements are available.

### What it means for the design

Section 6.9 conditions the denied-connections view on a stable feed scoped to one sandbox.

### Decision

Owner decision required. A verified debug fallback also requires owner acceptance of the measured log volume.

### Changes to carry into later milestones

Milestone 7 needs a verified feed before adding the denied-connections view. The first version can show secret violations and gateway refusals under the design's fallback.

## Runtime trait implications

P0-6 will inform launch mode, trustworthy enumeration and confirmed absence. P0-10 will inform external sandbox identity, terminal support and file access while stopped. P1-8 will inform terminal attachment, byte I/O, resize, detachment and exit status. The trait decisions remain open pending the live results.
