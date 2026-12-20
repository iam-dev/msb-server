# Launch evidence and recovery implementation plan

This extends the [integration design](../specs/2026-12-20-integration-design.md) for milestones 2 through 8. The runtime adapter owns the SDK. No feature switch can authorize a live gateway, a secret launch or a managed restart before the [proof decisions](../../proofs/DECISIONS.md).

## Invariants

A managed launch records the manifest digest returned by its runtime. A mutable tag can point to a different digest later. Image protection must therefore check references, aliases and associated digests, including references in templates. A regular user sees only granted templates and their own sandbox associations.

A stopped managed sandbox must have its session and secret bindings cleared. Persist the need for cleanup with the launch intent, before any SDK operation. A cleanup error must keep the workload unavailable and retry during reconciliation. Never edit a local external sandbox's configuration. On ambiguous runtime outcomes, preserve reservations. An explicit pre-dispatch failure can release new reservations immediately.

Bulk actions recheck admin access, use the same per-workload safety operations, and distinguish failed and completed operations. Stopping a user's sandboxes leaves the account active. A scoped restart affects only outdated workloads associated with the selected resource.

## Steps and checks

- [ ] In the runtime and control tests, cover digest reporting, alias protection and owner-filtered image associations. Update the image API and dashboard.
- [ ] Reject reserved credential variables, ambiguous startup commands, invalid timers and incompatible secret destinations. Validate the compiled SDK restrictions with synthetic values and keep the public live gate closed.
- [ ] Exercise stop and crash recovery using the fake runtime's binding presence marker. Check that release follows cleanup and that a failed cleanup retries safely.
- [ ] Test stop-all and scoped restarts, including permission checks and no-op selections. Add confirmation dialogs and show partial failures.
- [ ] Supply an opt-in Linux acceptance runner. Test refusal on missing prerequisites and preserve the separate Apple Silicon evidence requirement.
- [ ] Run the Rust workspace, browser tests, CLI and embedded dashboard smoke checks. Review the integrated changes and publish them to the existing draft PR.
- [ ] Run the controlled hardware campaign on eligible hosts and obtain owner decisions before any change to live gates.
