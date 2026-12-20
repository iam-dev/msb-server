# Concurrent administrator edits

An administrator who changes a memory ceiling can unknowingly undo a CPU limit saved by a colleague. The capacity form submits every populated limit, and the service previously ignored the version on a capacity-only request. The [retention contract](2026-12-20-audit-retention.md) already protects deletion decisions.

## Behavior

- Use the existing settings version across both forms. Check every supplied version in the same write transaction as the update. A missing version remains valid for capacity-only clients. Retention still requires a version. Reject a stale, null or non-integer supplied version with HTTP 409 before saving or recording a successful update.
- When the service supplies a version, the capacity form sends the version the administrator reviewed. On a conflict, discard the stale submission and refresh both forms. Explain the conflict, require a fresh edit and prevent resubmission while the refresh is failing. Provide retry. Never automatically resubmit a rejected change.
- Continue supporting services that omit version metadata. Preserve unrelated capacity drafts if a retention change leaves the capacity values intact. Any new retention reduction requires confirmation against the latest policy.
- Exercise two administrators in isolated browser contexts on one disposable team instance. Verify both directions of the race, including a change while a confirmation is open. Check the HTTP responses, displayed values and persistence after reload. Use demo mode with no live credentials or provider requests.
