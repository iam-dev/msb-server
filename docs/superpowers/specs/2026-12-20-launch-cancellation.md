# Cancelling a managed launch

[Lifecycle design, section 6.4](2026-12-17-msb-server-design.md) allows an owner or administrator to cancel a sandbox in Starting. The current Stop handler waits behind runtime work and can allow activation first. A cancellation must win or lose against activation in one database transaction.

## Interface

- Sandbox list and detail include a fresh opaque `launch_id` for each managed Starting attempt. Use a UUID independent of the generation because rollback can restore an older generation. The identifier selects an attempt and confers no authority.
- `POST /api/v1/sandboxes/{id}/cancel` accepts JSON `{"launch_id":"…"}`. Recheck credentials and ownership. Refuse missing or invalid IDs, mismatches, other states and external sandboxes. A successful response is HTTP 200 with `{"cancel_requested":true}`. It acknowledges durable intent only. A stale cancellation must never become an ordinary stop.
- The dashboard offers Cancel launch on a managed Starting detail view, including when a restart request is pending. A user waiting for creation can dismiss the form and inspect inventory while the request runs. Show that pending launches are still being cleaned up. The CLI accepts `msbctl sandbox cancel <id> <launch-id>`.

## Invariants

Persist Stopping with an unconfirmed stop without waiting for the runtime operation lock. Audit the actor and target using the revocation fallback. The activation transaction must observe the cancellation and refuse activation. Never release a reservation or port early, delete a workspace, or interrupt SDK work by dropping its future. Roll back proven pre-dispatch failures. If creation returns a VM, stop it and clear bindings through the existing cleanup path. Preserve quarantine on unknown outcomes. Gateway requests require a running sandbox. A stale cancel must never affect a replacement listener. Keep external workloads, live launch gates and ordinary Stop semantics unchanged.

## Inventory availability

Pending attempts must remain discoverable even if a different sandbox has unusually large usage. SQLite integer sums can overflow across multiple provider observations. Sum each sandbox's prompt and completion counts independently using saturating unsigned arithmetic, matching model and session counters. Preserve the existing request window and owner checks.

## Client disconnect

A user may leave the dashboard while the original request is waiting for a runtime response. Once a managed launch begins, the service owns activation checks and cleanup even if the caller disconnects. Acquire the operations lock before handing work to a task so an abandoned queued HTTP request cannot start later. Keep the existing 120-second runtime deadline and conservative handling of unconfirmed outcomes. Batch restarts run only in demo mode and keep their existing lock and admission checks.
