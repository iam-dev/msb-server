# msb-server integration design

This companion to the [approved design, revision 2.2](2026-12-17-msb-server-design.md)
defines how the dashboard, CLI and server work together. Sections 12–14 of
that design take precedence. This document describes the target and its
release conditions. It supplies no proof verdicts.

## Approach and gates

Use the existing Rust workspace, a single service with an embedded React
dashboard, and a separate CLI. The service alone owns admission and holds
provider credentials. Separate client implementations of the gate would
allow one client to bypass the other's checks. A second backend dedicated
to local mode would duplicate runtime and recovery code. Instead, select
the mode before mounting routes and use one runtime interface.

Work can proceed concurrently against test doubles while hardware evidence
is collected. Keep these decisions separate.

- The normal adapter uses microsandbox 0.8.5. An unavailable SDK, missing
  proof prerequisite or untrusted inventory must leave dependent operations
  unavailable. Never substitute simulated successes. An explicit `--demo`
  selects an isolated simulator. Show this in Overview and never run a
  simulated guest command on the host.
- The [M0 campaign](../plans/2026-12-17-m0-technical-proofs.md) requires
  a clean Linux/KVM run with controlled fixtures and P0-10 on Apple
  Silicon. Record missing observations as unknown. Keep real deployment
  conditional on the matrix, the decision record and owner approval.
  Revisit the runtime interface after P0-6, P0-10 and P1-8.
- Require positive P0-1 and P0-3 evidence for shared gateway identity.
  No token-only fallback. Keep unverified restart, secret substitution,
  stopped file access and denied-connection reporting disabled until
  their respective evidence supports them. Optional instance linking is
  independent of switching between already configured instances.

## Interfaces

`msb-server` composes the authentication router with protected application
routes using `app(state, protected_extra_routes)`. Handlers receive a
`Principal` containing `id`, `username`, `admin` and `groups`.
The storage layer serializes transactional updates through SQLite.
`msb-runtime` alone imports the SDK in the product. It exposes inventory,
create, start, stop, delete, images, logs, guest files and a PTY. Managed
starts use a validated launch configuration. Local external starts pass
no replacement configuration.

Both clients use the same origin-relative `/api/v1` contract. IDs are
opaque strings, collections are JSON arrays and errors carry a safe
`error` string. Do not reflect submitted payloads or SDK diagnostics.
The following paths omit the prefix.

| Boundary | Contract |
|---|---|
| Identity | Public `GET /status` returns the mode. `POST /login` takes username and password. Local `POST /local/session` exchanges the per-start token from the URL fragment. Erase the fragment immediately. Both return user and CSRF token. `GET /me` recovers the principal and CSRF token. `POST /logout` revokes the session. |
| Administration | `/users`, `/groups`, `/groups/{id}/members/{user_id}` and `/tokens` manage server accounts, grants and personal credentials. Show a new token once. `GET /audit` is read-only. `GET` and `PUT /settings` cover host and per-user limits. |
| Overview | `GET /overview` reports runtime, gateway, running count, CPU and memory measurements, reservations and recent refusals. Distinguish missing telemetry from zero usage. |
| Configuration | List and create with GET and POST to `/templates`, `/policies`, `/secrets`, `/providers` and `/models`. PUT and DELETE address `/{id}` within each collection. Track immutable versions. `GET /policies/{id}/history` supports diff and restore as a new version. |
| Workloads | `POST /sandboxes` takes name and template_id, optional model and local-only mounts. GET the collection or an individual ID. POST to the item's `/start` or `/stop`, DELETE the item. `POST /sandboxes/restart-outdated` reruns admission after confirmed stop. |
| Guest I/O | Under `/sandboxes/{id}`, GET `/logs` as text. `/files?path=/` returns directory entries with name, size and directory flag. Download with `download=true`, PUT raw bytes and DELETE by path. WebSocket `/terminal` exchanges binary PTY bytes and accepts text resize frames such as `{"cols":132,"rows":43}`. |
| Images and gateway | GET or POST `/images`, DELETE by reference, POST `/images/prune`. `GET /gateway` shows health, counts and sessions. DELETE `/gateway/sessions/{id}` revokes and stops the workload. Guest requests use a separate listener at `/v1/chat/completions`. |

Browser writes use `X-CSRF-Token` with the session cookie. Check Host and
Origin, including WebSocket upgrades, which carry `csrf.<csrf>` as a
subprotocol. CLI requests use a bearer token. Keep credentials keyed to
an exact instance origin, reject cross-origin redirects and exclude tokens
from URLs and logs. Switch dashboards by clearing caches, closing sockets,
aborting requests and discarding late responses before showing the new
instance. Require each instance's own session.

Enforce access before fetching guest data or upgrading a socket. Users see
their own workloads, usage, refusals and image associations and granted
models and templates. Admin entry is audited and visible to the owner.
Local mode has one administrator, binds only to 127.0.0.1 and omits shared
account administration.

## Invariants across service boundaries

1. **Start.** In one writer transaction check the live user and grants,
   immutable dependencies, per-user totals, host totals and model availability.
   Persist the runtime name, effective resources, launch versions, image
   digest, network generation, session generation, reserved port if used,
   and audit decision before calling the SDK. Count starting and stopping
   VMs, plus retained disks. Roll back ordinary mutations on audit failure.
2. **Publish.** Run the SDK call outside the transaction. Recheck the
   launch against live grants and mandatory rules before moving to Running.
   Test proposed provider hosts against the rules recorded for every
   starting, running, stopping or uncertain workload. Refusal leaves the
   generation and provider unchanged. Publish compatible changes atomically
   and recheck launches that crossed publication. Mandatory DNS, metadata,
   provider and host restrictions precede tenant rules. Reject an
   unsupported policy or permissive default. OpenCode always requires a
   strict allow-list and a pinned image.
3. **Stop and recover.** Invalidate sessions and cancel streams immediately
   on revocation. Keep ports and reservations until confirmed stopped,
   including across crashes. Safety actions continue through audit outages
   with a redacted durable retry log. Reconcile before accepting starts and
   periodically thereafter. Stop surviving gateway VMs, quarantine unknown
   server VMs regardless of name and leave external local VMs alone.
   Clear stale runtime secret bindings for confirmed inactive workloads.
4. **Forward.** Require the owning port, current session, running state and
   live grants. Reserve requests and bounded tokens in one transaction
   over a rolling day. Enforce the upstream output bound and request usage
   in streams. Charge the reservation if usage is absent. Hard caps require
   per-model conformance evidence. Charge drift, audit it and remove
   enforceability. Refuse reflected provider keys in headers, bodies,
   errors and across chunk boundaries. Never log prompts or responses.
5. **Protect and restore.** Encrypt versioned values with a separately
   supplied master key. Provider keys stay on the outbound request path.
   Guest secret placeholders permit authorization-header substitution
   only at approved destinations. Warn admins that these destinations
   can disclose the value. Restore from an online backup with an advanced
   credential generation and reconcile before serving. Invalidate browser,
   API and gateway credentials even if the backup predates revocation.

The [integration plan](../plans/2026-12-20-integration.md) maps these
boundaries to executable checks and separates unit evidence from live
acceptance.
