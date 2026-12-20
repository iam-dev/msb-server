# Team administration and audit history

Complete sections 6.2, 6.3, 6.10, 6.13 and 6.14 of the [design](2026-12-17-msb-server-design.md). The existing authenticated API and dashboard remain the only control surfaces.

## Capacity

Team admins manage optional per-member capacity in Users. Each dimension independently takes the user override, else the largest explicit allowance among current groups, else the existing per-user setting. Host ceilings always apply. Capacity is per owner, including a member whose sandbox an admin restarts. Membership and limits are read during transactional admission. Changes apply at the next start. Stopped disks still count. Local mode keeps host ceilings alone.

- Admin-only team GET `/api/v1/quotas` returns `{"users":{},"groups":{}}` with explicit sparse limits keyed by immutable account or group ID.
- PUT `/api/v1/quotas/{users|groups}/{id}` replaces one subject's limits with a JSON object containing any subset of `count`, `cpu`, `memory_mb`, `disk_mb`. Integers range from 1 to 1000000000. Empty objects clear overrides. Return the saved object. Reject unknown keys, unknown subjects and malformed values.
- Audit updates atomically. Never grant a new allowance if saving the event fails. Quotas do not change resource grants, gateway allowances, runtime eligibility or launch evidence.

## Audit history and tokens

An admin can search the retained audit log beyond the most recent 1000 events. Preserve the bare array response and newest-first default. GET `/api/v1/audit` accepts optional `q` for literal text, `before` for an exclusive event ID cursor, and `limit` from 1 through 1000. Use a stable ordering for ties. Reject invalid or expired cursors. Keep the existing roles and redaction boundary. Show version references alongside matches.

Display token creation, expiry and last use, including a clear never-used state. A team admin can inspect and revoke a user's tokens through the existing scoped endpoints. Only the owner issues a token for their own account. Never display bearer values again after issuance. Clear stale selections when the instance changes.
