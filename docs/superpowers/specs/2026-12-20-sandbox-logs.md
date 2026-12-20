# Sandbox logs and access visibility

Implement the gateway refusal portion of [section 6.9](2026-12-17-msb-server-design.md#69-using-a-sandbox). Keep guest text and server decisions separate so guest output cannot impersonate the server. Keep the existing plain text logs API. Do not infer secret violations or denied connections from guest output. A structured runtime feed requires live evidence.

Expose `GET /api/v1/sandboxes/{id}/gateway-refusals` to the current owner and admins. Resolve credentials, authorize the sandbox and read events in one database snapshot. Return a JSON array of at most 50 retained gateway.refuse denials for that sandbox and owner, newest first by time and sequence. Each object has only Unix seconds `time` and a server-defined `reason`. Unknown reasons become a generic refusal. Include no payloads, actor identifiers, credentials, or other audit metadata. Stopped sandboxes keep this history. A deleted sandbox grants no access. Use an indexed lookup. Retain the same general retention period as the underlying refusal events.

The Logs tab displays the independent results and errors, with a shared refresh toggle. The CLI exposes the same data. An administrator reading another owner's runtime logs updates the existing last administrator access notice and audit record together. This does not count as guest activity. Polling server refusal metadata alone does not count as guest access.

## Overview identity

An in-place restore can archive an older account and give its username to a current account with a different ID. Overview must select refusals by immutable actor ID. Use the retained audit events for both launch and gateway refusals and join current usernames by ID. Stop adding data to the duplicate username-only cache. The existing general retention policy also applies to legacy cache rows. Account-bound malformed gateway requests should record a generic refusal without copying request data. Invalid bearer tokens must not attribute events to another user.
