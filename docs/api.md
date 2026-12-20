# Control API

All paths use the prefix `/api/v1`.

## Endpoint summary

Lists are JSON arrays. IDs are strings. Errors use `{"error":"message"}`.
See [Sandbox files](#sandbox-files) for guest file operations.

- /status (public {mode:"local"|"server"}), /login POST {username,password} -> {user:{id,username,admin},csrf}, /logout POST, /me GET -> {id,username,admin,csrf,groups:[string]}, /users GET/POST {username,password,admin?:bool}, PATCH /users/{id} {admin?,active?}, /groups GET/POST {name}, PUT/DELETE /groups/{id}/members/{user_id}, /tokens GET/POST {name,expires_in_seconds?} -> {id,name,token,...}, DELETE /tokens/{id}, /audit GET array. Bearer via Authorization, browser CSRF X-CSRF-Token. POST /local/session {token} -> {user,csrf} from #token=… then clear fragment.
- GET /overview {runtime:"demo"|"microsandbox",gateway:bool,running:number,reserved_cpu:number,reserved_memory_mb:number,cpu_percent:number,memory_used_mb:number,memory_total_mb:number,cpu_total:number,refusals:[{username,reason,time}]}
- GET /settings PUT /settings {max_sandboxes,max_cpu,max_memory_mb,max_per_user} (numbers)
- GET /sandboxes, GET /sandboxes/{id} {id,name,owner,username,state:"running"|"stopped"|"starting"|"stopping"|"quarantined"|"external"|"error",template,template_id,image,image_digest,model,policy_version,cpu,memory_mb,outdated:boolean,external:boolean,rules,...}
- POST /sandboxes {name,template_id,model?:string,mounts?:[{host,guest}]} creates and starts. POST /sandboxes/{id}/start or /stop, DELETE /sandboxes/{id}. GET /sandboxes/{id}/logs -> text. WS /sandboxes/{id}/terminal binary raw, text JSON {cols,rows} for resize, csrf in Sec-WebSocket-Protocol as csrf.<csrf>, Bearer for CLI.
- GET /images [{reference,digest,size,architecture,templates:string[],sandboxes:string[]}], POST /images {reference}, DELETE /images?reference=, POST /images/prune.
- CRUD /templates /policies /secrets /providers /models: GET list, POST create, PUT /{id} replace, DELETE /{id}. all have {id,name,version:number}. GET /policies/{id}/history array.
- Templates {image,cpu,memory_mb,policy_id,secret_ids:string[],models:string[],users:string[],groups:string[],public:boolean,env:Record<string,string>} grants by id. The models array contains model IDs.
- The built-in template has ID `opencode` and initially uses policy `opencode-egress`. To configure it, put the updated template with granted model IDs in `models`. Keep its pinned `image` and `command`, empty `env` and `secret_ids`, and a default-deny policy with exact-domain allow rules.
- policies {rules:[{action:"allow"|"deny",host:string,port:number}],default:"allow"|"deny"}
- secrets {hosts:string[],value:write-only string,env:string}
- providers {url,key:write-only string,enabled:boolean}
- models {provider_id,upstream,users:string[],groups:string[],public:boolean,used:number,daily_limit:number,requests_used:number,request_limit:number} 0=unlimited for limits.
- GET /gateway {sessions:[{id,sandbox,model,used}],requests:number,requests_last_minute:number,errors:number,healthy:boolean}, DELETE /gateway/sessions/{id}.

## Session and resource behavior

- Cookie clients send the current `X-CSRF-Token` on authenticated reads as well as writes. A supplied token from a different login fails even for GET. An initial session lookup can omit it. The dashboard clears stale views and closes terminals when another tab changes the session.
- The configured image and the digest reported by the runtime are separate fields. A platform manifest digest may differ from a pinned multi-platform index. A missing runtime digest means it is unknown. The image list includes names of authorized templates and sandboxes. Removing or pruning images checks references and all known matching digests regardless of visibility.
- Keep environment names beginning with `MSB_`, plus `SANDBOX_GATEWAY_URL`, `SANDBOX_GATEWAY_TOKEN` and `OPENCODE_GATEWAY_TOKEN`, out of template and secret configuration. Each secret needs a permitted HTTPS destination.
- Outside demo mode, creating a model on an enabled provider triggers an authenticated conformance check that can incur charges. A failed check still returns the created model with `enforceable: false` and a safe `probe_reason`. Use `POST /models/{id}/probe` for a manual check. Create the model without a hard cap, verify conformance and then set its limit. An upstream usage overrun invalidates previous conformance.
- To disable a provider without the master key, keep its name and URL unchanged, omit the key and set `enabled` to false. The encrypted credential is preserved. Re-enabling requires a working key.

## Image cache operations

Authenticated users can list images. Only administrators can change the cache. Use an OCI reference such as `registry.example.org/workspace:stable`. Encode the complete reference as a single query parameter for removal.

| Method and path | Request | Successful response |
| --- | --- | --- |
| `GET /images` | No body | Array of cached images with visible template and sandbox associations |
| `POST /images` | `{"reference":"registry.example.org/workspace:stable"}` | Runtime metadata including the normalized `reference` and `digest` |
| `DELETE /images?reference=registry.example.org%2Fworkspace%3Astable` | No body | `{}` |
| `POST /images/prune` | No body | Array of removed references, or `[]` if nothing was removed |

The server checks usage again before removal. Invalid references return HTTP 400. A missing cached image returns 404. On pull, a registry error containing only `NAME_UNKNOWN` or `MANIFEST_UNKNOWN` codes also returns 404. Protected references return 409. Registry configuration errors, mixed or unstructured registry errors and unclassified runtime failures return 503. If a change fails, refresh the list before trying again. A runtime may have made partial changes.

If the administrator signs out or loses access during a pull or prune, the server withholds the image metadata or removed references. The runtime can still finish the change. Check the cache and audit log from an authorized session before retrying.

Use `GET /audit?q=image.` to inspect cache operations. For dispatched changes, match the `started` and `success` or `error` events by their shared `versions.operation` ID. A start without a result means the final state is unknown. If the server’s usage check blocks a removal, the log records `denied` without dispatching the removal. A conflict detected by the runtime records `started` then `error`. Audit events omit raw image references and backend diagnostics.

## Cancel a pending launch

`GET /sandboxes` and `GET /sandboxes/{id}` expose a `launch_id` while a managed sandbox is starting. The value identifies one attempt. A later start gets a new ID even when rollback restores a previous session generation.

The owner or an administrator can send `POST /sandboxes/{id}/cancel` with `{"launch_id":"<uuid>"}`. HTTP 200 with `{"cancel_requested":true}` means the server recorded the cancellation before activation. Send the body as `application/json`. A missing or unsupported content type returns 415. Malformed JSON or a missing or invalid UUID returns 400. A sandbox outside the caller's access scope returns 404. A stale ID, external sandbox or launch that is no longer starting returns 409. Refresh inventory before deciding whether to stop a running sandbox.

Accepted cancellation prevents the launch from becoming active. While runtime work is outstanding the sandbox remains in `stopping` and retains reservations. If creation never reached the runtime, the server can remove the new reservation or restore the previous record. A late successful creation requires a confirmed stop and binding cleanup. An unknown runtime outcome can leave the sandbox quarantined. Poll inventory to distinguish these outcomes. Closing the original HTTP request does not cancel a managed launch that has already started.

## Gateway usage

`GET /models` returns the caller's rolling 24-hour usage for each granted model, including when the caller is an admin. The server counts admitted calls in `requests_used` and charged tokens in `used`. A pending call counts as one request and reserves its token budget. The corresponding per-user caps are `request_limit` and `daily_limit`. Zero means unlimited. The server omits private configuration and grant lists for regular users.

`GET /gateway` reports admitted calls started in the past 60 seconds in `requests_last_minute`. The `requests` and `errors` counters cover the past 24 hours. Pending calls count toward requests. Interrupted calls count toward both requests and errors. Successful calls never count as errors. A refusal before admission does not increment either counter. Admins see instance totals and other callers see only their own activity. After a clock rollback the 24-hour totals still include later timestamps to match quota enforcement. The minute count excludes future timestamps.

## Sandbox files

Use `/sandboxes/{id}/files` with a URL-encoded `path` query parameter.
The sandbox must be running. File access updates the guest idle timer,
which starts when the sandbox reaches `running`. The lifetime limit counts
from admission.

| Method | Query example | Result |
| --- | --- | --- |
| GET | `?path=/tmp&generation=2` | Directory entries with `name`, `size` and `directory` |
| GET | `?path=/tmp/notes.txt&download=true&generation=2` | Raw file bytes |
| PUT | `?path=/tmp/notes.txt&generation=2` | Writes the raw request body and returns the byte count in `size` |
| DELETE | `?path=/tmp/notes.txt&generation=2` | Removes the entry |

Read `generation` from `GET /sandboxes/{id}` (default to zero if absent).
Keep that value with the open file or deletion confirmation. Send the same
value on the subsequent PUT or DELETE. Clients that omit this optional
parameter lose the stale-generation check.

A stopped sandbox or a mismatched generation returns HTTP 409. Refresh
the sandbox details and reopen the current file before deciding whether
to save or delete it. Retrying an old edit with a fresh generation can
overwrite changes made since the restart.

## Sandbox logs

`GET /sandboxes/{id}/logs` returns plain-text runtime output. When an administrator reads another owner's logs, the server records the audit event and updates the owner's `last_admin_access` notice together.

`GET /sandboxes/{id}/gateway-refusals` returns up to 50 retained gateway denials for the sandbox and its current owner, ordered by descending time and insertion order. Each object contains only `time` in Unix seconds and a server-defined `reason`. Unknown reasons use a generic refusal message. An empty array indicates that no matching events were retained.

The current owner and administrators can read refusal history, including for stopped sandboxes. The server returns HTTP 404 for deleted sandboxes and for authenticated users outside that sandbox's access scope. Refusal history follows the general audit retention setting. The separate gateway call retention setting applies to completed or interrupted calls.

`GET /overview` returns the ten most recent retained launch and gateway refusals visible to the caller. The server matches accounts by ID and resolves current display names. An account reusing an archived username cannot see the previous account's refusals.

## Bulk sandbox operations

- `POST /users/{id}/stop-sandboxes` is available to administrators in server mode. It requests stops for the user's active or unconfirmed managed sandboxes and cancels their gateway sessions. The account stays active if it was active before the request. Stopped sandboxes and their data are retained, and subsequent starts follow the usual admission checks. If a stop cannot be confirmed, the service keeps the stop intent and reconciles it with runtime inventory.
- `POST /sandboxes/restart-outdated` is available to administrators in demo mode with trusted runtime inventory. Omit the query to restart all running outdated managed sandboxes. To limit the action, supply both `kind` and `id`, for example `?kind=policies&id=<id>`. Supported kinds are `policies`, `templates`, `secrets` and `providers`. The selected resource must exist. Matching uses the policy, template, bound secrets or model provider recorded at launch. For older sandboxes without a recorded provider, matching uses the model's current provider. An eligible sandbox is stopped before admission runs again against current grants and configuration for its owner. A failed admission leaves the sandbox stopped.
- Both routes return an array of sandbox IDs completed, including an empty array when no sandbox needed the action. Each route continues past individual failures while it can safely do so. An error after some attempts includes `error`, `completed` for successful IDs and `affected` for failed attempts. Refresh sandbox state after a partial failure.

## Team capacity

Only administrators of a team instance can use these endpoints. Local mode has no quota routes.

- `GET /quotas` returns `{"users":{},"groups":{}}` with explicit limits keyed by user or group ID in the corresponding object.
- `PUT /quotas/users/{id}` and `PUT /quotas/groups/{id}` replace all explicit limits for one subject. For example, `{"count":3,"memory_mb":4096}` sets two limits and clears any prior CPU and disk overrides. An empty object clears all overrides. The response is the saved limits object.
- The allowed keys are `count`, `cpu`, `memory_mb` and `disk_mb`. Values are integers from 1 to 1,000,000,000. For each resource the server uses the owner's explicit limit, then the largest applicable group limit, then the per-user default. Host ceilings still apply. Group limits apply to each member separately.

## Concurrent updates to Settings

Read `GET /settings` before editing. Include the returned integer `version` with the fields you want to change in `PUT /settings`. Capacity limits and audit retention share one version. A successful update returns the new version.

For example, after reading version 7, send `{"version":7,"max_cpu":24}` to change the CPU ceiling. If another administrator has already saved a change, the server returns HTTP 409 and applies none of the submitted fields. Fetch the current settings and review them before trying again. A supplied version must be a nonnegative integer matching the current version. Legacy capacity-only requests may omit the version and can overwrite newer limits.

## Audit retention settings

Administrators in both modes can read and update `/settings`. The response includes the capacity fields, an integer `version` and the following effective policy.

| Field | Default | Scope |
| --- | --- | --- |
| `audit_retention_days` | 180 | General audit events, including refused launches and gateway refusals |
| `gateway_audit_retention_days` | 30 | `gateway.call` events and settled gateway accounting records |
| `audit_retention_locked` | false | The host sets the general window for this process |
| `gateway_audit_retention_locked` | false | The host sets the gateway window for this process |

Retention updates always require the [current settings version](#concurrent-updates-to-settings). For example, if version 7 is current, `{"version":7,"gateway_audit_retention_days":45}` changes only gateway retention.

Each day count must be an integer between 1 and 4,294,967,295 inclusive. Invalid counts return HTTP 400. A missing or stale retention version or an attempt to write a locked field returns HTTP 409. Fetch the latest policy and review it before resubmitting. Shorter windows can permanently remove older records at the next maintenance cycle.

The worker uses the event time for audit events and the request start time for gateway accounting. It deletes only records strictly older than the applicable window. Active reservations remain intact. Startup counts unfinished calls from the previous process as interrupted at their original time and charge.

## Audit history and token management

`GET /audit` returns the latest 1,000 events by default. Administrators may pass the following query parameters.

| Parameter | Meaning |
| --- | --- |
| `q` | Case-insensitive literal search of retained event data, including version references. Up to 256 characters after trimming. |
| `limit` | Maximum number of events to return, from 1 to 1,000. |
| `before` | Return only events older than this event ID. Use the last returned ID to continue with the same search. |

Results use descending time and insertion order. If a cursor has expired under the retention policy, the server returns HTTP 400. Restart without `before` to see current results. If concurrent text searches exhaust the available workers, the server returns HTTP 429. Retry later or omit `q` to page through recent events.

`GET /tokens` lists the caller's tokens. Administrators can use `GET /tokens?user_id={id}` to inspect another account. The fields `created_at`, `expires_at`, `last_used_at` and `revoked_at` use Unix seconds. A null last use means the token has never been used. Only issuance returns the bearer value. Owners and administrators can revoke a token using `DELETE /tokens/{id}`.
