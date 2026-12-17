# msb-server: a self-hosted control server and dashboard for microsandbox

Date: 2026-12-17
Revision: 2.2 (revision 2 plus the approval conditions in section 12 and
the amendments in sections 13 and 14; later sections win over earlier)
Status: approved for build planning on 2026-12-17, with the conditions in
section 12. Full implementation stays conditional on the P0 proofs.

Items marked **(decided)** were chosen by the project owner. Items marked
**(my call)** were filled in by the designer and are open to correction.
Items marked **(review)** were adopted from the design review.

## 1. Intent

microsandbox (v0.8.5, beta) runs untrusted workloads in local microVMs. It
is deliberately daemon-less: whoever runs `msb` or the SDK on a machine
decides the sandbox's network policy and secrets. There is no self-hosted
central control point and no dashboard.

msb-server adds both. It is one program that starts and manages
sandboxes on the machine it runs on, with a web dashboard, and it can be
run in two ways:

- **Server mode:** on a shared Linux host, for an organization. It is the
  only way to get a sandbox. Admins manage users, configuration, secrets,
  an LLM gateway and network policy. An OpenCode sandbox with LLM access
  starts only when the server agrees.
- **Local mode:** on one person's own machine, bound to loopback, to see
  and manage that machine's sandboxes from the same dashboard, the way
  OpenShell WebUI is used locally.

The model is NVIDIA OpenShell's gateway plus the community OpenShell
WebUI: a gateway that enforces, and a shadcn dashboard on top.

Why the server must be the launcher: microsandbox's security model trusts
the process that launches a sandbox. Host configuration defines the policy
and secret values live in host memory. So in server mode users never run
`msb` themselves. In local mode the person owns the machine and is on the
trusted side; the rules there are a convenience, not enforcement (see 3).

## 2. Goals, non-goals, anti-goals

### Goals

- **(decided)** A self-hosted server, not microsandbox's hosted cloud.
- **(decided)** The server starts and owns the sandboxes on its own host.
- **(decided)** Manage users.
- **(decided)** Configuration management.
- **(decided)** Secret management.
- **(decided)** A gateway. **(my call)** Read as the LLM gateway: the
  single endpoint OpenCode's model calls go through.
- **(decided)** Policy / network management.
- **(decided)** A sandbox running OpenCode with an LLM starts only when the
  server approves.
- **(decided)** A shadcn dashboard in the style of OpenShell WebUI.
- **(decided)** It can also be used locally to manage sandboxes on one's
  own machine, like OpenShell WebUI.
- **(decided)** The dashboard shows the gateway, running sandboxes, the
  models, the images, and the like.
- **(decided)** Sandbox management works from local too.
- **(my call)** A command-line client on the same API as the dashboard.
- **(my call)** An audit log of admin changes, start decisions, refusals
  and gateway calls.

### Non-goals (first version)

- Mounting a user's laptop folder into a sandbox on the shared server.
  Projects enter by git clone or upload. (Local mode can mount local
  folders, because the sandbox is on the same machine.)
- Multiple sandbox hosts behind one server, or scheduling across hosts.
- Single sign-on (OIDC/SAML). Local accounts only.
- Billing. Usage is counted; nothing is charged.
- OpenShell-style "proposals" (rules drafted from denied traffic).
- Windows as a host. Server mode: Linux with KVM. Local mode: Linux with
  KVM and macOS on Apple Silicon.
- Agents other than OpenCode wired to the gateway.
- Provider APIs that are not OpenAI-compatible. **(my call)**
- Preventing all LLM use outside the gateway on arbitrary templates. The
  guarantee is scoped in 6.6. **(my call, review)**

### Anti-goals (failure even if it works)

These apply to **server mode**.

- A provider API key, or any stored secret value, readable from inside a
  sandbox, from the API, from the dashboard, or from logs.
- A non-admin starting a sandbox with a wider network policy than the one
  assigned to them.
- A sandbox on a gateway-enabled template reaching a configured LLM
  provider directly, around the gateway.
- One sandbox using another sandbox's gateway credentials.
- A sandbox keeping LLM access after its user is disabled or its session
  is revoked, including a stream already in progress.
- A sandbox running that the server does not know about and control.
- Failing open: if the server cannot evaluate a check, or cannot write
  the audit record for a decision, the answer is no.

## 3. Trust model **(review)**

| Party | Server mode | Local mode |
|---|---|---|
| Host administrator, service account, msb-server process | Trusted | Trusted (it is the user) |
| Admin (in the app) | Trusted to set policy, bind secrets to destinations, and enter sandboxes; every such act is audited | The single local user is the admin |
| Authenticated user | Untrusted | n/a |
| Sandbox root, project code, LLM-generated commands | Untrusted | Untrusted |
| External network, LLM providers | Untrusted with anything not explicitly sent to them | Same |

Consequences stated plainly:

- A write-only secret API does not stop an admin from disclosing a secret:
  an admin can bind it to a host they control. Admins are trusted with
  secrets; the write-only rule protects against users, the browser, logs
  and backups, not against admins.
- In local mode the person can bypass msb-server with `msb` directly.
  Policies there protect the host from the *sandbox*, not the
  organization from the *person*. What still holds locally is whatever a
  remote server enforces on its own side (6.11).

## 4. Constraints

- **One OS account per instance.** microsandbox's catalog and secret store
  are private to one OS account. Server mode runs as a dedicated service
  account that owns every sandbox; app users are not OS accounts. Local
  mode runs as the person's own account and shares their catalog.
- **Beta dependency.** The server pins an exact microsandbox version and
  isolates all calls to it behind one module (7.2).
- **Guest-to-host reach is denied by default.** A sandbox reaches the
  host only at `host.microsandbox.internal` and only where its policy
  allows. The gateway depends on this.
- **Guests run as root inside the VM.** Anything in the guest, including
  gateway credentials, is readable by the workload.
- **`multi-tenant` profile cannot be used.** Checked against the 0.8.5
  source: it forces a public-only platform policy every connection must
  also pass, which refuses the host rule the gateway needs. The server
  uses `single-tenant` and applies its own restrictions (6.6). These are
  not claimed to be equivalent to `multi-tenant` until proof P0-4 shows
  what holds.

## 5. Approaches considered

1. **Rust server embedding the microsandbox Rust library. (decided)** One
   binary: API, gateway, SQLite, embedded dashboard. Closest to the code
   that enforces; exposed to library churn.
2. **TypeScript server on the Node SDK.** Fastest to build; native add-on
   dependency; may lag the Rust library.
3. **Any-language server shelling out to `msb`.** Prototype-grade.
4. **A server mode inside a fork of microsandbox.** Rejected: a permanent
   fork of a fast-moving beta project.

For local use, two ways were considered: **(a)** the same binary run in a
local mode, or **(b)** a separate desktop-only UI reading the local
catalog. (a) was chosen **(my call)**: one codebase, one dashboard, and
the local instance can use the same templates, policies and gateway
client as the server.

## 6. What it is, as people meet it

### 6.1 Two modes, one program

| | Server mode | Local mode |
|---|---|---|
| Start with | `msb-server serve` | `msb-server local` (opens the browser) |
| Listens on | Configured address, behind a TLS proxy | `127.0.0.1` only |
| Sign-in | Accounts, roles, API tokens | None; a per-start token in the opened URL, plus Host/Origin and CSRF checks, as OpenShell WebUI does |
| Sandboxes it manages | Only those it created | Everything in the person's microsandbox catalog, including ones made with plain `msb` |
| Unknown sandboxes | Stopped and quarantined (6.4) | Shown and manageable |
| Users, groups, quotas | Yes | Hidden |
| Gateway | Built in, holds provider keys | Optional: built in with the person's own keys, or a remote server's (6.11) |
| Host folder mounts | No | Yes |

Everything below describes server mode unless it says otherwise. Local
mode is the same screens and API with the multi-user parts removed.

### 6.2 Roles **(my call)**

- **Admin:** manages everything, sees all sandboxes and the audit log,
  and may open a terminal and files in any sandbox. Each such entry is
  audited with the admin's name and shown to the sandbox's owner.
- **User:** starts sandboxes from templates they are allowed, uses their
  terminal and files, sees their own sandboxes and usage.

Users belong to **groups**. Templates, models and quotas are granted to
groups. Grants are the union across a user's groups. Limits are
per-member allowances, not shared pools; a user in several groups gets
the most generous; a per-user override wins.

### 6.3 What an admin manages

| Thing | What it holds |
|---|---|
| **Users and groups** | Name, role, active/disabled, membership, API tokens |
| **Templates** (configuration) | Image by digest, CPU, memory, disk, startup command, environment, idle timeout, max lifetime, policy, bound secrets, whether it uses the gateway, which groups may use it. **Versioned**: every save is a new immutable version |
| **Server settings** (configuration) | Defaults and ceilings (6.5), registry settings, addresses, audit retention |
| **Secrets** | Name, value (write-only, versioned), allowed destination hosts, environment variable name |
| **Policies** (network) | Named, versioned list of allow/deny rules; default deny |
| **Images** | The host's image cache: reference, digest, size, architecture, which templates and sandboxes use it; pull, remove, prune |
| **Gateway providers** | Name, base URL (OpenAI-compatible), API key (write-only), enabled |
| **Gateway models** | Exposed model name, provider and upstream model, granted groups, limits |

Templates are the unit of approval. A user never supplies a policy, a
secret, or resources above the template's; they choose a name and may
lower CPU and memory.

A built-in **OpenCode template** ships with the server. It uses a
prebuilt image with a pinned OpenCode version, referenced by digest,
rather than installing OpenCode at start. **(review)** It uses a strict
allow-list policy (6.6).

### 6.4 Sandbox lifecycle **(review)**

```
            reserve ok        launch ok + recheck ok
  (request) ---------> Starting ----------------------> Running
                          |                              |  stop / idle /
                          | launch failed or             |  lifetime / revoke
                          v recheck failed               v
                        Failed <------------------- Stopping
                          |   \                          |
                 delete   |    \ start (gate again)      v
                          v     `---------------------> Stopped --start--> Starting
                       Deleting <-------- delete ---------'
                          |
                          v
                       (gone)
```

| State | Counts against quota | Allowed |
|---|---|---|
| Starting | Sandbox count, CPU, memory, disk | cancel |
| Running | Sandbox count, CPU, memory, disk | terminal, files, stop, revoke |
| Stopping | Same as Running | none |
| Stopped | Disk only | start, delete, files (read) |
| Failed | Disk only if a disk exists | start, delete |
| Deleting | Disk until done | none |

**Starting a sandbox** runs in this order:

1. **Authorize and reserve, in one database transaction.** The checks of
   6.5 run against current data and, if they pass, the sandbox row is
   written in `Starting` with its reservation. Two simultaneous requests
   therefore cannot both take the last slot.
2. **Persist launch intent.** The row carries a server-generated,
   immutable runtime name and a new **session generation** before the
   runtime is called.
3. **Launch** the microVM.
4. **Recheck authorization** (user still active, grants unchanged), then
   activate the session and move to `Running`. If the recheck fails, the
   VM is stopped and the reservation released.
5. On any failure the reservation is released, the row moves to `Failed`
   with the reason, and the event is audited.

The check itself stays a pure function; the transaction and the steps
around it live in a separate lifecycle layer (7.2).

**Recovery.** At startup, before accepting any start, and then
periodically, the server reconciles with microsandbox:

- Rows stuck in `Starting`, `Stopping` or `Deleting` are driven to a
  definite state.
- A microVM with a server-style name but no matching row, or whose row
  says it should not be running, is **stopped and quarantined**: kept on
  disk, no network, no gateway session, flagged for an admin.
- All gateway sessions from before the restart are invalid; sessions are
  re-activated only for sandboxes confirmed `Running` and still
  authorized.

In local mode, sandboxes the server did not create are shown as
"external" and are never stopped by reconciliation.

**What every launch records**, so decisions can be explained later and
"out of date" has a precise meaning: template ID and version, policy ID
and version, image digest, secret version references, effective CPU,
memory and disk, microsandbox version, session generation, the
admission decision and its time.

### 6.5 The gate

Checked in order; the first failure is the refusal reason:

1. User is active and authenticated.
2. User's groups may use the template.
3. The template's image, policy and bound secrets exist and are valid.
4. Within the user's limits: sandbox count, and total CPU, memory and
   disk across their sandboxes (disk includes stopped sandboxes).
5. Within host ceilings: the same four totals across all sandboxes.
6. If the template uses the gateway: the gateway is up, at least one
   model is granted to the user, and its provider is enabled with a key.

The gate runs on **every start**, not only on create. A stopped sandbox
comes back with the current template version, policy version, grants and
secrets, never an older, wider set.

#### When access is taken away

| Change | Running sandboxes | Next start |
|---|---|---|
| Model grant revoked or limit lowered | Next gateway request is refused; a stream in progress is cut | Applies |
| User removed from group / template grant removed | Keep running; LLM access follows live grants | Refused |
| Policy or template edited | Keep the version they started with; marked "out of date" | New version |
| Provider added or its hosts changed | Marked "out of date" (the mandatory deny list changed) | New rules |
| Secret unbound, rotated or deleted | Keep the old value until they stop; marked "out of date" | New binding; refused if a required secret is gone |
| User disabled | Gateway access ends at once, streams are cut, sandboxes are stopped and kept | Refused |
| Session revoked by admin | Same as above for that sandbox | Allowed if the gate passes |

"At once" means the server acts immediately rather than waiting for a
request. Admins have "restart out-of-date" on a policy, template, secret
or provider, and "stop all" per user.

### 6.6 Policies and the network

- A policy is a named, versioned, ordered list of rules: allow or deny; a
  destination (domain, domain suffix, IP/CIDR, or a named group such as
  public, private, metadata); optional protocol and port. Default egress
  is deny. Any two versions can be compared; a version can be restored.
- The server compiles a policy to microsandbox's network policy at start.
  **Mandatory rules are placed before the admin's rules and cannot be
  overridden by them (review):**
  1. allow DNS through microsandbox's DNS gateway only;
  2. deny cloud metadata;
  3. deny every enabled provider's hosts;
  4. deny the host, except this sandbox's own gateway port if the
     template uses the gateway (6.7);
  5. then the admin's rules; then default deny.
- **What is guaranteed about LLM traffic (my call, review).** For any
  gateway template: the organization's keys never enter a sandbox, and
  configured providers are unreachable except through the gateway. For
  the built-in OpenCode template, additionally: the policy is allow-list
  only, so nothing is reachable unless an admin listed it. The server
  rejects a gateway-enabled template whose policy allows the `public`
  group or any catch-all, unless the admin ticks an explicit "allow broad
  internet" override, which is audited and shown on the template. With
  the override on, a user with a personal key for an unconfigured
  provider could reach it; the dashboard says so.
- Restrictions the server applies on top of `single-tenant`: DNS
  rebinding protection on, no host CA import, no published ports, no
  sandbox DNS overrides, connection caps (default 1,024 TCP and 1,024 UDP
  per sandbox).
- No inbound traffic in server mode. Terminals and files go through the
  server. Local mode may publish ports to loopback.

### 6.7 The LLM gateway

Part of the server process, with its own listeners. It speaks the
OpenAI-style chat API, including streaming, to sandboxes, and forwards to
OpenAI-compatible providers.

**Sandbox identity (review).** A bearer token alone proves possession,
not origin. So identity is bound two ways:

- **A port per sandbox.** Each running gateway sandbox gets its own
  gateway listener port on the host. Its network policy allows the host
  on that port only. A request arriving on port P is from the sandbox
  that owns P, because no other sandbox's policy can reach P.
- **A session token per start.** Minted fresh at every start, tied to
  the sandbox and its session generation, valid only on that sandbox's
  port. Starting, stopping or revoking invalidates the previous one
  before anything else happens.

A token copied to another sandbox fails twice: that sandbox cannot reach
the port, and the token is not valid on any other port. If proof P0-3
shows port scoping cannot be enforced, the fallback is token-only, and
the document and dashboard must then state that a token copied out of a
sandbox can be used by another sandbox of the same host until revoked.

**Per request** the gateway checks: the sandbox is `Running` and its
session is current; the user is active; the model is granted (live, not
a snapshot); limits allow it. It then swaps the session token for the
provider's real key and forwards. The real key exists only in the
server.

**Limits and accounting (review).** Limits are requests and tokens per
user over a rolling day. Before forwarding, the gateway reserves an
estimate (prompt size plus the request's maximum output, or a configured
default) and refuses if the reservation would exceed the limit. After
the response it replaces the estimate with the provider's reported
usage. If a stream is interrupted, it charges the reported usage if any
arrived, otherwise prompt tokens plus the output it relayed.

**Revocation** cuts streams in progress for the affected sandbox or user.

**Records** user, sandbox, model, token counts, duration and outcome.
Prompts and completions are not stored.

### 6.8 Secrets

- Stored encrypted in the server's database under a master key supplied
  at startup from a file, not stored beside the database. Values are
  versioned; write-only through API and dashboard.
- Bound to a template with an environment variable name and allowed
  hosts. At start the server hands the value to microsandbox as a secret
  bound to those hosts, limited to the `authorization` header unless the
  secret says otherwise, with TLS inspection on for those hosts. The
  guest sees a placeholder. Violation action: block and log.
- A secret's allowed hosts must be allowed by the template's policy, or
  the template is rejected.
- **One rule for removal (review):** unbinding, rotating or deleting a
  secret never changes a running sandbox. The old value stays usable in
  that sandbox until it stops, and the sandbox is marked out of date.
  When the sandbox stops, the server removes that value from
  microsandbox's store; the next start binds the current version or
  nothing. Admins who need it gone now use "restart out-of-date".
- **Known limit (my call).** microsandbox keeps bound values in its own
  host store, which on a headless Linux host is owner-private but
  unencrypted files, for as long as the sandbox exists in a started
  state. The master key therefore protects the database and its backups,
  not the live host. The install guide requires microsandbox's home on an
  encrypted volume readable only by the service account.

### 6.9 Using a sandbox

- **Terminal:** an interactive shell relayed over WebSocket, in the
  browser and the CLI. The OpenCode template opens into OpenCode.
- **Files:** browse, upload, download, edit, delete.
- **Getting a project in:** git clone inside the sandbox, or upload. In
  local mode, also a folder mount.
- **Lifecycle:** start, stop, delete; idle timeout and max lifetime from
  the template.
- **Logs:** the sandbox's output, live; secret violations and refused
  gateway calls. A full list of denied connections only if proof P2-9
  succeeds.

### 6.10 The dashboard **(decided: shadcn, in the style of OpenShell WebUI)**

A React app (Vite, Tailwind, shadcn/ui, TanStack Query and Table,
xterm.js) embedded in the binary and served from the same origin as the
API. Not a fork of OpenShell WebUI; the pages follow this server's model.
Light and dark mode, command palette, auto-refresh.

```
+--------------------+--------------------------------------------------+
| msb-server         | Overview                    instance: [ team-1 v]|
| [ team-1      v ]  |--------------------------------------------------|
|                    | Gateway  ● up     Sandboxes  7 running / 12      |
| Overview           | Models   4        Images     9  (6.2 GB)         |
| Sandboxes          | Host     CPU 14/32   Mem 22/64 GB   Disk 80/400  |
| Images             |--------------------------------------------------|
| Models             | Running sandboxes                                |
| Gateway         *  | name       user  template  image        model    |
| Templates       *  | oc-anna-1  anna  opencode  oc:1.18@ab12 gpt-x    |
| Policies        *  | oc-ben-2   ben   opencode  oc:1.18@ab12 gpt-x  ! |
| Secrets         *  |--------------------------------------------------|
| Users           *  | Recent refusals                                  |
| Audit           *  | 10:42 ben  start refused: sandbox quota reached  |
| Settings        *  |                                                  |
|        * admin only|                                                  |
+--------------------+--------------------------------------------------+
```

- **Instance switcher** (top left): the dashboard can hold several
  instances, for example "this machine" and a team server, like
  OpenShell WebUI's gateways. Each is a separate sign-in; data is never
  mixed.
- **Overview:** gateway health, sandbox counts, models, images, host
  reservations, running sandboxes, recent refusals.
- **Sandboxes:** list with state, user, template, image, policy version,
  model in use, out-of-date and quarantine flags; create from template;
  start, stop, delete. Per sandbox: Terminal, Files, Logs, Policy
  (effective rules), Usage, Details (everything recorded at launch).
- **Images:** the cache, with size, digest and what uses each; pull,
  remove, prune.
- **Models:** each model, its provider, who may use it, today's usage
  against limits. Users see the models granted to them.
- **Gateway:** listener health, providers, live request rate, errors,
  active sessions with a revoke button.
- **Templates / Policies / Secrets / Users / Settings:** the management
  of 6.3. Policies has a rule editor, a raw-text view, history and diff.
- **Audit:** searchable.

Users see Overview, Sandboxes, Images (read-only) and Models. In local
mode the admin-only mark disappears and Users is hidden.

### 6.11 Local mode and a remote server **(my call)**

A local instance can be linked to a server instance with an API token.
Then, for a template the server offers:

- the local instance asks the server for approval; the server runs its
  gate (user, template grant, model grant, limits) and returns the
  template, policy and a gateway session;
- the local sandbox's LLM calls go to the server's gateway over TLS, so
  provider keys stay on the server and usage is metered there;
- the server shows the sandbox as "remote-local" under that user.

This is what makes "an OpenCode sandbox gets an LLM only when the server
is ok with it" hold for local sandboxes too: no approval, no gateway
session, no LLM. What it cannot do is force the network policy on a
machine the person owns, and port-bound identity (6.7) does not apply, so
these sessions are token-only. Both limits are shown on the server.

This link is built last and can be dropped from the first version
without affecting anything else.

### 6.12 The command-line client **(my call)**

`msbctl`, on the same API: sign in, list templates, images and models,
start/stop/delete sandboxes, terminal, copy files, and admin operations.
It talks to a local or a server instance.

### 6.13 Signing in (server mode) **(my call; requirements raised into the design per review)**

- Local accounts. Passwords hashed with Argon2id.
- Browser sessions: cookie that is `Secure`, `HttpOnly`, `SameSite=Strict`,
  with idle and absolute expiry; CSRF token on every write; Host and
  Origin checked.
- API tokens: per user, shown once, stored hashed, with expiry,
  revocable, last-used time shown.
- **First admin:** created by an explicit command,
  `msb-server init-admin`, run on the host by the service account. No
  bootstrap secret is printed to logs.
- The server listens on plain HTTP and expects a TLS-terminating proxy.
  It refuses a non-loopback bind without an explicit flag.

### 6.14 Audit **(review)**

- One structured event per admin change, sign-in, start decision,
  refusal, admin entry into a sandbox, session revocation, quarantine,
  and gateway call: time, actor, action, target, outcome, reason, and
  the version references involved.
- Secret values, tokens and request bodies never appear. Field-level
  redaction is applied before writing.
- Stored in the database, append-only through the API. Retention is a
  server setting, default 180 days; gateway call events default 30 days.
- If an audit event for a decision cannot be written, the action is
  refused.

### 6.15 Backup and recovery **(review)**

State lives in four places: the server database, the master key,
microsandbox's catalog and secret store, and sandbox disks.

- **Backed up:** the server database (online SQLite backup) and,
  separately, the master key. Without the key the secrets in a backup are
  unrecoverable; this is stated in the install guide.
- **Not backed up by the server:** microsandbox's secret store (it is
  re-created from the database at start) and sandbox disks (an operator
  may snapshot the volume; sandboxes are treated as disposable).
- **After a restore:** every gateway session and browser session is
  invalid; all sandboxes found running are stopped and quarantined until
  reconciliation matches them to restored rows; rows with no disk move to
  `Failed`.

## 7. How it is built

### 7.1 Decided

- Rust, embedding the microsandbox Rust library.
- A shadcn dashboard on top, in the style of OpenShell WebUI.

### 7.2 My calls

- **One binary** with the API, gateway listeners, background tasks and
  embedded dashboard, with `serve` and `local` subcommands. A second
  binary for the CLI. One Cargo workspace.
- **axum + tokio**; **SQLite** with migrations for all server state. The
  microsandbox catalog is never written to directly.
- **Internal seams**, each testable alone:
  - `store`: the only code that touches SQLite; owns transactions.
  - `authz`: who may do what. Pure.
  - `admission`: the gate of 6.5. Pure: request plus state in, allow with
    a plan or deny with a reason out.
  - `lifecycle`: the state machine of 6.4. Reservation transaction,
    launch intent, recheck, release, reconciliation, quarantine.
  - `policy`: validating rules and compiling them, with the mandatory
    rules and their precedence.
  - `runtime`: the only module that imports microsandbox. Sandboxes,
    exec and terminal, files, logs, images. A trait, with a fake.
  - `gateway`: per-sandbox listeners, sessions, model routing,
    reservation accounting, forwarding, stream cancellation.
  - `audit`: event shape, redaction, fail-closed writes.
  - `api`: HTTP routes. Thin. Mode decides which routes exist.
  - `web`: the React app.

## 8. Technical proofs **(review)**

Built as short throwaway programs against microsandbox 0.8.5 on a KVM
host before feature work. The first six decide whether the design can
keep its promises; each names what happens if it fails.

| # | Proof | If it fails |
|---|---|---|
| P0-1 | A sandbox can reach exactly one host port and nothing else inward | Put the gateway on a routable address with TLS and token-only identity |
| P0-2 | Restart a stopped sandbox with a changed policy, secrets, environment and gateway credentials: workspace files survive, old network permissions are gone, removed secrets are unavailable, the old token is invalid, the new configuration is active | Separate a persistent workspace volume from disposable VMs: every start creates a new VM and attaches the volume |
| P0-3 | Sandbox B cannot use sandbox A's gateway port or token | Token-only identity, with the limitation documented (6.7) |
| P0-4 | Mandatory rules win over admin rules in every ordering; record which `multi-tenant` protections do and do not hold | Restrict what admin rules may express until they cannot conflict |
| P0-5 | Bind a server-held secret, rotate it, remove it; confirm where microsandbox keeps it and that it is gone after stop | Bind by reference to a store the server manages |
| P0-6 | Kill the server between launch and recording; on restart the orphan is found, stopped and quarantined | Launch through a supervised child process the server can always enumerate |
| P1-7 | OpenCode, configured non-interactively against the gateway, completes a streamed tool-using turn | Adjust the gateway's API surface to what OpenCode needs |
| P1-8 | Interactive terminal with resize, relayed over WebSocket | Fall back to microsandbox's SSH serving behind the server |
| P2-9 | Denied connections readable per sandbox in a stable form | Ship without the denied-connections view |

## 9. Testing

- Unit tests, no VM: `admission`, `authz`, `policy` compilation and
  precedence, `lifecycle` transitions including concurrent starts against
  one remaining slot, gateway checks and accounting, audit redaction.
  Every anti-goal in section 2 is a named test.
- API tests against the fake runtime and a fake provider, in both modes.
- End-to-end on a KVM host, run separately: the P0 proofs kept as
  regression tests, plus an LLM call that works and then stops, mid-
  stream, on revocation.
- Dashboard: component tests for the policy editor and forms; one
  browser test for sign-in, start, terminal.

## 10. Build order

1. The nine proofs of section 8. Full implementation is conditional on
   the P0 results; a failed proof changes the design before it changes
   the code.
2. Skeleton: store, modes, sign-in, users and groups, audit.
3. Templates, policies, images, admission, lifecycle, runtime: sandboxes
   with enforced policy via API and CLI. Local mode works from here.
4. Gateway: providers, models, per-sandbox listeners, sessions,
   accounting; the OpenCode template end to end.
5. Secrets.
6. Terminal and files.
7. Dashboard.
8. Linking a local instance to a server (6.11).

## 11. Left to the builder

- Database schema, API route shapes and error format.
- Crate choices beyond those named.
- The text format for policies in the raw view and CLI, provided it
  round-trips with the rule editor.
- Argon2id parameters, token formats and lengths, session lifetimes.
- Dashboard component structure and visual detail within 6.10.
- How per-sandbox gateway ports are allocated and recycled.
- Reconciliation interval and idle-detection method.
- How the OpenCode image is built and published.

## 12. Approval conditions (2026-12-17)

Revision 2 was approved for build planning with these conditions. Where
they differ from the text above, these win.

**A. No silent downgrade of gateway identity.** The token-only fallbacks
in 6.7 and in proofs P0-1 and P0-3 are withdrawn for server mode. If
either proof fails, work on the shared-server gateway stops until the
owner makes an explicit architectural decision. Token-only identity
remains acceptable for the optional instance linking of 6.11.

**B. Provider changes.** A provider (or a change to its hosts) is not
activated while any running sandbox's policy would still reach those
hosts. The server lists the affected sandboxes and the admin must update
the policies or stop the sandboxes first; activation then proceeds. This
replaces the "marked out of date" row for providers in 6.5. The built-in
OpenCode template is always strictly allow-listed; the "allow broad
internet" override of 6.6 is not available on it.

**C. Conservative recovery.**
- A launch whose outcome is uncertain (timeout, lost connection, crash)
  is not a confirmed failure. Its reservation is kept until the runtime
  confirms the VM is gone.
- In server mode, any sandbox in the service account's catalog that the
  server does not recognize is quarantined, whatever its name.
- While reconciliation cannot establish a trustworthy inventory of what
  is running, new starts are refused.
- Audit failures block ordinary actions (6.14) but never block
  revocation, stop, quarantine or shutdown. Those proceed and the event
  is written to a local fallback log and retried.

**D. Local mode proof.** Add proof P0-10, run early enough to shape the
`runtime` trait, on Linux/KVM and on Apple Silicon: discover existing
`msb` sandboxes; manage them without taking ownership or rewriting their
configuration; terminal and file operations; local folder mounts; and
that a local instance's credentials and a server instance's credentials
are isolated from each other.

**E. Dashboard.** Show actual use and reserved capacity as separate
figures where both are available (for example "24% utilization, 14/32
vCPUs reserved"; "18 GB used, 22/64 GB reserved"). Regular users must not
see other users' sandbox details, refusals, or which sandboxes use an
image, on Overview, Images or anywhere else.

**Instance switching vs instance linking.** Switching between
independent local and remote instances in the dashboard is required for
the first version. Linking a local instance to a server for
organization-approved gateway access (6.11) is optional and last; the
server controls access to its gateway, keys and quotas there, and cannot
guarantee the local machine uses only that gateway.

**Milestones** replace section 10:

| # | Deliverable |
|---|---|
| 0 | Technical proofs, compatibility matrix, documented decisions |
| 1 | Rust workspace, storage, authentication, modes, audit |
| 2 | Runtime adapter, image management, local sandbox discovery |
| 3 | Templates, policies, admission, lifecycle, reconciliation |
| 4 | Gateway, identity, accounting, revocation, OpenCode |
| 5 | Encrypted secrets and runtime bindings |
| 6 | Terminal, files, CLI |
| 7 | Dashboard and instance switching |
| 8 | Deployment, recovery, integration tests, documentation |
| 9 | Optional: instance linking |

Each milestone has explicit dependencies, acceptance criteria, automated
tests and a demonstrable outcome.

## 13. Revision 2.1 amendments (2026-12-17)

From the review of the design, roadmap and milestone 0 plan. Where these
differ from the text above, including section 12, these win.

### 13.1 Network-policy generation (provider activation race)

Section 12.B checked only *running* sandboxes. A sandbox in `Starting`
could finish launching with rules compiled before a provider was added.

- The server keeps one counter, the **network-policy generation**. It
  increases whenever the mandatory rule set changes: a provider is
  enabled or disabled, or its hosts change.
- Every launch compiles its rules against a generation and records it.
- Provider activation runs in a transaction that (1) increases the
  generation, (2) finds every sandbox in `Starting`, `Running`,
  `Stopping`, or an uncertain runtime state whose recorded generation is
  older, and (3) refuses to activate while any exist. The admin is shown
  the list and may stop them; pending launches are cancelled.
- The post-launch recheck (6.4 step 4) compares the launch's generation
  with the current one. If it is older, the VM is stopped before it is
  activated.
- The provider's key is usable by the gateway only after activation
  succeeds.

Milestone 3 carries a deterministic concurrency test of the sequence
"launch begins, provider added, launch finishes".

### 13.2 Gateway sandboxes after a server restart

Replaces the session re-activation rule in 6.4. A running sandbox holds
a token it was given at launch and reaches a port the old process owned;
neither can be re-issued safely into a running guest.

- After a server restart, every surviving sandbox whose template uses
  the gateway is **stopped**. Its workspace is preserved. It needs a
  fresh, authorized start, which mints a new token and port.
- Surviving sandboxes that do not use the gateway keep running once
  reconciliation confirms them.
- Transparent recovery of gateway sessions is out of scope for the first
  version.

### 13.3 Token limits are hard limits

Replaces the accounting paragraph of 6.7.

- Before forwarding, the gateway reserves prompt tokens (a conservative
  count: never lower than the provider's) plus the output bound.
- The output bound is always enforced upstream: the gateway sets the
  request's maximum output to the smaller of what the client asked for
  and what remains of the allowance. A request with no room for at least
  a configured minimum output is refused.
- Reservation and limit check happen in one transaction, so simultaneous
  requests cannot both take the last allowance.
- Settlement: reported usage replaces the reservation. If no usage
  arrives (interrupted stream, provider omitted it), the full
  reservation is charged.
- The gateway always asks the provider to include usage in streams,
  whether or not the client did.

### 13.4 Secret destinations are trusted

Added to the trust model (3) and to 6.8. Binding a secret to a
destination means trusting that destination with it. If an allowed
destination reflects the credential back in a response, the sandbox can
read it; destination-bound substitution cannot prevent that. Therefore:

- The first anti-goal is restated: a secret value must not be readable
  in a sandbox, the API, the dashboard or logs **by any path the server
  controls**. Disclosure by an allowed destination is the admin's
  responsibility when choosing destinations.
- The secret form says this next to the destination field.
- Substitution stays limited to the `authorization` header by default,
  which removes the common reflection paths (echoed bodies, queries).
- Values are also removed from microsandbox's store after a crash or an
  interrupted launch, not only after a normal stop: reconciliation
  removes stored values for every sandbox it finds not running.

### 13.5 Restore invalidates every credential

Added to 6.15. The database carries a **credential generation**. Browser
sessions, API tokens and gateway sessions are valid only for the current
generation. A restore increases it, so a backup taken before a token was
revoked cannot bring that token back. After a restore, admins sign in
again and users create new API tokens. `init-admin` can reset an admin's
password on the host if no admin can sign in.

### 13.6 Files in a stopped sandbox

The lifecycle table in 6.4 allows reading files while `Stopped`. This is
unproven. Proof P0-10 now tests it. If microsandbox offers no supported
way, the capability is removed from the first version: files are
available only while `Running`, and the table is corrected.

### 13.7 Credential isolation between instances

Proof P0-10 shows that two microsandbox homes do not share sandboxes or
secrets. The rest of "local and server credentials are isolated" is
assigned as acceptance criteria: database, sessions and API tokens per
instance (milestone 1); CLI credential storage per instance (milestone
6); dashboard caches, WebSocket connections and requests in flight when
switching instance (milestone 7).

## 14. Revision 2.2 amendments (2026-12-17)

From the second review. Where these differ from earlier text, including
sections 12 and 13, these win.

### 14.1 Provider activation without stopping the fleet

Replaces the algorithm in 13.1. Increasing the generation first made
every sandbox "older", so enabling a provider would have required
stopping all of them. The generation is now published last, and only
incompatible workloads block.

A workload is **incompatible** with a proposed mandatory rule set if the
rules it was launched with would let it reach a host the proposal
denies. A sandbox on an allow-list that never mentioned the new
provider's hosts is compatible and is left alone.

1. **Prepare.** The proposed mandatory rules are computed. Nothing is
   changed yet.
2. **Identify.** Every sandbox in `Starting`, `Running`, `Stopping` or an
   uncertain runtime state is tested for compatibility against the
   proposal, using the rules recorded at its launch.
3. **Refuse while any are incompatible.** The admin sees the list and
   may stop them. A refused activation changes nothing: no generation is
   consumed and the provider stays inactive.
4. **Publish atomically.** In one transaction: confirm step 2 still
   finds none, write the new mandatory rules, increase the generation,
   mark the provider active.
5. **Reject stale launches.** A launch that began before publication
   reaches its final check (6.4 step 4) with an older generation. It is
   re-tested for compatibility with the published rules: compatible, it
   is activated and recorded under the new generation; incompatible, the
   VM is stopped.

The provider's key is usable by the gateway only after step 4.

### 14.2 Hard limits need a provider that can be held to them

Adds to 13.3. "OpenAI-compatible" does not guarantee a known tokenizer,
honest usage figures, or that an output bound is obeyed. Hard limits are
therefore offered per provider-and-model pair, only where the server has
established both conservative accounting and output enforcement.

- **Conformance probe.** When a model is added, and on demand, the
  server sends a small fixed set of requests (plain text, with tool
  definitions, with structured input, with a low output bound) and
  checks that: usage is reported, in streams too; reported prompt tokens
  never exceed the server's own upper bound for the same request;
  reported output tokens, including any reasoning tokens the provider
  counts, never exceed the requested bound.
- **The server's upper bound** for prompt tokens is computed from the
  whole serialized request, tool definitions and structured inputs
  included, with a per-model factor set from the probe. It is an upper
  bound, not an estimate.
- **A model that passes** is marked *enforceable* and may carry hard
  limits. A request with no explicit output bound gets one from the
  gateway.
- **A model that fails, or was never probed,** may be used only by
  groups with no hard limit on it. Granting it to a group with a hard
  limit is refused, with the reason.
- **Drift.** If a live response ever reports more than the bound, the
  overage is charged, the model loses *enforceable*, an audit event is
  written, and admins are told.

Proof P1-7's `max-tokens-honoured` shows only that OpenCode tolerates a
truncated answer. Upstream enforcement is what the conformance probe
establishes, per model, in milestone 4.

### 14.3 A gateway port belongs to one sandbox until that sandbox is gone

Adds to 6.7. A revoked sandbox that is still running keeps network
access to its old port; only its token is dead.

- A gateway listener port is not released for reuse until the runtime
  confirms its owning sandbox has stopped.
- Revocation always stops the sandbox; a stop whose outcome is uncertain
  keeps the port reserved, exactly as it keeps the resource reservation
  (12.C).
- Port ownership is stored with the sandbox row before launch. After a
  server crash, ports of sandboxes not yet confirmed stopped stay
  reserved through reconciliation.

### 14.4 Two kinds of credential, two guarantees

Replaces the restated anti-goal in 13.4, which was written too broadly.

- **Gateway-managed provider keys: absolute.** A provider key must never
  reach a sandbox, the API, the dashboard or logs by any path. The
  gateway holds the key, attaches it only on the outbound request, and
  scans what it relays back (response headers, bodies including streamed
  chunks, and its own error messages) for the key, refusing to relay a
  response that contains it and writing an audit event. Provider
  responses are not written to logs.
- **Admin-bound sandbox secrets: destination-trusted.** A secret value
  must not be readable in a sandbox, the API, the dashboard or logs by
  any path the server controls. What an allowed destination sends back
  is the admin's responsibility when choosing destinations (13.4).

The anti-goals in section 2 are read as these two statements.
