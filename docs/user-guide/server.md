# Running the control service

This is a development build. Start with a separate demo data directory. The explicit
`--demo` runtime simulates guest operations in memory. Guest disks and image data
disappear when this process exits. It never executes a submitted command on the host.
The normal adapter uses microsandbox 0.8.5. Deployment of managed server workloads
still needs [live acceptance](../developer-guide/live-acceptance.md) and
[owner review](../proofs/DECISIONS.md). For a smaller build without the SDK,
follow the [demo quickstart](../../README.md#try-the-dashboard-without-a-vm).

## Dashboard preview

The [desktop](assets/overview-desktop.png) and [mobile](assets/overview-mobile.png)
views use sample data from the browser tests. Utilization shows measured
host use. Reservations show the capacity assigned to sandboxes.

![Overview with host utilization, reservations, running sandboxes and recent refusals](assets/overview-desktop.png)

## Build and start

Install rustup, a C toolchain, Node.js 24 and npm. From the repository root run

```sh
(cd web && npm ci && npm run build)
MSB_REQUIRE_DASHBOARD=1 cargo build --locked --workspace
export PATH="$PWD/target/debug:$PATH"
msb-server --data-dir "$HOME/.local/state/msb-demo-local" local --demo --no-open
```

Open the printed address privately. Its fragment contains the per-start token.
Anyone holding that token can manage this instance. Avoid sharing the URL or
recording it in logs. The dashboard exchanges it for a browser session. Local mode
binds to IPv4 loopback and has no account administration.

1. Open Policies and save a policy named **Isolated** with default deny and no rules.
2. Under Templates create **Alpine** using `docker.io/library/alpine:latest`, one
   vCPU, 256 MiB and Isolated. Leave credentials and models empty.
3. Create a sandbox from that template. Open its details to inspect the effective
   policy and launch version. Use Files to upload a small file under `/tmp`. In demo
   mode the terminal is a simulation.
4. Save a new version of Isolated. The existing workload retains the original
   policy until it stops. Stop and start it in demo mode to apply the new version.
   Deletion requires stopping first and removes the workspace.

## Cancel a launch

While creation is pending, choose **View sandbox inventory** and open the
starting sandbox. The owner or an administrator can select **Cancel launch**
on the details page. Closing the creation dialog alone leaves the launch
in progress. External sandboxes have their own lifecycle.

From another terminal, run `msbctl sandbox list`. Copy the sandbox's `id`
and `launch_id` from the same starting entry. Substitute those values in
`msbctl sandbox cancel <sandbox-id> <launch-id>` and run
`msbctl sandbox list` again.

Check the updated list before starting another workload. Cancellation can
take time while the runtime finishes creating and stopping the sandbox.
A stopped workspace still occupies disk. A request cancelled before
creation can disappear from the list. If the launch already finished, the
cancellation is refused. Review the current sandbox before using **Stop
sandbox**.

## Sandbox files and idle time

Open **Files** while the sandbox is running. A stop or restart closes open
edit and delete dialogs. Reopen the file to check its current contents before
saving. API clients can include the sandbox detail’s `generation` as a query
parameter on file requests (use `0` if absent). A stale generation returns
HTTP 409.

The idle timer starts when the sandbox reaches `running`. The lifetime limit
still counts from admission, including launch time.

## Sandbox logs

Open the **Logs** tab in a sandbox's details to see runtime output and the
server's recent **Gateway refusals** separately. The refresh toggle controls
both views. Owners and administrators can still see retained refusals after a
sandbox stops. When an administrator reads another owner's runtime logs, the
owner can see that access in the sandbox details. Reading logs leaves the
guest idle timer unchanged.

The gateway panel shows up to 50 retained decisions. Guest output is
untrusted, even when it resembles a server message. An empty refusal list
does not establish that the guest made no blocked network requests or
triggered no secret policy violations.

## Managing cached images

Select **Images** to inspect the instance cache. Administrators can use
**Pull image** to cache an OCI image. The **Used by** column lists the
templates and sandboxes that keep an image in use. A stopped sandbox
can still depend on its image. Team members have read-only access.

To remove one unused reference, choose its remove button and confirm the
reference. **Prune cache** removes unused images across the instance.
Check the reported count and remaining rows. The server checks known
digests and aliases, so a different tag can also protect a cached image.
If usage changes during the operation, review the refreshed list before
retrying.

Try the same actions from the CLI in a disposable demo instance.
The example uses a reserved registry name and a separate temporary tag.

```sh
msbctl images
msbctl images pull registry.example.org/cache:disposable
msbctl images remove registry.example.org/cache:disposable
msbctl images prune
```

The removal and prune commands take effect immediately. In demo mode
the cache is simulated in memory. In live mode a pull may contact a
registry. To investigate a failed change, search **Audit** for
`image.pull`, `image.remove` or `image.prune` and match the
[operation IDs](../api.md#image-cache-operations).

## Team mode

Use a different directory and a fresh admin password. Run the server as an
unprivileged service account. For loopback development run

```sh
data="$HOME/.local/state/msb-demo-team"
msb-server --data-dir "$data" init-admin admin
msb-server --data-dir "$data" serve --demo --listen 127.0.0.1:8080
```

Sign in as the initial admin. Create a group and add users under Users. Grant the
group access to a template and, where needed, a model. Users see only their
workloads. Disabling an account revokes access. Use Audit to investigate actions.
Use Settings to set host and per-user limits before granting access. To stop
a user's active sandboxes while keeping the account active, use **Stop all sandboxes**
under Users. Check partial failures before retrying. In demo mode you can also
restart just the outdated sandboxes for a template, policy, secret or provider.

### Capacity and account access

Set host ceilings and per-user defaults in **Settings**. Use **Users** to edit
limits for individual accounts or groups. Each group member gets a separate
allowance. For example, a member of groups allowing two and four active
sandboxes gets four. An individual override of one reduces that member's
limit to one. Clear the override to inherit the group allowance again.

If another administrator saves changes in **Settings** while you edit,
the dashboard discards the outdated submission and reloads the latest
limits and retention windows. If the reload fails, choose **Retry**.
Review the new values and enter your change again before saving.

The server resolves CPU, memory, disk and active sandbox count independently.
A blank field inherits the next applicable limit. Changes apply on the next
start, including an administrator restarting a member's sandbox. Stopped
workspaces still use disk. Host ceilings apply even with an override. Check
the resulting limits when removing a member from a group. The default may
be higher than the allowance that just stopped applying.

Local mode has only host limits. Restarts requested through the dashboard
or CLI count external sandboxes toward the active sandbox ceiling. The
runtime inventory does not provide external CPU, memory or disk reservations,
so capacity totals only include known reservations. Workloads started
outside the service bypass its admission checks.

In **Users**, inspect an account's API tokens to see when each was issued,
last used and due to expire. Revoke a lost or unused token there. Only the
account owner can create a token, and the dashboard shows its value once.

Use **Audit** to search the retained history, including events outside the
latest page. Search by an action, actor, target or version reference. If
retention removes a page boundary, return to the newest events and repeat
the search. The CLI accepts the same filters, for example
`msbctl api GET 'audit?q=sandbox.start&limit=25'`.

### Audit retention

Open **Settings** and find **Audit retention**. The general window defaults
to 180 days and covers sign-ins, administrative actions and refusals. The
gateway window defaults to 30 days and covers gateway call events and
accounting records. The shortest window is one day so usage for the rolling
24-hour allowance remains available.

**Shortening a window can permanently delete history.** Review the proposed
change before confirming it. Maintenance runs at startup and every 30
seconds, even on an idle instance. Increasing a window later cannot recover
deleted records. If another administrator changes Settings first, review
the updated values before trying again.

A host operator can pin either value for the current process with
`--audit-retention-days` or `--gateway-audit-retention-days` on `serve`
or `local`. A pinned window is read-only in Settings. Restart without
the flag to return to the saved value or the default. Removing an override can
shorten retention on the next startup.

Use `msbctl api GET settings` to inspect the effective policy, lock flags
and settings version. See [retention updates](../api.md#audit-retention-settings)
for the version check and request body.

### Providers and secrets

To store provider keys or secrets, supply `--master-key-file PATH` on startup.
Create a 32-byte random file outside the data directory under a private account
with restrictive permissions. Save a separate encrypted recovery copy. Losing
this file makes existing encrypted values unrecoverable. Do not put keys in
template environment variables. A secret destination must be trusted because
it can return the credential in its response. Restrict its hosts to exact
names allowed by policy. Rotating a secret changes subsequent starts. Use
restart-outdated in demo mode to apply changes to running workloads.

Providers require an HTTPS OpenAI-compatible endpoint. Enable a provider only
after conflicting active policies have been addressed. Configure its upstream
model and grants. **Creating a model outside demo mode automatically probes
its enabled provider and may incur charges.** Demo mode requires a manual
probe. Set a hard token cap only after the provider passes. If usage exceeds
the verified bound, the server suspends capped access until a fresh check
passes. Live gateway and secret launches remain gated.
Do not use a public echo service to test a secret.

The server records pending credential cleanup before launching a managed
workload. Failed cleanup keeps reservations in place for reconciliation.
The SDK can remove configuration entries, but erasure of stored credential
material still requires verification on supported hosts. The demo runtime
tracks only the presence of bindings.

### Reading gateway usage

Open **Models** to compare your requests and tokens with each model's
limits. The window moves with the clock. A call stops counting after 24
hours, so there is no midnight reset. A pending request reserves tokens.
Reported usage replaces the reservation when available. Without a usage
report the full reservation stays charged. When the service restarts, it
counts unfinished requests as interrupted. They count toward the error
total and keep their original charge until the 24-hour window expires.

Admins can use **Gateway** to compare the last minute of traffic with
instance-wide request and error totals over 24 hours. See **Logs** on the
individual sandbox for requests refused before admission. The CLI exposes
the same counters with `msbctl models` and `msbctl api GET gateway`.

## Built-in OpenCode template

The server installs **OpenCode** and its **OpenCode Egress** policy on first
startup. The template uses the prebuilt OpenCode 1.18.4 image pinned by digest.
Its policy starts with default-deny egress and an empty allow list.

1. With the master key file loaded, configure and enable a provider and add its
   model under **Models**. Grant the model to the users or groups that need it.
2. Edit **OpenCode** under **Templates**. Select the model under **Gateway models**
   and give the same users or groups access to the template. The server requires
   an enabled provider and a granted model for every start.
3. Create an OpenCode sandbox and open its terminal. The interactive OpenCode
   session starts in `/workspace`. In demo mode the runtime simulates the
   terminal. Live gateway launches require proof approval.

The gateway keeps the provider key on the server. OpenCode uses the sandbox's
per-start gateway bearer. The built-in template requires its pinned image and
startup command, a gateway-managed environment, and a default-deny policy
whose allow rules use exact domain names.

## CLI

```sh
msbctl instance team http://127.0.0.1:8080
msbctl login admin
msbctl overview
msbctl templates
msbctl sandbox create example TEMPLATE_ID
msbctl sandbox list
msbctl sandbox logs SANDBOX_ID
msbctl sandbox gateway-refusals SANDBOX_ID
msbctl cp README.md SANDBOX_ID:/tmp/README.md
msbctl term SANDBOX_ID
msbctl sandbox stop SANDBOX_ID
msbctl api GET audit
msbctl logout
```

Use `msbctl login` without a username to enter a local token or existing API
token. `msbctl instance NAME` selects a configured instance. `--instance NAME`
applies to one command. The private config file defaults to
`~/.config/msbctl/instances.json` and stores bearer credentials. Protect it
like a password. For [API operations](../api.md) use paths relative to
`/api/v1` and pass sensitive JSON on standard input with `--json -`.
In the terminal Ctrl+] detaches.

`msbctl sandbox gateway-refusals SANDBOX_ID` prints a JSON array with a Unix
timestamp and server-defined reason for each retained refusal, newest first.

`msbctl logout` clears the selected instance's local credential before it
tries to revoke a CLI-issued token on the server. If revocation fails, the
command reports an error and exits nonzero. The local credential stays
cleared. Check the server's token list and revoke any remaining token when
the server is reachable. Manually supplied tokens require separate revocation.

## Deployment and recovery

The [systemd example](../../deploy/msb-server.service) assumes a dedicated
Linux account and group named msb-server with access to KVM. Install the release
binary under `/usr/local/bin`. Place `/var/lib/msb-server` on encrypted
storage, owned by that account and mode 0700. Install the pinned CLI and
firmware for that account and run `msb doctor` and `msb-proofs preflight` as
that user. Keep the master file root-only at `/etc/msb-server/master`.
Initialize the admin as the service account with the unit's data directory
before starting it. Set the public URL to the exact HTTPS origin. A TLS proxy
must preserve the public Host and Origin headers, relay WebSocket upgrades,
disable response buffering for streams and protect the private listener from
direct access. Do not expose the guest gateway through that proxy.

Use `msb-server --data-dir DIR backup SNAPSHOT` with a fresh output path.
Back up the matching runtime home separately while workloads are stopped,
including its `.msb-server-catalog` marker. A live team instance leases this
catalog exclusively. Startup refuses a different catalog or a catalog
claimed by an independent database. If you use `--runtime-home`, point it
at the restored copy of the same catalog. Older live databases with sandbox
records and no catalog binding require catalog verification before startup.
A SQLite snapshot alone excludes sandbox disks and the master key. Stop the
service before `msb-server --data-dir DIR restore SNAPSHOT`. Restore the
corresponding volume and master file. Restore invalidates sessions and API
tokens. Issue new credentials after checking access.

On a team server with existing users, restore keeps the destination passwords,
account status and administrator roles. Accounts found only in the snapshot
are disabled. Group memberships must exist in both databases to survive.
A new destination or a server with no users recovers the snapshot's accounts
and passwords. Recheck account access and rotate those passwords before
allowing traffic.

Start the service privately and review the restored template and model grants,
which come from the snapshot. Reapply any later grant changes, inspect
quarantined workloads and confirm old sessions and tokens fail.
Keep the pre-restore snapshot until reconciliation is complete.
