# Troubleshooting

Common problems with `msb-proofs` and how to fix them.

## Preflight problems

| Message | Fix |
|---|---|
| `no /dev/kvm: this host cannot run microVMs` | Use a machine with hardware virtualization. Inside a VM, nested virtualization must be on. Many cloud containers and CI runners have no KVM |
| `/dev/kvm exists but this user cannot open it read-write` | Add the user to the `kvm` group, then log out and in again |
| `microsandbox runtime not usable: ...` | Install the runtime. See the [microsandbox documentation](https://docs.microsandbox.dev/getting-started/introduction) |
| `installed microsandbox runtime is X but this harness is built against Y` | Install the runtime at the version the harness names. The pin is deliberate |
| `macOS needs Apple Silicon` | Intel Macs are not supported |
| `unsupported operating system` | Use Linux, or macOS on Apple Silicon |

## A run exits with code 3

Inspect the notes printed under each `Inconclusive` result. Start with
`msb-proofs preflight` if all entries were skipped. On Linux, public or
missing fixtures skip P0-1 through P0-5 and P2-9. Set up [controlled fixtures](fixtures.md)
and run `msb-proofs all --fixtures proofs/fixtures.toml`. On macOS,
`--supplementary` selects P0-1. Omit it for P0-10 approval evidence.

## The campaign report exits with code 1

Open the **Completeness** section in `docs/proofs/RESULTS.md`. Use one
Linux run and add the Apple Silicon P0-10 JSON under its `mac/` directory.
Keep one approval report per proof and OS. If completeness passes, inspect
the mandatory verdicts for failures or missing observations. See [Reports](reports.md).

## P0-1 is `Inconclusive`: `metadata-denied` was skipped

The check needs a positive control: a control sandbox that reaches `169.254.169.254:80`
before the subject is asked to fail. The harness accepts only the dedicated stand-in as that
control, because its probe can validate only the stand-in's exact `marker:80` answer.

- Nothing answers there: on a host with no metadata service, run
  `sudo msb-proofs host-net up` before the run and `sudo msb-proofs host-net down` after it.
- Something else answers (a cloud metadata service): `host-net up` refuses to replace it,
  and it does not answer the marker, so the check stays skipped. Use a dedicated test host
  for the approval run; do not disable or replace the existing metadata service.
- A skipped Required check makes P0-1 `Inconclusive`. It is not an approval, even when every
  other check passed.

## A sandbox fails to start: "Unix socket path is too long"

microsandbox puts Unix sockets under the proof home, which the harness derives from
`XDG_STATE_HOME` (or `~/.local/state`). A long home path can exceed the Unix socket limit:
paths must be shorter than 108 bytes, and one operator saw "shortest derived path is 111
bytes".

Use a short, private state directory, and give the same one to the run and to every cleanup
of it:

```bash
proof_state=$(mktemp -d /tmp/mp.XXXXXX)
XDG_STATE_HOME="$proof_state" cargo run -p msb-proofs -- smoke
XDG_STATE_HOME="$proof_state" cargo run -p msb-proofs -- cleanup
XDG_STATE_HOME="$proof_state" cargo run -p msb-proofs -- cleanup
```

Cleanup looks for the proof homes under the state directory it is given, so a different
`XDG_STATE_HOME` finds nothing. Do not use a shared, world-writable directory for this.

## A run refuses to start because of the secret store or the profile

The harness creates sandboxes in its own state directory, with a file-based secret store
and the single-tenant profile, so that a run cannot touch your own sandboxes or keyring.
microsandbox reads managed configuration and environment variables before the settings a
program passes in. If either selects a keyring store or the multi-tenant profile, the
harness stops instead of running outside its isolation. Remove the override for the
duration of the run.

`cleanup` makes the same check, so it also refuses in that situation.

## `host-net up` refuses

It refuses when `169.254.169.254` is already assigned, when a route to it exists, or when
something answers there. That is the intended behaviour on a cloud VM with a real metadata
service. The implemented P0-1 approval check requires the dedicated stand-in returning the
exact expected marker, so a real metadata service cannot satisfy it. When a real metadata
service already exists, use a suitable dedicated test host for the proof. Never disable or
replace an existing metadata service to make the stand-in fit.

It also refuses on a host with a zeroconf link route for `169.254.0.0/16`. There is no
override flag yet.

If it reports a previous `up` recorded in `/run/msb-proofs-host-net.state`, run
`sudo msb-proofs host-net down` first.

## An HTTPS probe says "could not evaluate"

The host answered 403. The harness cannot tell your host's 403 from the gateway's denial.
Change the fixture host so that `GET /` returns another status.

## A probe says the tool is missing

Alpine probes use BusyBox `nc` and `wget`. P1-7 uses
`node:24-bookworm-slim` and checks `sh`, `node`, `npm`, `mkdir` and `cat`
separately. Check the image family and preparation notes before investigating
a network denial.

## `cleanup` reports an error

Since the second review round, `cleanup` fails when it cannot list or inspect a proof
directory, where it used to report success. Check the permissions of
`$XDG_STATE_HOME/msb-proofs`, or `~/.local/state/msb-proofs` when `XDG_STATE_HOME` is not
set.

## `run` or `all` exits `4`

The automatic cleanup after a proof failed or was incomplete, so the run may have left
sandboxes, volumes or stored secrets behind. The verdicts are unaffected: each report has
its verdict and a note that says what the cleanup could not do. Fix the cause, which is
usually the permissions described above, then run `msb-proofs cleanup` until it prints
`nothing to remove`.

A cleanup is incomplete when a proof home holds a sandbox or volume that the proofs did
not create. Cleanup never touches those, so it keeps the whole home, and the run's stored
secrets stay inside it. `cleanup` prints a `kept` line that names the home and the foreign
entries, and exits `1`. Move or remove the foreign entries yourself, then run `cleanup`
again.

## A proof stops after 30 minutes

Each proof has a 30 minute deadline. A proof that reaches it is stopped and reported, and
the run goes on to the next one.

## Related

- [Getting started](getting-started.md)
- [Commands](commands.md)
- [Reports](reports.md)
