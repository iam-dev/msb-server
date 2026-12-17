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

## Every proof is `Inconclusive` and the exit code is 3

Expected today. The ten proofs are stubs that record no checks. See the status table in
the [README](../../README.md).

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
something answers there. That is the intended behaviour on a cloud VM with a real
metadata service: use the real one.

It also refuses on a host with a zeroconf link route for `169.254.0.0/16`. There is no
override flag yet.

If it reports a previous `up` recorded in `/run/msb-proofs-host-net.state`, run
`sudo msb-proofs host-net down` first.

## An HTTPS probe says "could not evaluate"

The host answered 403. The harness cannot tell your host's 403 from the gateway's denial.
Change the fixture host so that `GET /` returns another status.

## A probe says the tool is missing

The probes use `nc` and `wget` from BusyBox, which the Alpine image has. The
`node:24-bookworm-slim` image used by P1-7 does not have them. P1-7 will need its own tool
set when it is written.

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
