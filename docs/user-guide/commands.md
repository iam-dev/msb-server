# Commands

Public `msb-proofs` subcommands, the global flags and the exit codes.

## Subcommands

| Command | What it does |
|---|---|
| `preflight` | Checks the host for KVM and the microsandbox runtime |
| `run <id>` | Runs one proof by ID, for example `run P0-1 --fixtures proofs/fixtures.toml` |
| `all` | Runs all entries for this OS and mode. Linux has ten approval entries. macOS has P0-10 for approval and P0-1 with `--supplementary` |
| `cleanup` | Removes every `proof-*` sandbox under the harness's state directory |
| `report --run <id>` | Reads JSON under `<out>/<id>/` and its immediate subdirectories. Replaces `docs/proofs/RESULTS.md` relative to the current directory. See [Reports](reports.md) |
| `receiver --listen <addr> --admin-token-file <file>` | Runs the secret receiver. See [Fixtures](fixtures.md) |
| `host-net up` | Adds `169.254.169.254/32` to `lo` and starts a listener there. Run with `sudo` |
| `host-net down` | Stops that listener and removes the address. Run with `sudo` |

Two diagnostic commands, `smoke` and `probe-selftest`, are hidden from `--help`. They check
the harness itself on a KVM host and are described in
[Testing](../developer-guide/testing.md).

## Global flags

| Flag | Effect |
|---|---|
| `--fixtures <path>` | Load a controlled fixture file. Only `report` automatically looks for `proofs/fixtures.toml` when neither fixture flag is set |
| `--public-fixtures` | Use public hostnames as stand-ins. The run is labelled as public |
| `--supplementary` | Run only the supplementary runs, which do not count for approval. Run the command again without this flag for the approval runs |
| `--keep` | Keep sandboxes and stored secrets after the run |
| `--out <dir>` | Directory for reports. Default `proofs/out`, relative to the current directory |

## Exit codes

For `run` and `all`:

| Code | Meaning |
|---|---|
| `0` | Every verdict is `Pass` or `FallbackVerified` |
| `1` | At least one verdict is `Fail` |
| `2` | An error stopped the run, or a report could not be written |
| `3` | No `Fail` and at least one `Inconclusive`, or no verdicts because the selection is empty |
| `4` | The automatic cleanup after a proof failed, or had to keep a proof home because something foreign lives in it. Sandboxes, volumes or stored secrets of the run may remain |

`2` and `4` are about the run, not about what the proofs established, and they win over
`0`, `1` and `3`. `2` wins over `4`. The verdicts are still printed and stored in the
reports. After a `4`, run `msb-proofs cleanup`.

For the others:

| Command | Codes |
|---|---|
| `report` | `0` for a complete campaign with all mandatory runs passing or fallback verified, `1` for incomplete evidence or an unsatisfied mandatory verdict, `2` for command errors such as invalid ID or output write failure |
| `preflight` | `0` no problems, `2` at least one problem |
| `cleanup` | `0` done or nothing to remove, `1` it could not list or remove something, or it kept a proof home that holds foreign entries |
| any | `2` for a usage error or an unexpected error |

## `host-net`

Some proofs need something to answer at the cloud metadata address `169.254.169.254:80`.
On a host that has no metadata service, `host-net up` provides one.

`up` refuses to act if the address or a route to it already exists, or if something
already answers there. It records what it did in `/run/msb-proofs-host-net.state`. `down`
undoes only what that file records, so it does not remove an address it did not add.
Running `down` twice is safe.

`up` reports success only when the listener it started is still running and an HTTP
request to the address gets the stand-in's own answer. Something else accepting
connections there is not enough, and the request does not follow redirects.

> [!WARNING]
> `host-net` changes the host's networking and needs root. It has not been run on a real
> host yet. Try it on a disposable machine first.

## Related

- [Getting started](getting-started.md)
- [Reports](reports.md)
- [Troubleshooting](troubleshooting.md)
