# Testing

What the unit tests cover, what CI runs, and the checks that need a KVM host.

## Commands

```bash
cargo test --locked                 # all unit tests
cargo test --locked verdict         # tests whose name matches
cargo build --release --locked -p msb-proofs
```

Run `cargo test --locked` before you finish any change.

## Unit tests

Tests sit in a `#[cfg(test)] mod tests` block at the end of the file they test. There are
130. None starts a sandbox.

| File | What its tests cover |
|---|---|
| `harness.rs` | The verdict rule step by step, inventory matching on id, path and kind, report rendering |
| `guest.rs` | `classify_probe` against captured BusyBox output for each probe kind, script building, refused inputs |
| `probe.rs` | `decide_denied` and `decide_allowed` over every combination of results, policy builders |
| `host.rs` | Preflight decisions, isolation checks, proof-name parsing, cleanup selection, deadline and panic handling |
| `listener.rs` | The receiver's endpoints, token handling, redaction |
| `host_net.rs` | The refuse decisions, state file parsing, rollback decisions |
| `fixtures.rs` | Loading and validating the fixtures file |
| `main.rs` | Exit codes |

When you add a classification rule, add a test with the real output of the tool, copied
from a run. Do not write the output from memory: BusyBox versions differ in what they
print.

## CI

`.github/workflows/ci.yml` runs on every pull request and on pushes to `main`.

| Job | Runs |
|---|---|
| Proof harness (Rust) | `cargo test --locked` |
| Release binary | `cargo build --release --locked -p msb-proofs`, then uploads the binary as an artifact |

CI does not start a microVM and does not run the proofs. A green CI run says the harness
logic is intact. It says nothing about microsandbox's behaviour.

CI does not run `cargo fmt --check` or `cargo clippy`. The code has not been formatted
with rustfmt, so those checks would fail today.

`.github/dependabot.yml` opens grouped patch updates for Cargo, GitHub Actions and the
Rust toolchain twice a month. It skips version updates of `microsandbox`.

## Checks that need a KVM host

These exist in the binary and have not been run anywhere yet. Run them on a disposable
Linux host, as an unprivileged user unless stated.

### `smoke`, then `cleanup` twice

```bash
msb-proofs smoke
msb-proofs cleanup
msb-proofs cleanup
```

`smoke` creates one sandbox, runs `echo ok`, prints what `verify_tools` found and leaves
the sandbox behind on purpose. The first `cleanup` must remove it. The second must print
`nothing to remove`. To check that cleanup leaves foreign sandboxes alone, create a
sandbox of your own that is not named `proof-*` before you start, and confirm it is still
there afterwards.

### `probe-selftest`

```bash
msb-proofs probe-selftest
```

It runs `assert_denied` five ways against one host listener and exits `0` only if each
case gives the stated outcome.

| Case | Setup | Expected |
|---|---|---|
| a | Subject denies the target, control allows it | Pass |
| b | Subject allows the target | Fail |
| e | Subject has only an unrelated domain rule on that port, control allows | Pass |
| c | Listener stopped, control allows by host group | Skipped |
| d | Listener stopped, control allows by a domain rule | Skipped |

Cases e and d cover the situation where the gateway accepts the handshake before it
decides.

### `host-net up` and `down`

```bash
sudo msb-proofs host-net up
sudo msb-proofs host-net down
sudo msb-proofs host-net down
```

Check that `up` refuses on a host that already has the address, that the second `down`
does nothing, and that a rollback failure keeps the state file. Use a machine you can
throw away.

### Recording the results

Write what you ran, on which host, and what happened into the
[execution notes](../superpowers/plans/2026-12-17-m0-tasks-1-3-execution-notes.md). They
were a merge condition of pull request 1 and are still open.

## Related

- [Local development](local-development.md)
- [Security](security.md)
- [Commands](../user-guide/commands.md)
