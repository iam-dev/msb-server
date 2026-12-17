# User guide

How to run `msb-proofs` on a host that can start microVMs, and how to read what it
reports. You need a Linux machine with `/dev/kvm`, the microsandbox runtime and a Rust
toolchain. No knowledge of the harness code is needed.

## Start here

1. [Getting started](getting-started.md): check the host, build, run.
2. [Concepts](concepts.md): proof, check, path, verdict and fixture in plain words.
3. [Commands](commands.md): every subcommand, flag and exit code.
4. [Fixtures](fixtures.md): the hosts the proofs talk to.

## All pages

| Page | What it covers |
|---|---|
| [Getting started](getting-started.md) | Prerequisites, preflight, the first run, cleaning up |
| [Concepts](concepts.md) | The ten proofs, checks and their kinds, paths, verdicts |
| [Commands](commands.md) | `preflight`, `run`, `all`, `cleanup`, `report`, `receiver`, `host-net`, global flags, exit codes |
| [Fixtures](fixtures.md) | Controlled and public fixtures, the fixtures file, the secret receiver |
| [Reports](reports.md) | Where reports are written, what a verdict means, what `Inconclusive` tells you |
| [Troubleshooting](troubleshooting.md) | Common problems and how to fix them |

## Related

- [Developer guide](../developer-guide/README.md)
- [microsandbox documentation](https://docs.microsandbox.dev/getting-started/introduction)
