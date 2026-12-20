# msb-server

Run a self-hosted dashboard and control service for
[microsandbox](https://github.com/superradcompany/microsandbox). Use the
embedded React dashboard or `msbctl` to manage sandboxes, images, network
policies and team access through the same Rust service.

**Development build.** You can try the full dashboard with simulated guests.
Live managed server launches, managed restarts, and guest secret or gateway
injection remain disabled pending [live acceptance](docs/developer-guide/live-acceptance.md)
and [owner review](docs/proofs/DECISIONS.md).

[Documentation](docs/README.md) · [Team setup](docs/user-guide/server.md#team-mode) ·
[CLI](docs/user-guide/server.md#cli) · [API](docs/api.md) · [Validation status](docs/proofs/RESULTS.md)

![Dashboard showing host usage, sandbox reservations and recent refusals with sample data](docs/user-guide/assets/overview-desktop.png)

## Try the dashboard without a VM

Install Git, rustup, a C toolchain, Node.js 24 and npm. The repository pins
Rust in `rust-toolchain.toml`. Build the dashboard first so Cargo can embed
it in the server.

```sh
git clone https://github.com/iam-dev/msb-server.git
cd msb-server
(cd web && npm ci && npm run build)
MSB_REQUIRE_DASHBOARD=1 cargo build --locked --no-default-features -p msb-server -p msbctl
./target/debug/msb-server --data-dir "$HOME/.local/state/msb-demo-local" local --demo --no-open
```

Open the printed URL in a browser on the same machine. **Keep the URL private.**
Its token grants control of the local instance.

1. In **Policies**, create a default-deny policy with no rules.
2. In **Templates**, create an Alpine template using `docker.io/library/alpine:latest`
   and that policy. Leave credentials and models empty.
3. In **Sandboxes**, launch the template. Try the terminal, upload a file
   under `/tmp`, then stop and start the sandbox and reopen the file.

Press Ctrl+C to stop the service. Demo guest files and images live in memory
and disappear when the process exits. Keep the demo data directory separate
from live data. The build above omits the SDK and requires `--demo`.

## Choose a workflow

| Goal | Guide |
| --- | --- |
| Run a personal workspace or administer users, quotas, providers and backups | [Service operations](docs/user-guide/server.md) |
| Build with the microsandbox 0.8.5 SDK or work on the dashboard | [Local development](docs/developer-guide/local-development.md) |
| Run Rust tests, Chromium scenarios and the five embedded demo journeys | [Testing](docs/developer-guide/testing.md) |
| Check a proof host or diagnose a failed preflight | [Proof harness setup](docs/user-guide/getting-started.md) and [troubleshooting](docs/user-guide/troubleshooting.md) |
| Understand the service boundaries and planned milestones | [Integration design](docs/superpowers/specs/2026-12-20-integration-design.md) and [roadmap](docs/superpowers/plans/2026-12-17-msb-server-roadmap.md) |

## What remains before live deployment

CI checks the software and simulated workflows. Live VM behavior still
requires evidence from two platforms at the same Git revision.

- **Linux/KVM** — run the SDK contract tests, 30-minute idle terminal check
  and all ten proofs with controlled fixtures.
- **Apple Silicon** — run P0-10 and combine its report with the Linux results.
- **Owner review** — review required checks and known limits, then record
  decisions for each capability before enabling it.

Follow the [live acceptance guide](docs/developer-guide/live-acceptance.md).
Public fixtures are useful for diagnosis only. Track evidence in the
[results matrix](docs/proofs/RESULTS.md) and decisions in the
[decision record](docs/proofs/DECISIONS.md).
