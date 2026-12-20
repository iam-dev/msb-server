# Fixtures

Fixtures are the hosts outside the sandbox that the proofs talk to. This page explains
the two fixture modes, the fixtures file and the secret receiver.

## Two modes

| Mode | How | Counts for approval |
|---|---|---|
| Controlled | `--fixtures <file>` naming hosts you run or control | yes |
| Public | `--public-fixtures`, which uses `proofs/fixtures.public.toml` | no |

On Linux, P0-1 through P0-5 and P2-9 require controlled fixtures. P0-6,
P0-10, P1-7 and P1-8 have no fixture requirement. On Apple Silicon P0-10
needs no fixtures, and the supplementary P0-1 run accepts either mode.

A public host never receives a secret. The public file has no secret receiver.

## The fixtures file

Copy the example and edit it. `proofs/fixtures.toml` is git-ignored.

```bash
cp proofs/fixtures.example.toml proofs/fixtures.toml
```

| Key | What to put there |
|---|---|
| `provider_host` | A host that stands in for an LLM provider |
| `provider_sibling_host` | Another host under the same registrable domain as `provider_host` |
| `provider_suffix` | That domain with a leading dot. Both provider hosts must end with it |
| `control_host` | A host on a different registrable domain and different IP addresses from `provider_host` |
| `secret_receiver_url` | The HTTPS address of a receiver you run. Optional in the file, needed for full P0-5 coverage |
| `secret_receiver_admin_token_file` | Required with `secret_receiver_url`. See below |

All hosts must be reachable from the proof machine over HTTPS on port 443.

> [!IMPORTANT]
> The provider and control hosts must not answer `GET /` with status 403. A sandbox cannot
> tell a 403 sent by your host from the 403 the microsandbox gateway sends when it denies a
> connection, so the harness treats any 403 on an HTTPS probe as "could not evaluate".

## Metadata and P0-1

P0-1 checks that a sandbox cannot reach the cloud metadata address (`169.254.169.254:80`)
when its policy does not allow it. A denial is only claimed when a control sandbox, whose
policy allows the address, reaches it first.

The harness recognises only the dedicated stand-in as that control, because its `Marker`
probe can validate only the stand-in's exact `marker:80` answer. `sudo msb-proofs host-net
up` adds `169.254.169.254/32` on `lo` and serves that answer; `sudo msb-proofs host-net
down` removes it again.

- On a host that already has a metadata service, `host-net up` refuses; it does not replace
  it. That is intended. Use a dedicated test host for the proof instead of disabling or
  replacing a cloud metadata service.
- If something answers but not with the marker, `metadata-denied` is `Skipped`, and a
  skipped Required check makes P0-1 `Inconclusive`.
- P0-1's Linux approval run also needs controlled fixtures; with public stand-ins it is
  skipped.

## The secret receiver

P0-5 checks substitution at a trusted destination and checks that a
different host does not receive the value. It starts a local TLS receiver.
Configure a second receiver under a distinct hostname you control so the
Required `not-sent-elsewhere` check can run. Use the proof's synthetic
values and keep request headers out of any proxy logs.

`msb-proofs receiver` is that destination:

```bash
mkdir -p ~/.config/msb-proofs
(umask 077 && head -c 32 /dev/urandom | base64 \
  > ~/.config/msb-proofs/receiver-admin.token)
msb-proofs receiver --listen 127.0.0.1:8080 \
  --admin-token-file ~/.config/msb-proofs/receiver-admin.token
```

- Keep the token file outside the repository, as above, so that `git add .` cannot commit
  it. The `umask 077` creates it readable only by its owner from the start.

- It serves plain HTTP. Put your own TLS in front of it and give that public address as
  `secret_receiver_url`. Off loopback, the harness accepts only `https`.
- The admin token file must be readable only by its owner and must not be empty. The
  receiver refuses to start otherwise.
- Its admin endpoints answer `404` to a request without the token.
- Its check endpoint answers `{"matched":true}` or `{"matched":false}` and nothing else.
  The secret is never sent back.

In the fixtures file, give `secret_receiver_admin_token_file` as an absolute path, such as
`/home/you/.config/msb-proofs/receiver-admin.token`. A `~` is not expanded, and a relative
path is resolved against the directory the fixtures file is in.

## Related

- [Concepts](concepts.md)
- [Commands](commands.md)
- [Security](../developer-guide/security.md)
