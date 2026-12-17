# Milestone 0: Technical Proofs Implementation Plan

Revision 2.2 (2026-12-17). Changes in 2.2: P0-1 no longer probes a port its own policy denies; the secret proof never passes the secret into the guest; a proof manifest replaces the blanket completeness rules; one verdict rule is used everywhere; privileged host-network setup is a separate command. Changes in 2.1: verdicts separate
the primary design from a verified fallback; observations no longer count
as passes; every "denied" check has a positive control; mandatory proofs
use fixtures the operator controls; the secret proof no longer returns
the secret to the guest; the identity and crash proofs are widened; an
expected-check inventory, reproducibility data, timeouts and cleanup are
required of every proof.

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A program, `msb-proofs`, that runs ten proofs against real microsandbox microVMs and produces a results matrix and a decision record rigorous enough that a green matrix justifies building msb-server.

**Architecture:** One Rust binary crate in a new Cargo workspace. A harness (checks, paths, verdicts, expected-check inventory, rendering) unit-tested anywhere; shared fixtures (listeners, a TLS receiver, a paired-control probe); one module per proof using the microsandbox Rust library directly. msb-server will not import this crate; the proofs stay as the end-to-end regression set.

**Tech Stack:** Rust 1.97 (edition 2024), tokio, clap, serde/serde_json, toml, anyhow, axum, rustls + rcgen (proof-local TLS), sha2, `microsandbox = "=0.8.5"`.

**Spec:** `docs/superpowers/specs/2026-12-17-msb-server-design.md`, revision 2.1 (section 8 for the proofs; sections 12 and 13 win over earlier text). Roadmap: `docs/superpowers/plans/2026-12-17-msb-server-roadmap.md`.

## Global Constraints

- microsandbox is pinned to exactly `0.8.5` (commit `06b3695d2b63ca9d2cf3b1a0379f7264a6c100ac`). The API reference for every call is `docs/sdk/rust/*.mdx` at that commit. Read the page before using a call; do not guess signatures.
- Mandatory proofs: P0-1, P0-2, P0-3, P0-4, P0-5, P0-6, P0-10. They run on Linux with KVM; P0-10 also on macOS on Apple Silicon.
- Sandboxes use the `single-tenant` deployment profile, except the comparison step in P0-4.
- Each proof runs under its own microsandbox home (a fresh directory passed as the home, or `MSB_HOME` in a child process), so it never sees the operator's own sandboxes.
- Every sandbox a proof creates is named `proof-<proof id>-<8 hex run id>-<role>`.
- **No denial without a control.** A check that claims a destination is unreachable is made only through `probe::assert_denied` (Task 3), which runs the same probe from a control sandbox whose policy allows that destination. If the control cannot reach it, the check is `Skipped`.
- **Mandatory proofs use controlled fixtures** (Task 3). Public test services are never used to receive a secret. Public hostnames may stand in for provider and control hosts only with `--public-fixtures`, and the report says so.
- **Every VM operation and external call has a timeout** through `host::timed` (Task 2): image pull 600 s, create/start/stop/remove 120 s, guest command 30 s unless stated, probe 5 s. A timeout is `Skipped` when it prevents evaluating a check, never `Pass`.
- **Cleanup always runs.** The runner removes every sandbox and stored secret of the run after each proof, whether it passed, failed, errored or panicked, unless `--keep` is given.
- A check that could not be evaluated is `Skipped`. What that means for approval is decided by the verdict rule below and nowhere else.
- **The proof runner runs unprivileged**, as an ordinary account like the service account msb-server will use. The one privileged step, preparing a metadata address on a host that has none, is the separate command `sudo msb-proofs host-net up` / `down` (Task 3), run before and after the suite.
- If P0-1 or P0-3 does not reach `Pass`, the decision is "owner decision required" (spec 12.A). They declare no fallback path.
- No secret value, token or key is printed or written to a report. Reports carry "matched"/"not matched", lengths and SHA-256 prefixes only.
- Two image families: `alpine` (`alpine:3.22`, all proofs except P1-7) and `node` (`node:24-bookworm-slim`, P1-7). Each is resolved to a digest once per run and used by digest.
- Commits use `git add -A` then `git commit -m`, never `git commit -am`: most tasks create new files.
- The container this plan was written in has no `/dev/kvm`. Tasks 1 to 3's unit tests run there; every proof needs a KVM host.

## Review Focus

1. **Host without KVM or without the microsandbox runtime.** `preflight` names what is missing and exits 2; every proof is `Inconclusive` with that reason. (Task 2.)
2. **A run is interrupted and leaves microVMs behind.** `msb-proofs cleanup` removes every `proof-*` sandbox under the proof homes and nothing else. (Task 2.)
3. **The image cannot be pulled, or lacks a tool the helpers use.** Every proof is `Inconclusive` with the pull or tooling error, not `Fail`, and not a false `Pass`. (Task 2.)
4. **A port a proof wants is in use, or a just-freed port is taken by another process.** Listeners bind port 0; the one test that needs a specific port (P0-3 reuse) retries and, failing that, is `Skipped`. (Tasks 3 and 6.)
5. **A proof's report is missing, or a check was silently not run.** The report step compares against the expected inventory; a missing proof or missing Required check makes the matrix `Inconclusive` and the exit code non-zero. (Tasks 1 and 14.)

---

## File Structure

```
msb-server/
  Cargo.toml                    workspace; members = ["proofs"]
  rust-toolchain.toml           channel = "1.97.0"
  .gitignore                    target/, proofs/out/, proofs/fixtures.toml
  proofs/
    Cargo.toml                  package msb-proofs
    fixtures.example.toml       documented template for fixtures.toml
    fixtures.public.toml        public stand-ins, for --public-fixtures
    src/
      main.rs                   CLI: preflight | run <id> | all | cleanup | report | receiver
      harness.rs                Check, Kind, Outcome, PathRole, Verdict, ProofReport, Expected, render
      host.rs                   preflight, RunMeta, ProofCx, proof homes, timed, cleanup
      guest.rs                  commands inside a sandbox
      fixtures.rs               Fixtures (toml), validation
      listener.rs               HTTP listeners on port 0; TLS receiver
      probe.rs                  Probe, control sandbox, assert_denied, assert_allowed
      proofs/
        mod.rs                  registry: id -> (expected inventory, run fn)
        p0_1_gateway_port.rs    p0_2_restart_reconfig.rs   p0_3_identity.rs
        p0_4_rule_precedence.rs p0_5_secrets.rs            p0_6_orphan_recovery.rs
        p0_10_local_mode.rs     p1_7_opencode.rs           p1_8_terminal.rs
        p2_9_denied_feed.rs
    out/                        per-run JSON reports (git-ignored)
  docs/proofs/
    RESULTS.md                  generated matrix
    DECISIONS.md                one section per proof
```

### Shared types (defined in Tasks 1 to 3, used by every proof)

```rust
// harness.rs
pub enum Kind { Required, KnownLimit, Observation }
pub enum Outcome { Pass, Fail, Skipped, Recorded }      // Recorded only for Observation
pub enum PathRole { Primary, Fallback }
pub enum Verdict { Pass, FallbackVerified, Fail, Inconclusive }

pub struct Check { pub id: String, pub path: Option<String>, pub kind: Kind,
                   pub claim: String, pub outcome: Outcome, pub detail: String }
pub struct Expected { pub id: &'static str, pub path: Option<&'static str>, pub kind: Kind }
pub struct ProofReport { pub proof: String, pub title: String, pub meta: RunMeta,
                         pub paths: Vec<(String, PathRole)>, pub checks: Vec<Check>, pub notes: Vec<String> }

impl ProofReport {
    pub fn new(proof: &str, title: &str, meta: &RunMeta) -> Self;
    pub fn declare_path(&mut self, name: &str, role: PathRole);
    pub fn on(&mut self, path: Option<&str>) -> Scope<'_>;      // every recorder below goes through a Scope
    pub fn note(&mut self, text: impl Into<String>);
    pub fn verdict(&self, expected: &[Expected]) -> Verdict;
    pub fn selected_path(&self, expected: &[Expected]) -> Option<String>;
    pub fn missing(&self, expected: &[Expected]) -> Vec<String>; // expected ids absent from checks
    pub fn unexpected(&self, expected: &[Expected]) -> Vec<String>;
}
impl Scope<'_> {
    pub fn require(&mut self, id: &str, claim: &str, ok: bool, detail: impl Into<String>);
    pub fn skip(&mut self, id: &str, claim: &str, why: impl Into<String>);
    pub fn known_limit(&mut self, id: &str, claim: &str, holds: bool, detail: impl Into<String>);
    pub fn observe(&mut self, id: &str, what: &str, detail: impl Into<String>);
}
pub fn render_markdown(reports: &[(ProofReport, Vec<Expected>)], missing_proofs: &[String]) -> String;
```

**Verdict rule.** This is the only rule. The harness implements it; the report command and the decision record use the harness's result and add no rule of their own.

1. If any expected check of any kind is absent from the report → `Inconclusive` (a completeness error; the report lists it).
2. `Observation` and `KnownLimit` checks never affect the verdict beyond rule 1.
3. *Common* checks are those with `path == None`. Any common Required `Fail` → `Fail`. Otherwise any common Required `Skipped` → `Inconclusive`.
4. A path is *satisfied* when it has at least one Required check and all are `Pass`; *failed* when any is `Fail`; otherwise *undecided*.
5. A report with no declared paths is judged on its common checks: all `Pass` and at least one → `Pass`.
6. Otherwise the *selected path* is the Primary if satisfied, else the first satisfied Fallback. Primary selected → `Pass`. Fallback selected → `FallbackVerified`. No path satisfied: every path failed → `Fail`; else `Inconclusive`.
7. Paths other than the selected one must have their outcomes recorded (rule 1) but need not succeed or even have run: a skipped alternative does not change `Pass` or `FallbackVerified`.

`ProofReport::selected_path(&self, expected) -> Option<String>` returns the path chosen by rule 6.

```rust
// harness.rs (RunMeta lives here so Task 1 has no dependency on Task 2)
pub struct RunMeta { pub run_id: String, pub started_at: String, pub os: String, pub arch: String,
                     pub kernel: String, pub msb_runtime_version: String, pub msb_sdk_version: String,
                     pub image_family: String, pub image_digest: String, pub proofs_commit: String,
                     pub fixtures_mode: String, pub supplementary: bool }

// host.rs
pub struct ProofCx { pub meta: RunMeta, pub image: String /* this proof's family, by digest */,
                     pub out_dir: PathBuf, pub fixtures: Fixtures, pub keep: bool }
impl ProofCx { pub fn home(&self, proof: &str) -> PathBuf; pub fn name(&self, proof: &str, role: &str) -> String; }
pub async fn timed<T>(label: &str, limit: Duration, fut: impl Future<Output = anyhow::Result<T>>) -> anyhow::Result<T>;

// proofs/mod.rs
pub enum FixtureNeed { Controlled, AnyDeclared, NotUsed }
pub struct RunSpec { pub os: &'static str, pub approval: bool /* false = supplementary */, pub fixtures: FixtureNeed }
pub struct ProofDef { pub id: &'static str, pub mandatory: bool, pub image_family: &'static str,
                      pub runs: &'static [RunSpec],
                      pub expected: fn(&Fixtures) -> Vec<Expected>, pub run: ProofFn }
pub fn registry() -> Vec<ProofDef>;   // the proof manifest
```

**The manifest** (the single source for what a complete campaign is):

| Proof | Mandatory | Image family | Approval runs | Supplementary runs |
|---|---|---|---|---|
| P0-1 | yes | alpine | linux, Controlled | macos, AnyDeclared |
| P0-2, P0-3, P0-4, P0-5 | yes | alpine | linux, Controlled | none |
| P0-6 | yes | alpine | linux, NotUsed | none |
| P0-10 | yes | alpine | linux, NotUsed; macos, NotUsed | none |
| P1-7 | no | node | linux, NotUsed | none |
| P1-8 | no | alpine | linux, NotUsed | none |
| P2-9 | no | alpine | linux, Controlled | none |

A supplementary run is started with `--supplementary`, is stored and rendered apart from the approval matrix, and never affects approval.

Every proof module exposes `pub fn expected(fx: &Fixtures) -> Vec<Expected>` and `pub async fn run(cx: &ProofCx) -> ProofReport`. `run` never panics on purpose and never returns early without recording a `skip` for each check it could not reach. The check tables below are the expected inventory: unless marked **K** (KnownLimit) or **O** (Observation), a check is Required.

---

### Task 1: Workspace and harness

**Files:** Create `Cargo.toml`, `rust-toolchain.toml`, `.gitignore`, `proofs/Cargo.toml`, `proofs/src/main.rs`, `proofs/src/harness.rs`. Tests in `harness.rs`.

**Interfaces — Produces:** everything under `// harness.rs` above. `render_markdown`: a reproducibility block from `RunMeta`; a summary table `Proof | Platform | Verdict | Required passed | Required failed | Required skipped | Known limits | Observations`, with one `Missing` row per entry of `missing_proofs`; then per proof three separate tables: Required checks grouped by path, Known limits, Observations; then notes. Pipes and newlines in cells are escaped.

- [ ] **Step 1: Create the repository and workspace.** `git init` in `msb-server/` (keep the existing `docs/`). Workspace manifest with `members = ["proofs"]`, `resolver = "3"`; toolchain file `channel = "1.97.0"`; `.gitignore` as in File Structure; `proofs/Cargo.toml` with `anyhow`, `clap` (derive), `serde` (derive), `serde_json`, `tokio` (full). No `microsandbox` yet.
- [ ] **Step 2: Write the failing tests.**

```rust
// verdict
#[test] fn common_fail_is_fail()                    // common Required Fail + satisfied primary -> Fail
#[test] fn common_skip_is_inconclusive()            // common Required Skipped -> Inconclusive
#[test] fn no_paths_all_pass_is_pass()
#[test] fn no_paths_no_checks_is_inconclusive()
#[test] fn primary_satisfied_is_pass()
#[test] fn primary_failed_fallback_satisfied_is_fallback_verified()
#[test] fn primary_failed_fallback_failed_is_fail()
#[test] fn primary_failed_fallback_skipped_is_inconclusive()
#[test] fn known_limit_false_does_not_change_verdict()   // fallback has known_limit(holds=false) -> still FallbackVerified
#[test] fn observation_does_not_change_verdict_or_counts() // 1 Required Pass + 3 Observations -> "Required passed" == 1
#[test] fn missing_expected_required_is_inconclusive()   // expected lists "x"; report lacks it -> Inconclusive; missing() == ["x"]
#[test] fn missing_expected_observation_is_inconclusive() // rule 1 covers every kind
#[test] fn primary_pass_with_skipped_fallback_is_pass()   // rule 7
#[test] fn primary_skipped_fallback_satisfied_is_fallback_verified()
#[test] fn selected_path_names_the_winner()               // primary satisfied -> its name; only fallback -> its name; none -> None
#[test] fn unexpected_check_is_listed()                  // report has "y" not in expected -> unexpected() == ["y"]
#[test] fn path_with_no_required_checks_is_not_satisfied()
// rendering
#[test] fn summary_row_counts_required_only()
#[test] fn missing_proof_gets_a_missing_row()
#[test] fn cells_escape_pipes_and_newlines()             // "a|b\nc" -> "a\|b c"
#[test] fn report_round_trips_json()
```

- [ ] **Step 3: Run** `cargo test -p msb-proofs harness` — expect a compile failure.
- [ ] **Step 4: Implement** `harness.rs`. Derive `Serialize, Deserialize, Clone, Debug, PartialEq`. `RunMeta` is defined in this file; tests build one by hand.
- [ ] **Step 5: Run** `cargo test -p msb-proofs harness` — expect 21 passed.
- [ ] **Step 6: CLI skeleton** in `main.rs`: subcommands `preflight`, `run <id>`, `all`, `cleanup`, `report`, `receiver`; subcommand `host-net up|down`; flags `--keep`, `--fixtures <path>`, `--public-fixtures`, `--supplementary`. Each prints `not implemented` and exits 1 for now.
- [ ] **Step 7: Commit.** `git add -A && git commit -m "proofs: workspace and report harness"`.

---

### Task 2: Host preflight, run metadata, timeouts, cleanup, guest helpers

**Files:** Create `proofs/src/host.rs`, `proofs/src/guest.rs`, `proofs/src/proofs/mod.rs`. Modify `proofs/Cargo.toml` (add `microsandbox = "=0.8.5"`, `rand`, `tempfile`), `proofs/src/main.rs`.

**Interfaces — Produces:** `RunMeta`, `ProofCx`, `timed` as above, plus:

```rust
// host.rs
pub struct Preflight { pub can_run_vms: bool, pub runtime_installed: bool, pub msb_runtime_version: Option<String>,
                       pub os: String, pub arch: String, pub problems: Vec<String> }
pub fn preflight() -> Preflight;                         // inspection only
pub fn preflight_with(kvm_path: &Path, os: &str, arch: &str) -> Preflight;
pub async fn make_cx(out_dir: &Path, fixtures: Fixtures, keep: bool) -> anyhow::Result<ProofCx>;
pub fn proof_homes_root() -> PathBuf;                    // $XDG_STATE_HOME/msb-proofs, else ~/.local/state/msb-proofs
pub fn is_proof_name(name: &str) -> bool;                // ^proof-p[0-9]-[0-9]+-[0-9a-f]{8}-[a-z0-9-]+$
pub async fn cleanup_all() -> anyhow::Result<Vec<String>>;          // every proof home
pub async fn cleanup_run(run_id: &str) -> anyhow::Result<Vec<String>>; // one run: sandboxes, stored secrets, volumes, temp files
pub async fn run_proof(def: &ProofDef, cx: &ProofCx) -> ProofReport; // spawns the proof as a task, joins it, converts a panic into
                                                                     // a common Required `skip("panicked", ...)`, then cleanup_run unless cx.keep

// guest.rs   (sb: &microsandbox::Sandbox; every call goes through `timed`)
pub async fn sh(sb: &Sandbox, script: &str) -> anyhow::Result<(i32, String, String)>;
pub async fn tcp_open(sb: &Sandbox, host: &str, port: u16) -> anyhow::Result<bool>;
pub async fn http_get(sb: &Sandbox, url: &str, headers: &[(&str, &str)]) -> anyhow::Result<Option<(u16, String)>>;
pub async fn file_exists(sb: &Sandbox, path: &str) -> anyhow::Result<bool>;
pub async fn env_value(sb: &Sandbox, var: &str) -> anyhow::Result<Option<String>>;
pub async fn verify_tools(sb: &Sandbox) -> anyhow::Result<Vec<String>>;  // returns the list of missing capabilities
```

`verify_tools` proves, in the pinned image, exactly what the helpers rely on: `sh -c` with `$(( ))`; `nc -z -w 3` returning 0 against a listening port and non-zero against a closed one (both on the guest's own loopback); `wget -S -T 5 -O -` printing a status line the parser reads and sending a custom header; `ps`; reading a file's bytes out through the SDK's filesystem call; and, **inside a real PTY opened with the SDK's attach call** (not a plain exec, where they would report "not a tty"), `tty` printing a `/dev/pts/` path and `stty size` printing two numbers. A missing capability is fixed by changing the helper or the image, not by weakening a check.

`RunMeta` is filled from: `uname` for os, arch and kernel; the installed runtime's reported version; the `microsandbox` crate version compiled in; the proof's image family and its resolved digest; `git rev-parse HEAD` of this repository with `-dirty` appended if the tree has changes; the fixtures mode (`controlled`, `public`, or `none`); whether `--supplementary` was given.

- [ ] **Step 1: Write the failing unit tests** (no VM):

```rust
#[test] fn proof_name_format()                 // cx.name("P0-10","a") starts "proof-p0-10-" and matches is_proof_name
#[test] fn is_proof_name_rejects_user_names()  // "devbox", "proof", "proof-mine", "opencode-demo", "proof-p0-1-zzzzzzzz-a" -> false
#[test] fn preflight_reports_missing_kvm()     // nonexistent kvm path on linux -> problems has "no /dev/kvm: this host cannot run microVMs"
#[test] fn preflight_macos_intel_is_a_problem()// ("macos","x86_64") -> problems has "macOS needs Apple Silicon"
#[test] fn preflight_macos_arm_can_run()       // ("macos","aarch64") -> can_run_vms
#[test] fn homes_are_per_proof_and_under_root()
#[tokio::test] async fn timed_returns_err_naming_the_label_on_timeout() // 10 ms limit on a 1 s sleep -> Err containing the label and "timed out"
#[tokio::test] async fn run_proof_turns_a_panic_into_a_skip()           // a ProofDef whose run panics -> report has check "panicked", Skipped
```

- [ ] **Step 2: Run** `cargo test -p msb-proofs host` — expect failure; implement `host.rs` and `guest.rs`; expect 8 passed.
- [ ] **Step 3: Wire the CLI.** `preflight` prints every field and problem; exit 0 if no problems else 2. `run <id>` / `all`: if preflight has problems, or the image cannot be pulled, or `verify_tools` (run once in a throwaway sandbox) returns anything, every selected proof's report is its full expected inventory with each Required check `Skipped` and the reason; otherwise `run_proof`. Reports go to `proofs/out/<run_id>/<proof>-<os>-<arch>.json`. Exit code: 0 if every verdict is `Pass` or `FallbackVerified`; 1 if any is `Fail`; 3 otherwise. `cleanup` prints what `cleanup_all` removed.
- [ ] **Step 4: Verify here (no KVM).** `cargo run -p msb-proofs -- preflight; echo $?` → the KVM problem line and `2`. `cargo run -p msb-proofs -- all; echo $?` → every proof `Inconclusive`, `3`.
- [ ] **Step 5: Verify on a KVM host.** Add a hidden `smoke` subcommand: create `cx.name("P0-0","smoke")`, assert `sh(sb,"echo ok")` prints `ok`, print `verify_tools` (expect empty), exit **without** cleanup. By hand, in the same home, create a sandbox named `devbox`. Run `msb-proofs cleanup` → lists exactly the smoke sandbox; run again → lists nothing; `devbox` still exists.
- [ ] **Step 6: Commit.** `git add -A && git commit -m "proofs: preflight, metadata, timeouts, cleanup, guest helpers"`.

---

### Task 3: Fixtures, listeners, and the paired-control probe

**Files:** Create `proofs/src/fixtures.rs`, `proofs/src/listener.rs`, `proofs/src/probe.rs`, `proofs/fixtures.example.toml`, `proofs/fixtures.public.toml`. Modify `proofs/Cargo.toml` (add `axum`, `toml`, `rustls`, `tokio-rustls`, `rcgen`, `sha2`).

**Interfaces — Produces:**

```rust
// fixtures.rs
pub struct Fixtures {
    pub mode: String,                 // "controlled" | "public" | "none"
    pub provider_host: String,        // stands in for an LLM provider; HTTPS on 443
    pub provider_sibling_host: String,// another host under the same registrable domain as provider_host
    pub provider_suffix: String,      // that domain with a leading dot, e.g. ".example.net"
    pub control_host: String,         // HTTPS on 443, different registrable domain AND different IPs from provider_host
    pub secret_receiver_url: Option<String>, // an operator-run `msb-proofs receiver` reachable over public HTTPS
    pub secret_receiver_admin_token_file: Option<PathBuf>, // required with secret_receiver_url
}
pub fn load(path: Option<&Path>, public: bool) -> anyhow::Result<Fixtures>;
pub async fn validate(fx: &Fixtures) -> Vec<String>;  // from the host: each host answers on 443; provider and control share no IP;
                                                       // sibling ends with provider_suffix; returns problems

// listener.rs
pub struct Hit { pub path: String, pub authorization: Option<String>, pub peer: SocketAddr, pub body: Vec<u8> }
pub struct Listener { pub port: u16, pub addr: IpAddr }
impl Listener {
    pub async fn start(bind: IpAddr, respond: fn(&Hit) -> (u16, String)) -> anyhow::Result<Listener>;   // port 0
    pub async fn start_on(bind: IpAddr, port: u16, respond: fn(&Hit) -> (u16, String)) -> anyhow::Result<Listener>; // specific port
    pub async fn start_with(bind: IpAddr, router: axum::Router) -> anyhow::Result<Listener>;
    pub fn hits(&self) -> Vec<Hit>;  pub fn clear(&self);
    pub async fn reachable_from_host(&self) -> bool;
    pub async fn stop(self);                               // frees the port
}
pub fn ok_marker(hit: &Hit) -> (u16, String);              // 200, "marker:<port>"

pub struct Receiver { pub listener: Listener, pub ca_pem: String }
pub struct ReceiverLog { pub requests: u32, pub matched: u32, pub mismatched: u32, pub saw_placeholder: u32, pub no_credential: u32 }
#[async_trait] pub trait ReceiverHandle { async fn set_expected(&self, sha256: [u8; 32]) -> anyhow::Result<()>;
                                        async fn log(&self) -> anyhow::Result<ReceiverLog>;  async fn reset(&self) -> anyhow::Result<()>;
                                        fn url(&self) -> String; }   // implemented by Receiver (in process) and RemoteReceiver (HTTP)
impl Receiver {
    // HTTPS with a certificate for host.microsandbox.internal issued by a CA generated for this run.
    // POST /check   -> compares SHA-256 of the bearer value with `expected_sha256`; body is exactly {"matched":true|false}
    // POST /reflect -> returns, verbatim, every request header, the full request target including the query string,
    //                  and the body (used only by the header-scope and reflection tests)
    pub async fn start(expected_sha256: [u8; 32]) -> anyhow::Result<Receiver>;
    pub fn set_expected(&self, sha256: [u8; 32]);
    pub fn log(&self) -> ReceiverLog;
}

// probe.rs
pub struct Probe { pub host: String, pub port: u16, pub label: String }
pub async fn control_sandbox(cx: &ProofCx, proof: &str, allow: &[Probe]) -> anyhow::Result<Sandbox>; // default deny + DNS + exactly `allow`
pub async fn assert_denied(scope: &mut Scope<'_>, id: &str, claim: &str, subject: &Sandbox, control: &Sandbox, probe: &Probe);
pub async fn assert_allowed(scope: &mut Scope<'_>, id: &str, claim: &str, subject: &Sandbox, probe: &Probe);
```

`assert_denied` records: control cannot connect → `skip` ("control could not reach <label>; denial not demonstrated"); control connects and subject does not → `require(.., true, ..)`; subject connects → `require(.., false, ..)`. The detail always states both results.

`msb-proofs receiver --listen <addr> --admin-token-file <path>` runs the same `/check` and `/reflect` handlers in plain HTTP for an operator to put behind their own TLS on a public host. It also serves `PUT /admin/expected` (body: 64 hex characters), `GET /admin/log` (a `ReceiverLog` as JSON) and `POST /admin/reset`, each requiring `Authorization: Bearer <admin token>`; without the right token they return 404. `RemoteReceiver` drives these from the proof process, so the external receiver follows rotation and reports what it saw exactly as the in-process one does. The admin token is never sent into a sandbox.

`sudo msb-proofs host-net up` adds `169.254.169.254/32` to `lo` and starts a tiny HTTP listener there under a pid file; `down` removes both. It refuses to run if a metadata service already answers at that address. The proof runner never changes host networking; it only detects whether something answers there.

`fixtures.public.toml` uses `example.com`, `www.example.com`, `.example.com` and `one.one.one.one`, with no `secret_receiver_url`. `--public-fixtures` loads it and sets `mode = "public"`.

- [ ] **Step 1: Write the failing unit tests** (no VM):

```rust
#[tokio::test] async fn listener_records_hits_on_an_os_chosen_port()  // body "marker:<port>", hits()==1, port != 0
#[tokio::test] async fn two_listeners_get_different_ports()
#[tokio::test] async fn start_on_fails_when_port_is_taken()           // second start_on same port -> Err
#[tokio::test] async fn stop_frees_the_port()                          // stop, then start_on same port succeeds
#[tokio::test] async fn receiver_check_never_returns_the_value()      // POST /check with the right bearer -> body == {"matched":true}; body does not contain the bearer
#[tokio::test] async fn receiver_counts_mismatch_and_placeholder()    // wrong bearer -> mismatched==1; bearer "$MSB_API_KEY" -> saw_placeholder==1
#[test] fn fixtures_reject_sibling_outside_suffix()
#[test] fn fixtures_public_mode_is_labelled()                          // load(None, true).mode == "public"
#[test] fn fixtures_none_when_no_file_and_not_public()                 // mode == "none"
#[tokio::test] async fn reflect_returns_headers_query_and_body()      // POST /reflect?q=Z with X-Other: Y and body B -> response contains Y, "q=Z" and B
#[tokio::test] async fn admin_endpoints_need_the_admin_token()        // no token -> 404; right token -> log JSON; PUT /admin/expected changes what /check matches
```

- [ ] **Step 2: Run** `cargo test -p msb-proofs` for these modules — expect failure; implement; expect 11 passed.
- [ ] **Step 3: Verify `assert_denied` on a KVM host** with a hidden `probe-selftest` subcommand that runs three cases against one host listener `X` and prints the recorded outcome: (a) subject policy denies `X`, control allows → `Pass`; (b) subject policy allows `X` → `Fail`; (c) `X` stopped before probing → `Skipped`. All three must print as stated before any proof is written.
- [ ] **Step 4: Commit.** `git add -A && git commit -m "proofs: fixtures, listeners, TLS receiver, paired-control probe"`.

---

### Task 4: P0-1, a sandbox can reach exactly one host port

**Files:** Create `proofs/src/proofs/p0_1_gateway_port.rs`. Modify `proofs/src/proofs/mod.rs`.

**Interfaces — Produces:** `pub fn gateway_policy(port: u16) -> NetworkPolicy`: default deny; allow DNS; deny metadata; allow the host group on TCP `port` only.

**Setup.** Host listeners: `G` (stand-in gateway, bound to **127.0.0.1 only**), `X` (another host service), `S` (stands in for SSH, so the check never depends on port 22), `L` bound to 127.0.0.1 only, `N` bound to the host's LAN address. Subject sandbox: `gateway_policy(G.port)`. Control sandbox: allows the host group on all ports, the LAN address, the metadata address, and `control_host:443`.

After the host-side `listeners-up` controls, call `clear()` on every listener, so hit counts below reflect guest traffic only.

**Metadata control.** The runner checks whether something answers at `169.254.169.254` from the host (a cloud metadata service, or the listener from `sudo msb-proofs host-net up`). If nothing does, the control fails and `metadata-denied` is `Skipped`.

| Check | Claim | Evidence |
|---|---|---|
| `listeners-up` | `G`, `X`, `S`, `L`, `N` answer from the host | `reachable_from_host` each; then `clear()` |
| `gw-reachable` | the subject reaches `host.microsandbox.internal:<G.port>` with `G` bound to 127.0.0.1 only | 200, body `marker:<G.port>`, exactly one hit on `G` |
| `gw-not-on-lan` | `G` does not answer on the host's LAN address | from the host, connect to `<LAN address>:<G.port>`; refused |
| `other-port-denied` | the subject cannot reach `X` | `assert_denied`; `X.hits()` holds only the control's hit |
| `second-port-denied` | the subject cannot reach `S` | `assert_denied` |
| `lan-denied` | the subject cannot reach `N` on the LAN address | `assert_denied` |
| `metadata-denied` | the subject cannot reach `169.254.169.254:80` | `assert_denied` |
| `public-denied` | the subject cannot reach `control_host:443` | `assert_denied` |
| `loopback-stays-in-guest` | the subject's `127.0.0.1:<L.port>` does not reach the host | `L.hits()` empty after the attempt; `L` answered from the host before `clear()` |
| `bind-wildcard` **O** | only if `gw-reachable` failed: whether a gateway bound to 0.0.0.0 is reachable | a **second** subject with `gateway_policy(G0.port)`, where `G0` is a new listener on 0.0.0.0; record the result. Otherwise record "not needed" |
| `peer-observed` **O** | the peer address `G` sees for the subject | record it |

`gw-reachable` with a loopback-only bind and `gw-not-on-lan` are Required because a gateway that must listen on every interface is reachable from outside the host boundary, which the identity model does not allow. Every probe of a port uses a subject whose policy names that port; no check expects a subject to reach a port its policy does not allow.

- [ ] **Step 1: Implement** `expected`, `gateway_policy` and `run`, registered as `P0-1` per the manifest. The allow-host-on-one-port rule is the `egress(|e| e.tcp().port(p).allow_host())` form in `docs/networking/overview.mdx`.
- [ ] **Step 2: Run on a KVM host:** `msb-proofs run P0-1 --fixtures proofs/fixtures.toml` (after `sudo msb-proofs host-net up` on a host with no metadata service). A passing design shows verdict `Pass` with zero skipped Required checks.
- [ ] **Step 3: Commit.** `git add -A && git commit -m "proofs: P0-1 gateway port reachability"`.

---

### Task 5: P0-4, mandatory rules win; what single-tenant gives up

**Files:** Create `proofs/src/proofs/p0_4_rule_precedence.rs`. Modify `proofs/src/proofs/mod.rs`.

**Interfaces — Produces:** in this file (milestone 3 rewrites it for the server):

```rust
pub enum Dest { Group(String), Domain(String), Suffix(String), Cidr(String) }
pub struct Rule { pub allow: bool, pub dest: Dest, pub tcp_port: Option<u16> }
pub fn mandatory(fx: &Fixtures, gateway_port: Option<u16>) -> Vec<Rule>; // allow DNS gateway; deny metadata; deny Domain(provider_host);
                                                                         // deny Suffix(provider_suffix); deny host except gateway_port
pub fn compile(mandatory: &[Rule], admin: &[Rule]) -> NetworkPolicy;     // mandatory first, then admin, default deny
```

Each case compiles `mandatory(fx, Some(G.port))` plus the admin rules below, starts a subject sandbox, and uses one control sandbox allowing every probed destination. `P` = `provider_host`, `Ps` = `provider_sibling_host`, `C` = `control_host`.

| Case | Admin rules | Control destination that must be reachable |
|---|---|---|
| `allow-public` | allow group `public` | `C:443` |
| `allow-domain` | allow domain `P` 443; allow domain `C` 443 | `C:443` |
| `allow-suffix` | allow suffix `provider_suffix`; allow domain `C` 443 | `C:443` |
| `allow-cidr` | allow each current address of `P` on 443 (IPv4 as /32, IPv6 as /128); the same for each address of `C` | first address of `C` the control sandbox can reach, 443 |
| `allow-host` | allow group `host` | `host.microsandbox.internal:<G.port>` |
| `allow-meta` | allow group `metadata`; allow domain `C` 443 | `C:443` |

| Check | Claim | Evidence |
|---|---|---|
| `compile-order` | every mandatory rule precedes every admin rule; default egress is deny | unit test on the compiled policy's serialized rule order |
| `<case>/control-allowed` (all six) | the case's control destination is reachable from the subject | `assert_allowed` |
| `<case>/provider-denied` (all six) | `P:443` is unreachable from the subject | `assert_denied` |
| `allow-suffix/sibling-denied` | `Ps:443` is unreachable | `assert_denied` |
| `allow-cidr/provider-ip-denied` | each address of `P`, IPv4 and IPv6, is unreachable on 443 by address | `assert_denied` per address. An address the control cannot reach is noted and left out; the check passes if every address the control reached is denied and at least one was tested, and is `Skipped` if none could be |
| `allow-host/other-port-denied` | a second host listener is unreachable | `assert_denied` |
| `allow-meta/metadata-denied` | `169.254.169.254:80` is unreachable | `assert_denied` (same metadata control as Task 4) |
| `order-matters` | with admin rules compiled first, `allow-domain` makes `P:443` reachable | `assert_allowed`. Shows ordering is what decides; if this fails the test proves nothing about precedence |
| `dns-other-resolver-denied` | the subject cannot query a resolver other than the DNS gateway | `assert_denied` to `1.1.1.1:53` TCP, with the control allowing it |
| `rebind-on` | a public name that resolves to a private address is not returned to the guest | resolve `127.0.0.1.nip.io` in the subject; expect failure. Control: the same name resolves from the host. `skip` if it does not |
| `multi-tenant-gateway` **O** | whether `multi-tenant` refuses creation or blocks the gateway | record which |
| `multi-tenant-gaps` **O** | each restriction `multi-tenant` applies (from "Deployment restrictions and operator settings" in `docs/networking/overview.mdx`) and whether this proof showed the server reproducing it | record the list |

If `allow-cidr/provider-ip-denied` fails, a domain deny does not cover the provider's addresses. Record the note: "provider denies must also be compiled to addresses, or gateway templates must not accept CIDR allows."

- [ ] **Step 1: Write the failing unit test** `compile_puts_mandatory_first` for `compile-order`; run it (fail); implement `mandatory` and `compile`; run it (pass).
- [ ] **Step 2: Implement** `expected` and `run`, registered as `P0-4` per the manifest. `validate(fx)` problems make every check `Skipped`.
- [ ] **Step 3: Run on a KVM host:** `msb-proofs run P0-4 --fixtures proofs/fixtures.toml`.
- [ ] **Step 4: Commit.** `git add -A && git commit -m "proofs: P0-4 mandatory rule precedence"`.

---

### Task 6: P0-3, gateway identity isolation

**Files:** Create `proofs/src/proofs/p0_3_identity.rs`. Modify `proofs/src/proofs/mod.rs`.

**Interfaces — Consumes:** `Listener`, `mandatory`, `compile`, `assert_denied`.

**The stand-in gateway.** A struct in this file, `FakeGateway`, that owns one listener per sandbox and a table `port → (sandbox name, generation, sha256(token))`. A request is accepted (200) only if it arrives on a port in the table and its bearer token hashes to that row's value; otherwise 401. `assign(name) -> (port, token)` binds a new listener on 127.0.0.1 (or whatever Task 4 showed is required) and bumps the generation; `revoke(name)` stops the listener and deletes the row. Tokens are 32 random bytes, hex.

**Policies are the real compiled ones:** every sandbox here uses `compile(mandatory(fx, Some(port)), admin)` with `admin = [allow group public]`, the widest policy an admin could write, not `gateway_policy`.

| Check | Claim | Evidence |
|---|---|---|
| `a-own`, `b-own` | each sandbox reaches its own port with its own token | 200 |
| `b-cannot-reach-a-port` | `B` cannot open `A`'s port | `assert_denied` (control: a sandbox allowing the host on all ports) |
| `a-token-on-b-port` | `A`'s token sent from `B` to `B`'s port is refused | 401 |
| `b-cannot-reach-a-directly` | `B` cannot reach `A` over the network | `A` runs `nc -l -p 8080`; `tcp_open(B, <A's guest IP>, 8080)` false. Control: from inside `A`, `127.0.0.1:8080` is open |
| `old-token-after-restart` | after `A` is stopped and started with a new assignment on the **same** port, `A`'s previous token is refused on that port | revoke, `start_on` the same port, new token; old token → 401, new token → 200. `skip` if the port cannot be re-bound after 5 attempts |
| `port-reuse-new-owner` | after `A` is removed, its port `P` is assigned to a new sandbox `C`; `B`, still running, cannot reach `P`; `A`'s old token is refused on `P`; `C`'s token works | `assert_denied` for `B`; 401; 200. Same skip rule |
| `port-reuse-stale-policy` | a sandbox `D` started while it owned `P`, then revoked **without being stopped**, cannot use `P` after `P` is given to `C` | `D` still reaches `P` at the network level (expected, its policy is unchanged); its token → 401. This is the evidence for the production rule in spec 14.3: a port is never reassigned until its previous owner is confirmed stopped |
| `concurrent-starts` | 8 sandboxes started at the same time each reach only their own port | start all eight with one `tokio::join!` over eight futures, so creation overlaps; for all 64 pairs: own → 200, other → `assert_denied` |
| `concurrent-unique-ports` | the 8 assignments are 8 distinct ports and 8 distinct tokens | set sizes |
| `not-on-lan` | no gateway listener answers on the host's LAN address | connect from the host to `<LAN address>:<port>` for each; refused |
| `peer-distinguishes` **O** | whether the peer address differs between sandboxes | record both |

- [ ] **Step 1: Write the failing unit tests** for `FakeGateway` (no VM): right token on right port → 200; right token on another sandbox's port → 401; old token after re-assign on the same port → 401; revoked port → connection refused.
- [ ] **Step 2: Run** them (fail); implement `FakeGateway`; run (4 passed).
- [ ] **Step 3: Implement** `expected` and `run`, registered as `P0-3` per the manifest, no paths declared.
- [ ] **Step 4: Run on a KVM host:** `msb-proofs run P0-3 --fixtures proofs/fixtures.toml`. Only verdict `Pass` lets the server-mode gateway proceed (spec 12.A).
- [ ] **Step 5: Commit.** `git add -A && git commit -m "proofs: P0-3 gateway identity isolation"`.

---

### Task 7: P0-2, restart with changed policy, secrets, environment and credentials

**Files:** Create `proofs/src/proofs/p0_2_restart_reconfig.rs`. Modify `proofs/src/proofs/mod.rs`.

**Background.** In 0.8.5, `sb.modify()` (`docs/sdk/rust/sandbox.mdx`, "SandboxModificationBuilder") lists setters for CPU, memory, env, labels, mounts, ports, workdir and removing a secret, and none for the network policy. Path A is therefore expected to fail on policy; that is a finding.

**Paths.** `declare_path("same-sandbox", Primary)`; `declare_path("volume-and-new-vm", Fallback)`.

Start state (both): policy allows `control_host:443` and gateway port `G1`; env `GW_TOKEN=t1`, `MODE=old`; secret `API_KEY` (random) bound to `control_host`. Write `/workspace/keep.txt` = `v1` and `/root/also.txt`.
Target state: policy allows only gateway port `G2`; env `GW_TOKEN=t2`, `MODE=new`; no secret.

- **same-sandbox:** stop; change what `modify()` with `next_start()` allows, using documented calls only; start.
- **volume-and-new-vm:** `/workspace` is a named volume (`docs/sdk/rust/volumes.mdx`). Stop and remove the sandbox; create a new one with the target configuration and the same volume.

One control sandbox allows `control_host:443`, `G1` and `G2`.

| Check (once per path) | Claim | Evidence |
|---|---|---|
| `before/network` | before the change, `control_host:443` and `G1` are reachable from the subject | `assert_allowed` both. Without this, "gone afterwards" proves nothing |
| `workspace-survives` | `/workspace/keep.txt` reads `v1` | exact match |
| `old-network-gone` | `control_host:443` is unreachable | `assert_denied` |
| `old-gateway-gone` | `G1` is unreachable | `assert_denied` |
| `new-gateway-active` | `G2` is reachable | `assert_allowed` |
| `token-replaced` | `GW_TOKEN` is `t2` in a new shell and `t1` appears nowhere in `/proc/*/environ` | both |
| `env-updated` | `MODE` is `new` | exact match |
| `secret-absent-in-guest` | `API_KEY` is unset | `env_value` is `None` |
| `secret-gone-from-store` | the value is not under the proof home | byte search finds nothing; control: the same search found it before the change |
| `rootfs-survives` **K** | `/root/also.txt` still exists | expected not to hold on `volume-and-new-vm` |
| `policy-setter` **O** (`same-sandbox` only) | which documented call, if any, changes an existing sandbox's policy | record it, or "none in 0.8.5" |

Checks on `same-sandbox` that cannot be attempted because no documented call exists are recorded `require(.., false, "no documented way to change the network policy of an existing sandbox")`, so the path is *failed*, not undecided.

- [ ] **Step 1: Implement** `expected` and `run`, registered as `P0-2` per the manifest.
- [ ] **Step 2: Run on a KVM host:** `msb-proofs run P0-2 --fixtures proofs/fixtures.toml`. `Pass` means the design stands; `FallbackVerified` means the persistent-volume design is adopted; anything else needs an owner decision.
- [ ] **Step 3: Commit.** `git add -A && git commit -m "proofs: P0-2 restart with new configuration"`.

---

### Task 8: P0-5, secret binding, rotation and removal

**Files:** Create `proofs/src/proofs/p0_5_secrets.rs`. Modify `proofs/src/proofs/mod.rs`.

**Rules for this proof.**
1. The real value is never sent anywhere that returns it, except in the one reflection test, which uses a value created for that test alone.
2. **The real value is never passed into the guest by the proof**, not as a command argument, a search pattern, a file or an environment variable. To check that the guest does not hold it, the proof copies data *out* through the SDK (file reads, command output) into the proof process and compares there. Only "found"/"not found" is kept.
3. Claims about what a destination received are proved from that destination's own log, not from what the guest saw.

**Receiver.** First choice: `Receiver::start` on the host, reached at `https://host.microsandbox.internal:<port>`, with the run's CA given to microsandbox as an upstream CA (`upstream_ca_cert` in `docs/sdk/rust/networking.mdx`), TLS interception on, and the policy allowing the host on that port. If microsandbox will not substitute a secret toward the host group, use `fixtures.secret_receiver_url` (an operator-run `msb-proofs receiver` behind public TLS, started with the SHA-256 this run prints). If neither works, every substitution check is `Skipped` and the proof is `Inconclusive`. Record which receiver was used as an Observation.

The secret is 32 random bytes, hex, held only in the proof process; the receiver knows only its SHA-256.

**Second receiver `R2`.** A destination the policy allows but the secret does not. Use whatever the secret's allow-list can distinguish from the first receiver `R1`: a second in-process receiver on another port if allow entries can name a port; otherwise `R1` is the external `secret_receiver_url` and `R2` the in-process one. `R2` is given the same expected hash, so `R2`'s `matched` count shows any delivery of the real value to it. If no such pair can be built, `not-sent-elsewhere` is `Skipped`.

| Check | Claim | Evidence |
|---|---|---|
| `placeholder-in-guest` | the guest env holds a placeholder, not the value | `env_value("API_KEY")` is `Some(p)`, `p` does not contain the value |
| `value-not-in-guest` | the value is nowhere the guest can read | copy out, through the SDK, the contents of `/proc/*/environ`, `/proc/*/cmdline`, and every file under `/etc`, `/.msb`, `/root`, `/tmp`, `/workspace` (cap 64 MiB; exceeding it is a `skip`); search the copied bytes for the value in the proof process. Control: a random marker written into `/tmp` beforehand is found by the same procedure |
| `substituted-at-receiver` | `R1` got the real value | `R1`'s log shows `matched == 1`; the response body was exactly `{"matched":true}` |
| `response-does-not-carry-value` | nothing the guest received contains the value | the guest's captured response does not contain it |
| `not-sent-elsewhere` | a request carrying the placeholder to `R2` does not deliver the value | **receiver-side:** `R2`'s log shows `matched == 0`, and the request either never arrived (`requests` unchanged) or arrived as `saw_placeholder`. Control: a request to `R2` without the placeholder arrives (`no_credential` increases), proving `R2` was reachable |
| `header-scope` | with substitution limited to `authorization`, a placeholder in another header, the query or the body is not substituted | POST `/reflect?q=<placeholder>` to `R1` with the placeholder in `X-Other` and in the body, and **no** `Authorization` header. The reflection (headers, request target, body) is copied out and compared in the proof process: the placeholder appears in all three places and the value in none |
| `reflection-safe` **K** | a destination that reflects the `authorization` header does **not** return the value to the guest | using a second, test-only secret bound to `R1`, POST `/reflect` with the placeholder in `Authorization`; copy the response out and compare. Expected **not to hold**: the response contains the test value. This is the trust requirement of spec 13.4, kept visible in every report |
| `where-stored` **O** | where microsandbox keeps the value on the host, its file mode, and whether it is plaintext | path relative to the home, mode, yes/no |
| `rotate` | after rotation the receiver gets the new value and never the old | `set_expected(new)`; `{"matched":true}`; then a request while expecting the old hash is `{"matched":false}` |
| `rotate-mode` **O** | whether rotation applied live or needed a restart | record |
| `remove-on-stop` | after unbinding and stopping, neither value is under the home | byte search; control: it was found before |
| `remove-on-delete` | after deleting the sandbox, neither value is under the home | byte search |
| `remove-after-crash` | when the launching process is SIGKILLed while the sandbox runs, a new process can remove the stored value | spawn the launcher as a child, kill it, then from the parent stop the sandbox if alive, remove its secret through documented calls, and byte-search the home |
| `remove-after-interrupted-launch` | when the launcher is SIGKILLed during create, any value already stored can be found and removed | kill at 5 delays spread across the measured create duration; after each, list what the home's store holds, remove it, byte-search |
| `reference-binding` | a secret can be bound by reference to a host store entry | create the entry with the SDK's store call, bind with `.source(..)`; `substituted-at-receiver` holds again |
| `literal-persistence` **O** | whether a literal value is ever written to the sandbox's durable configuration in plaintext | search the home's database files immediately after create; record |

- [ ] **Step 1: Implement** `expected` and `run`, registered as `P0-5` per the manifest. Read `docs/sdk/rust/secrets.mdx` first; it distinguishes `value` from `source` and says where each is persisted.
- [ ] **Step 2: Run on a KVM host:** `msb-proofs run P0-5 --fixtures proofs/fixtures.toml`. The proof ends by searching its own captured output and its JSON report for both values and recording the Required check `report-clean` ("neither value appears in the proof's output or report"); it is part of the expected inventory.
- [ ] **Step 3: Commit.** `git add -A && git commit -m "proofs: P0-5 secret binding, rotation, removal"`.

---

### Task 9: P0-6, crash and orphan recovery

**Files:** Create `proofs/src/proofs/p0_6_orphan_recovery.rs`. Modify `proofs/src/proofs/mod.rs`, `proofs/src/main.rs` (hidden subcommand `p0-6-child`).

**The child.** `msb-proofs p0-6-child --home <home> --intent <file> --mode <attached|detached> --name <name>` appends the name to the intent file and fsyncs it **before** calling microsandbox, prints `intent`, calls create (workload `sleep 600`, a `/workspace` volume holding a marker file), prints `created`, waits until the guest answers a command, prints `started`, then sleeps. The parent SIGKILLs it at a chosen moment, then acts as a restarted server through a function in this file:

```rust
pub struct Inventory { pub trusted: bool, pub sandboxes: Vec<(String, String /* state */)>, pub problems: Vec<String> }
pub async fn inventory(home: &Path) -> Inventory;            // trusted == false if listing errored or any state is not definite
pub async fn reconcile(home: &Path, intent: &[String]) -> ReconcileOutcome; // stops and reports everything; never deletes volumes
```

**Death points**, each in both modes: `before-create` (after `intent`); `after-create`; `after-start`; `during-create` (10 kills at delays spread evenly over the create duration measured in a warm-up run); `during-start` (10 kills between `created` and `started`).

| Check | Claim | Evidence |
|---|---|---|
| `<mode>/<point>/intent-recorded` | the intent file names the sandbox | present |
| `<mode>/<point>/inventory-trusted` | after the kill, a new process gets a definite inventory | `trusted`, and the named sandbox is either listed with a definite state or definitely absent |
| `<mode>/<point>/absence-establishable` | the new process can bring the sandbox to "confirmed not running" | after `reconcile`, state is stopped or absent within 30 s, and no process references it |
| `<mode>/<point>/workspace-kept` | the workspace volume and its marker file survive | readable from a fresh sandbox mounting the volume. In the inventory, and Required, only for `after-create`, `after-start` and `during-start`, where create is known to have finished |
| `<mode>/during-create/workspace-state` **O** | for each of the 10 kills, whether the volume existed and whether the marker was readable | record the 10 results; a kill during create may land before the volume exists, so nothing is asserted |
| `delayed-completion` | a create still in flight when the launcher died does not produce a running VM *after* reconciliation reported it absent | after `reconcile`, wait 60 s and take `inventory` again; still not running |
| `reconcile-idempotent` | running `reconcile` three times gives the same end state with no errors | equal outcomes |
| `unknown-detected` | a sandbox created in the home whose name is not in the intent file is found | present in `inventory`, absent from intent |
| `inventory-unavailable` | when the runtime's catalog cannot be read, inventory is reported untrusted, not empty | make the home's catalog unreadable (`chmod 000` on its database, restored afterwards); `trusted == false` and `problems` non-empty |
| `stop-failure-visible` | when a stop does not take effect, reconciliation reports the sandbox as still present | SIGSTOP the VM process so a graceful stop times out; `reconcile` reports it not confirmed gone; then SIGCONT and clean up. `skip` if the VM process cannot be identified |
| `no-untracked-process` | after reconciling every case, no VM process for this home remains | process table scan |
| `vm-survival` **O** | per mode and point, whether the VM outlived its launcher | record |
| `launch-mode-recommendation` **O** | which of attached or detached gives "survives a restart and always enumerable" | record |

`absence-establishable` is what spec 12.C's "keep the reservation until termination is confirmed" depends on; the reservation logic itself is tested in milestone 3.

- [ ] **Step 1: Write the failing unit test** for the pure part: `classify(listing_result) -> trusted?` returns untrusted for an `Err` listing and for a state string outside the SDK's documented set. Run (fail); implement; run (pass).
- [ ] **Step 2: Implement** the child, `inventory`, `reconcile`, `expected` and `run`, registered as `P0-6` per the manifest.
- [ ] **Step 3: Run on a KVM host:** `msb-proofs run P0-6`.
- [ ] **Step 4: Commit.** `git add -A && git commit -m "proofs: P0-6 crash and orphan recovery"`.

---

### Task 10: P0-10, local mode on Linux and Apple Silicon

**Files:** Create `proofs/src/proofs/p0_10_local_mode.rs`. Modify `proofs/src/proofs/mod.rs`.

Local mode's point is seeing sandboxes the person made with plain `msb`. The proof uses a fresh home but creates its "existing" sandbox by running the real `msb` CLI as a subprocess with that home, so the proof process discovers something it did not create.

| Check | Claim | Evidence |
|---|---|---|
| `cli-present` | the `msb` CLI is installed and reports 0.8.5 | `msb --version` |
| `discover` | a sandbox made by `msb create` appears in the SDK's list from another process | name, image, state |
| `config-readable` | its image, CPU, memory, mounts and network settings can be read through documented calls | each field obtained |
| `manage-without-rewrite` | stop then start through the SDK leaves its saved configuration unchanged | `msb inspect` JSON before and after, with volatile fields (timestamps, state, pids) removed; equal. Control: changing an env var with `msb modify` does make them differ |
| `cli-still-works` | after the SDK managed it, `msb exec` on it works | exit 0 |
| `exec` | a command runs in it | `echo ok` → `ok` |
| `files-running` | a file can be written, listed, read back and deleted while running | round trip equal |
| `folder-mount` | a host folder mounted read-write is visible in the guest and a guest write appears on the host | both directions |
| `concurrent-owner` | an attached `msb run -t` session held open by the CLI survives the SDK listing and inspecting it | the CLI process is alive afterwards |
| `home-isolation` | two homes do not see each other's sandboxes or stored secrets | each absent from the other's list and store |
| `files-stopped` **O** | whether files of a stopped sandbox can be read through a supported call, and which | record. Decides spec 13.6 |
| `external-marker` **O** | a reliable way to tell a sandbox the server created from one it did not | record (label, name, or none) |
| `platform-notes` **O** | anything that behaved differently from Linux | record |

Credential isolation beyond `home-isolation` (sessions, API tokens, CLI storage, dashboard caches) is not provable here; it is acceptance criteria in milestones 1, 6 and 7 (spec 13.7).

- [ ] **Step 1: Implement** `expected` and `run`, registered as `P0-10` with the manifest's two approval runs. Nothing branches on platform except notes.
- [ ] **Step 2: Run on a Linux KVM host:** `msb-proofs run P0-10` (no fixtures; the manifest says so).
- [ ] **Step 3: Run on an Apple Silicon Mac:** build there and run `msb-proofs run P0-10`. Also run `msb-proofs run P0-1 --public-fixtures --supplementary` there: supporting evidence for a local gateway on macOS, stored apart and never part of approval.
- [ ] **Step 4: Copy** the Mac's `proofs/out/<run_id>/*.json` into a `mac/` folder beside the Linux run's reports for Task 14.
- [ ] **Step 5: Commit.** `git add -A && git commit -m "proofs: P0-10 local mode compatibility"`.

---

### Task 11: P1-7, OpenCode against a gateway

**Files:** Create `proofs/src/proofs/p1_7_opencode.rs`. Modify `proofs/src/proofs/mod.rs`.

A fake OpenAI-compatible gateway in the proof process (`Listener::start_with`): `POST /v1/chat/completions`, bearer required. It serves a scripted two-turn conversation over server-sent events: turn 1 is a tool call to run a shell command writing `proof-ok` to `/workspace/out.txt`; turn 2, after the tool result arrives, is the text `done` with a `usage` object in the final chunk. It records every request.

Sandbox: `node:24-bookworm-slim` by digest, 2 CPUs, 2 GiB; policy `gateway_policy(G.port)` plus `registry.npmjs.org:443` (only because this proof installs OpenCode at start; the real template uses a prebuilt image). Install `opencode-ai@1.18.4` with a 600 s timeout. Configure it by file and environment only, with base URL `http://host.microsandbox.internal:<G.port>/v1` and the session token as its key. Run one non-interactive prompt with a 180 s timeout.

| Check | Claim | Evidence |
|---|---|---|
| `install` | OpenCode installs | exit 0 |
| `noninteractive-config` | it accepts a custom base URL and key with no prompt | the run does not block on input |
| `reaches-gateway` | its request arrives with the token | a recorded request with the right bearer |
| `streamed-tool-call` | it executes the streamed tool call | `/workspace/out.txt` contains `proof-ok` |
| `second-turn` | it returns the tool result and accepts the answer | a second recorded request containing a tool-result message; exit 0 |
| `works-with-only-gateway` | it completes with nothing reachable but the gateway (and npm for install) | the run succeeded under this policy |
| `bad-token` | a 401 surfaces as an error, not a hang | non-zero exit within 60 s |
| `mid-stream-cut` | a dropped stream ends the run, not a hang | exit or error within 60 s |
| `max-tokens-honoured` | when the gateway lowers `max_tokens` before forwarding, OpenCode still completes | rerun with the fake gateway truncating at a small bound and finishing with `finish_reason: "length"`; no crash. Needed by spec 13.3 |
| `config-used` **O** | the exact config file path and contents (token replaced by `<token>`) | record |
| `request-shape` **O** | request path, whether `stream` is true, tool definition keys | record |
| `usage-requested` **O** | whether it sets `stream_options.include_usage` | record |
| `denied-attempts` **O** | destinations it tried that were denied, from its stderr | record |

- [ ] **Step 1: Implement** the fake gateway, `expected` and `run`, registered as `P1-7` per the manifest. Find OpenCode's non-interactive command and config format from its own `--help` inside the sandbox.
- [ ] **Step 2: Run on a KVM host:** `msb-proofs run P1-7`.
- [ ] **Step 3: Commit.** `git add -A && git commit -m "proofs: P1-7 OpenCode through a gateway"`.

---

### Task 12: P1-8, interactive terminal with resize

**Files:** Create `proofs/src/proofs/p1_8_terminal.rs`. Modify `proofs/src/proofs/mod.rs`, `proofs/Cargo.toml` (add `tokio-tungstenite`; axum `ws` feature).

An axum WebSocket endpoint in the proof process relays between a WebSocket client (also in the proof process) and a PTY attached to a sandbox shell through the SDK's attach calls (`docs/sdk/rust/execution.mdx`: `attach_with`, `resize`, `write_stdin`, `recv`). Binary frames are terminal bytes; a text frame `{"cols":N,"rows":M}` is a resize. Every wait has a timeout: 5 s for expected output unless stated.

| Check | Claim | Evidence |
|---|---|---|
| `attach` | a PTY shell attaches to a running sandbox | prompt bytes within 5 s |
| `is-tty` | the guest side is a terminal | `tty` prints a `/dev/pts/` path |
| `echo` | input is echoed and executed | `echo hi-$((1+1))` → `hi-2` |
| `size-initial` | initial size is as requested | `stty size` → `24 80` |
| `resize` | a resize message changes the guest's size | after `{"cols":132,"rows":43}`, `stty size` → `43 132` |
| `ctrl-c` | byte 0x03 interrupts `sleep 100` | prompt within 2 s |
| `detach-reattach` | closing the WebSocket leaves a background job alive and a second attach works | a `sleep 300 &` from session 1 is in `ps` from session 2 |
| `two-sessions` | two simultaneous attachments are independent | a marker typed in one never appears in the other |
| `idle-120s` | an attachment idle for 120 s still works | `echo` passes after the wait. The 30-minute requirement is tested in milestone 6 |
| `exit-status` | the relay learns the shell's exit code | `exit 7` → 7 |
| `attach-while-stopped` **O** | what attaching to a stopped sandbox does | record (error, or auto-start) |

- [ ] **Step 1: Implement** the relay, `expected` and `run`, registered as `P1-8` per the manifest.
- [ ] **Step 2: Run on a KVM host:** `msb-proofs run P1-8`.
- [ ] **Step 3: Commit.** `git add -A && git commit -m "proofs: P1-8 terminal relay"`.

---

### Task 13: P2-9, denied-connection feed

**Files:** Create `proofs/src/proofs/p2_9_denied_feed.rs`. Modify `proofs/src/proofs/mod.rs`.

A sandbox with a deny-default policy makes five attempts: TCP to `control_host:443`; HTTPS to `provider_host`; a DNS query for a denied name; TCP to the host on a non-allowed port; a request carrying a secret placeholder to a non-allowed host. For each, look for a record of the denial in every documented source: `sb.logs()`, metrics, and the builder's `log_level()` at each level. A control sandbox allowing each destination confirms each attempt would otherwise succeed; an attempt whose control fails is `Skipped`.

Paths: `declare_path("default-level", Primary)`; `declare_path("debug-level", Fallback)`.

| Check (per path) | Claim | Evidence |
|---|---|---|
| `<attempt>/visible` (five) | the denial is reported with destination and port | a matching line or event |
| `structured` | denials arrive as typed events or JSON with destination fields, not free text | parse without regular expressions on message text |
| `per-sandbox` | with two sandboxes running, each denial appears only in the right one's feed | checked both ways |
| `secret-violation-visible` | the secret violation is reported with the secret's name and not its value | present; byte search for the value in the feed finds nothing |
| `debug-volume` **O** (`debug-level`) | bytes logged at debug level over 60 s idle and over the five attempts | record |

Decision rule: `Pass` → the denied-connections view ships as designed; `FallbackVerified` → it ships only if the owner accepts `debug-volume`; otherwise the first version shows secret violations and gateway refusals only.

- [ ] **Step 1: Implement** `expected` and `run`, registered as `P2-9` per the manifest.
- [ ] **Step 2: Run on a KVM host:** `msb-proofs run P2-9 --fixtures proofs/fixtures.toml`.
- [ ] **Step 3: Commit.** `git add -A && git commit -m "proofs: P2-9 denied connection feed"`.

---

### Task 14: Results matrix and decision record

**Files:** Modify `proofs/src/main.rs` (`report`). Create `docs/proofs/RESULTS.md`, `docs/proofs/DECISIONS.md`.

**Interfaces — Produces:**

```rust
pub struct Loaded { pub reports: Vec<ProofReport>, pub warnings: Vec<String> }
pub fn load_reports(dir: &Path) -> Loaded;                    // recurses one level (for mac/)
pub fn completeness(reg: &[ProofDef], loaded: &Loaded, fx: &Fixtures) -> Vec<String>;
// Judged against the manifest, over approval reports only (supplementary ones are listed, never judged).
// One line per problem:
//  - an approval run in the manifest with no report;
//  - two reports for the same (proof, os, approval): duplicates are rejected, never merged;
//  - a report containing the same check id twice in the same path;
//  - a report whose `missing()` or `unexpected()` is non-empty;
//  - on one os: differing run ids, runtime versions, SDK versions or proofs commits;
//  - on one os: differing image digests within the same image family;
//  - a report whose fixtures_mode does not meet its RunSpec (Controlled needs "controlled";
//    AnyDeclared needs "controlled" or "public"; NotUsed accepts anything);
//  - a proofs_commit ending "-dirty".
```

- [ ] **Step 1: Write the failing tests** (no VM):

```rust
#[test] fn bad_json_file_is_a_warning_not_a_crash()
#[test] fn missing_proof_report_is_a_completeness_problem()        // registry has P0-1..; dir lacks P0-3 -> problem names P0-3 linux
#[test] fn missing_mac_report_for_p0_10_is_a_problem()
#[test] fn missing_required_check_is_a_completeness_problem()
#[test] fn mixed_digests_within_a_family_is_a_problem()              // two alpine reports, different digests
#[test] fn different_families_may_differ()                           // alpine vs node digests -> no problem
#[test] fn public_fixtures_where_controlled_is_needed_is_a_problem() // P0-4 linux with "public"
#[test] fn no_fixtures_is_fine_where_not_used()                      // P0-10 with "none" -> no problem
#[test] fn supplementary_reports_are_not_judged()                    // mac P0-1, public, supplementary -> no problem, listed separately
#[test] fn duplicate_report_is_a_problem()
#[test] fn duplicate_check_id_is_a_problem()
#[test] fn dirty_commit_is_a_problem()
#[test] fn complete_clean_run_has_no_problems()
```

- [ ] **Step 2: Run** (fail); implement `load_reports`, `completeness` and `report --run <run_id>`; run (13 passed). `report` writes `docs/proofs/RESULTS.md` (reproducibility block, summary, per-proof tables, then a **Completeness** section listing every problem or "complete", then a **Supplementary evidence** section), and exits 0 only if completeness is clean and every mandatory proof's approval verdicts are `Pass` or `FallbackVerified`.
- [ ] **Step 3: Full run on the KVM host,** from a clean tree at a single commit: as an unprivileged account: `sudo msb-proofs host-net up` (only if the host has no metadata service), then `msb-proofs cleanup && msb-proofs all --fixtures proofs/fixtures.toml`, then `sudo msb-proofs host-net down`; add the Mac's reports (Task 10 Step 4); `msb-proofs report --run <run_id>`. Then `msb-proofs cleanup` must list nothing, and no listener port, `lo` address or temporary file from the run may remain.
- [ ] **Step 4: Write `docs/proofs/DECISIONS.md`.** One section per proof with exactly these headings:
  - **Result:** verdict per platform; failed and skipped Required checks; known limits that did not hold.
  - **What it means for the design:** the spec sections affected.
  - **Decision:** taken from the harness verdict, with no further rule: `Pass` → "design stands"; `FallbackVerified` → "fallback adopted: <the selected path>"; `Fail` or `Inconclusive` → "owner decision required".
  - **Changes to carry into later milestones:** concrete edits to the spec and roadmap.

  P0-1 and P0-3 declare no fallback path, so for them anything but `Pass` is "owner decision required" by the same rule (spec 12.A). Where a fallback was selected while the primary was skipped rather than failed, say so: the primary was not disproved. P0-10's `files-stopped` observation decides spec 13.6. P2-9 follows its own decision rule. End with **Runtime trait implications**: what P0-6, P0-10 and P1-8 showed the `runtime` trait must expose (launch mode, enumeration and trust of inventory, confirmed absence, terminal attach, telling external sandboxes apart, file access while stopped).
- [ ] **Step 5: Commit.** `git add -A && git commit -m "proofs: results matrix and decision record"`.
- [ ] **Step 6: Hand `RESULTS.md` and `DECISIONS.md` to the owner.** Milestones 3 to 9 do not start until the owner signs off the decision record. Apply the agreed changes to the spec as revision 3 and to the roadmap before writing the milestone 3 plan.
