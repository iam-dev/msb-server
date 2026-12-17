# Milestone 0, Tasks 1–3: execution notes

These notes record what happened when Tasks 1–3 of the technical-proofs plan were built, and they amend that plan for Tasks 4–14. Where a ruling below differs from the plan, the ruling is what the code does.

State: branch `m0-technical-proofs`, 130 unit tests passing, built on a machine with no `/dev/kvm`. Nothing that needs a microVM has run.

## Changes after the review of pull request 1

Three findings from the review were fixed on this branch (127 unit tests passing):

- **Ambiguous marker answers.** A `Marker` probe that got an HTTP answer which is neither the exact marker nor the gateway's own denial (a truncated or foreign body, an unexpected status, a 403 that is not gateway-shaped) is now "could not evaluate", never "did not connect". "Did not connect" is claimed only on positive evidence: no bytes from the peer, or a 403 shaped exactly like the gateway's denial.
- **Subject connections always fail.** `decide_denied` checks the subject first. A subject that saw bytes from the real peer is a Fail whatever the control probes did. This closes the item these notes previously deferred to Task 4.
- **Host-net rollback keeps ownership.** When `host-net up` fails after adding the address, the state file is removed only once the address is confirmed gone. If removing the address fails, the record is kept (address ours, no listener) so `host-net down` can still undo it, and the error reports both the original failure and the rollback failure.

### Second review round

Three more findings, from running the checks in a cloud environment (130 unit tests passing):

- **Alpine capability checks.** Alpine 3.22's busybox 1.37 `nc` exits 1 on a refused connection and prints nothing, which the classifier treated as unrecognised. A raw probe with no bytes back and a failing `nc` is now "did not connect"; a tool that rejected its options is "could not evaluate". The `wget --help` check is gone: busybox accepts `--no-check-certificate` without listing it, and the HTTPS closed-port case already exercises the option.
- **HTTPS 403.** busybox `wget` prints only the status line of an error response, never its headers, so the gateway's own denial cannot be told from a 403 sent by the real peer. Any 403 to an `Https` probe is now "could not evaluate". Consequence for fixtures: the provider and control hosts must not answer `GET /` with 403.
- **Marker probe now uses raw HTTP over `nc`** instead of `wget`, for the same reason: the whole response is visible, so the gateway's denial (403 with exactly its four headers) is positively identified as "did not connect", and anything else that is not the exact marker is "could not evaluate". Verified with busybox 1.36.1 on the build host against local servers; not yet run under Alpine's 1.37 in a guest.
- **Cleanup.** Only a proof root that does not exist counts as empty. A root or entry that cannot be listed or inspected is an error, so `cleanup` no longer reports success for homes it could not see.

Still required before merge, and not possible on the build machine (no `/dev/kvm`): `smoke` then `cleanup` twice; all five `probe-selftest` cases; `host-net up` and `down` on a disposable host, including a forced rollback failure. Record the results here.

## Rulings made during execution

- Ruling: controller ran `git init`, committed docs on main (9246718), branched m0-technical-proofs; Task 1 skips git init and extends the existing .gitignore — branch guard forbids work on main — none if wrong.
- Ruling: Task 2 creates proofs/src/fixtures.rs holding only `struct Fixtures` (fields per Task 3) and `Fixtures::none()` (mode "none", empty strings, None); Task 3 adds load/validate/files to it — Task 2 cannot compile otherwise — trivial move if wrong.
- Ruling: Task 2 registers all ten manifest entries (ids, mandatory, image_family, runs per the manifest table) with `expected` returning an empty Vec and `run` returning a report with no checks (verdict Inconclusive by rule 5); later tasks replace each — needed for Task 2 Step 4's stated output — later tasks overwrite, no cost.
- Ruling: Task 3 may add `async-trait` — plan uses #[async_trait] — none.
- Ruling: steps marked "on a KVM host" (Task 2 Step 5, Task 3 Step 3) are implemented but NOT RUN here; reports must say so — no /dev/kvm — they run with Task 4+ on a KVM host.
- Ruling: verify_tools' PTY check uses the exec builder's `.tty(true)` (a real guest PTY, no host terminal needed) instead of Sandbox::attach; attach stays the subject of P1-8 only — the plan's intent was "a real PTY, not a plain exec", and proofs must be runnable non-interactively/CI — if wrong, P1-8 itself still exercises attach and will show the difference.
- Ruling: probes succeed only on bytes from the real peer (Probe gets a kind: Marker/Https/RawTcp; three-way result; control probed before and after the subject) — the plan's `nc -z` is unsound under 0.8.5 domain rules per SDK source — costs a plan amendment for Tasks 4-13 (they must use the new probe); unverified on KVM.
- Ruling: verdict is Inconclusive for any check or expected check on an undeclared path and for any unexpected Required check — plan's rule was silent and a typo could turn a Fail into Pass — every proof must declare its paths and list all Required checks in its inventory.
- Ruling: local_ctx also requires effective secret store = File and profile = SingleTenant; runtime path pinned once for preflight and proofs — isolation/reproducibility — a host with managed config makes runs Inconclusive until the operator removes the override.
- Ruling: report dir defaults to ./proofs/out (flag --out); commit embedded at build time — binary is copied to a KVM host — none.
- Ruling: ProofDef gains `title`; Scope gains skip_kind; control_sandbox_as + any-port host allow; sandbox_with pub — needed by Tasks 4-13 — interface additions only.
- Ruling: host-net identifies its listener by pid+start time, refuses on existing address/route evidence, moves to host_net.rs — operator-host safety — stricter refusal may need an operator override later.
- Ruling: sandbox create keeps PULL_LIMIT (600 s) because each proof home has its own image cache — plan said 120 s for create — slower failure detection.
- Ruling: OPEN, load-bearing — decide_denied (probe.rs:109-121) records a subject that connected (real peer bytes) as Skipped when a control probe failed; it must be Fail regardless of the control. My own ruling text caused this ordering. No second fix wave per process: Task 4's first step is to test is_connected(subject) first, with a unit test — never a false Pass meanwhile (Skipped => Inconclusive) — a real breach would read as a skip until fixed.

## Not run (needs a KVM host)

- Task 2 Step 5 (`smoke`, then `cleanup` twice with a hand-made `devbox`).
- Task 3 Step 3 (`probe-selftest`, now five cases a–e).
- `host-net up` and `host-net down` (never run anywhere; they change host networking and need root).
- Every guest-side behaviour: `verify_tools`, the probe scripts under the image's busybox, pull by digest, kill then remove, removing a home during VM shutdown, the gateway reaching listeners bound to host loopback, DNS and replies under default deny.

- Task 2: cannot-verify (needs KVM host): Step 5 sequence; busybox flags in verify_tools; pull by repo@digest; remove right after kill; remove_dir_all of a home during VM shutdown.
- Task 3: cannot-verify (needs KVM host): probe-selftest a/b/c; gateway reaching host-127.0.0.1 listeners via Host group; DNS to Host group port 53; default_deny ingress vs replies; domain allow rule on raw TCP; host-net up/down.

## Notes for the remaining tasks

- node:24-bookworm-slim lacks busybox wget/nc (P1-7 image needs its own tool set); P0-4 multi-tenant step needs its own context constructor; host-net up refuses on a zeroconf 169.254.0.0/16 link route (no --force); probe helper wall clock 10 s vs plan 5 s.

## Deferred minor findings

- Task 1: minor (deferred): blanket #![allow(dead_code)] in harness.rs — scope it or remove once used.
- Task 1: minor (deferred): Required check tagged with an undeclared path is counted but not rendered in the Required table.
- Task 1: minor (deferred): reproducibility block uses only the first report's RunMeta (mixed platforms/runs lose metadata).
- Task 1: minor (deferred): cell() does not escape backslashes.
- Task 1: minor (deferred): TDD RED step skipped; no render test for Missing/Unexpected lines or an Undecided path.
- Task 2: minor (deferred): skipped reports carry image_family "alpine" for every proof (host.rs skipped_inventory).
- Task 2: minor (deferred): ProofCx::name does not validate role -> a bad role makes an uncleanable sandbox.
- Task 2: minor (deferred): guest helpers accept host/url starting with '-'.
- Task 2: minor (deferred): check_wget searches all stderr for the header, not only the request part.
- Task 2: minor (deferred): Image::get_local not wrapped in timed.
- Task 2: minor (deferred): test cleanup_run_with_no_matching_home_removes_nothing runs against the real proof_homes_root().
- Task 2: minor (deferred): exit code 2 overloaded (usage errors vs preflight problems).
- Task 2: minor (deferred): report dir and git repo path come from env!(CARGO_MANIFEST_DIR) -> wrong on a KVM host running a copied binary.
- Task 2: minor (deferred): module-wide #![allow(dead_code)] in guest.rs, fixtures.rs; tcp_open treats exit 127 as closed; proc-macro-error2 future-incompat notice.
- Task 2: minor (deferred): local_ctx accepts a config home that is a subdirectory of the requested home; doubled blank line host.rs.
- Task 3: minor (deferred): host-net up refuses on a 1 s TCP connect only.
- Task 3: minor (deferred): assert_denied probes control once before subject; re-probe control after.
- Task 3: minor (deferred): nc non-zero exit (incl. 127/DNS failure) counts as "did not connect" in subject.
- Task 3: minor (deferred): control_policy test relies on Debug text and rule count.
- Task 3: minor (deferred): sandbox create uses PULL_LIMIT 600 s vs plan's 120 s create limit.
- Task 3: minor (deferred): host-net code lives in listener.rs (~150 lines); move to host_net.rs.
- Task 3: minor (deferred): operator receiver has no header-read timeout / connection cap.
- Task 3: minor (deferred): ok_marker reads a thread-local (meaningless outside recorder); validate contacts public hosts even when all fixture-needing proofs are already skipped.
- Task 3: minor (deferred): host-net down not repeatable if address already removed by hand (state kept, ip del fails).
- Task 3: minor (deferred): state file written non-atomically; crash between ip add and state write leaves a stray address.
- Task 3: minor (deferred): down after binary rebuild orphans the root listener (exe mismatch) yet removes state.
- Task 3: minor (deferred): pid file is now redundant bookkeeping.
- Final: minor (deferred): post-abort task.await in run_proof has no limit (host.rs:609).
- Final: minor (deferred): inventory_report never declares paths, so skipped reports of path-scoped proofs render "undeclared path" sections.
- Final: minor (deferred): Marker probe treats any non-marker HTTP answer as "not connected" (should be Err unless gateway-shaped 403).
- Final: minor (deferred): Https no-status branch matches "ssl"/"tls" inside hostnames; deferred-accept HTTPS path unproven in the image.
- Final: minor (deferred): real-SDK local_ctx test reads the operator's config/env (not hermetic).
- Final: minor (deferred): cleanup refuses all proof homes when operator env/managed policy selects keyring or multi-tenant.
- Final: minor (deferred): finish() returns 2 on a write error even when a verdict was Fail; garbage host-net state file left in place.

## Public interfaces added or changed (exact signatures)

`guest.rs`
```rust
pub enum ProbeKind { Marker, Https, RawTcp }                       // Clone, Copy, Debug, PartialEq, Eq
pub struct Seen { pub connected: bool, pub evidence: String }      // Clone, Debug, PartialEq, Eq
pub const PROBE_HELPER_LIMIT: Duration;                            // 10 s
pub fn probe_script(kind: ProbeKind, host: &str, port: u16) -> anyhow::Result<String>;
pub fn classify_probe(kind: ProbeKind, port: u16, code: i32, stdout: &str, stderr: &str) -> std::result::Result<Seen, String>;
pub async fn probe(sb: &Sandbox, kind: ProbeKind, host: &str, port: u16) -> std::result::Result<Seen, String>;
// removed: pub async fn tcp_open(sb: &Sandbox, host: &str, port: u16) -> Result<bool>
// http_get: url starting with '-' or containing a quote / line break is refused
```
`probe.rs`
```rust
pub use crate::guest::ProbeKind;
pub const HOST_ALIAS: &str = "host.microsandbox.internal";        // was private
pub struct Probe { pub host: String, pub port: u16, pub label: String, pub kind: ProbeKind }
impl Probe {
    pub fn new(kind: ProbeKind, host: impl Into<String>, port: u16, label: impl Into<String>) -> Probe;
    pub fn host_listener(port: u16, label: impl Into<String>) -> Probe;   // Marker, HOST_ALIAS
    pub fn https(host: impl Into<String>, label: impl Into<String>) -> Probe;   // port 443
    pub fn raw_tcp(host: impl Into<String>, port: u16, label: impl Into<String>) -> Probe;
}
pub enum Allow { Probe(Probe), HostAnyPort }                       // + impl From<Probe> for Allow
pub type Reach = std::result::Result<Seen, String>;                // was Result<bool, String>
pub fn decide_denied(control_before: &Reach, subject: &Reach, control_after: &Reach, label: &str) -> Decision;
pub fn decide_allowed(subject: &Reach, label: &str) -> Decision;
pub async fn assert_denied(scope: &mut Scope<'_>, id: &str, claim: &str, subject: &Sandbox, control: &Sandbox, probe: &Probe); // unchanged signature; probes control twice
pub async fn assert_allowed(scope: &mut Scope<'_>, id: &str, claim: &str, subject: &Sandbox, probe: &Probe); // unchanged
pub fn policy_allowing(allow: &[Allow]) -> anyhow::Result<NetworkPolicy>;
pub fn control_policy(allow: &[Probe]) -> anyhow::Result<NetworkPolicy>;                 // unchanged
pub async fn sandbox_with(cx: &ProofCx, proof: &str, role: &str, policy: NetworkPolicy) -> anyhow::Result<Sandbox>; // now pub
pub async fn control_sandbox_as(cx: &ProofCx, proof: &str, role: &str, allow: &[Allow]) -> anyhow::Result<Sandbox>;
pub async fn control_sandbox(cx: &ProofCx, proof: &str, allow: &[Probe]) -> anyhow::Result<Sandbox>; // unchanged
pub async fn selftest(out_base: &Path) -> anyhow::Result<i32>;    // took no argument
```
`harness.rs`
```rust
impl Scope<'_> { pub fn skip_kind(&mut self, kind: Kind, id: &str, claim: &str, why: impl Into<String>); }
impl ProofReport {
    pub fn undeclared_paths(&self, expected: &[Expected]) -> Vec<String>;
    pub fn failed_required(&self) -> Vec<String>;
    // verdict(): new well-formedness step before rule 1 (see C2)
}
```
`host.rs`
```rust
pub const PROOF_DEADLINE: Duration;                                 // 30 min
pub struct Preflight { /* … */ pub msb_path: Option<PathBuf>, /* … */ } // new field
pub struct PinnedRuntime { pub msb_path: PathBuf, pub libkrunfw_path: PathBuf, pub version: Option<String> }
impl PinnedRuntime { pub fn describe(&self) -> String; }
pub fn pinned_runtime() -> std::result::Result<&'static PinnedRuntime, String>;
pub fn check_isolation(store: &SecretStoreStatus, profile: Option<DeploymentProfile>, home: &Path) -> anyhow::Result<()>;
pub fn proofs_commit() -> String;                                   // was private async
impl ProofCx { pub fn name(&self, proof: &str, role: &str) -> String; } // lowercases role, panics on non-proof name
// local_ctx(home): additionally enforces I1 and (when pinned) I2
// run_proof(def, cx): deadline, def-derived title/family, "cleanup ran" note
// cleanup_*: kept homes reported as "<home>: home kept: foreign entries …"
```
`host_net.rs` (new module; moved from listener.rs)
```rust
pub const METADATA_ADDR: &str; pub const HOST_NET_STATE_FILE: &str; pub const STAND_IN_BODY: &str = "marker:80";
pub async fn metadata_service_answers() -> bool;
pub fn decide_up(answers: &[bool], recorded: Option<&HostNetState>, route: Result<(), String>) -> Result<(), String>;
pub fn metadata_route_problem(addr_show: &str, route_get: Result<&str, &str>, route_match: &str) -> Result<(), String>;
pub struct HostNetState { pub address_added: bool, pub pid: Option<u32>, pub start_time: Option<u64> };
pub fn render_state(&HostNetState) -> String; pub fn parse_state(&str) -> Option<HostNetState>;
pub fn read_state_file(&Path) -> Option<HostNetState>; pub fn write_state_file(&Path, &HostNetState) -> anyhow::Result<()>;
pub fn remove_state_file(&Path) -> anyhow::Result<bool>;
pub fn parse_start_time(stat: &str) -> Option<u64>;
pub fn is_listener(argv: &[String], recorded_start: Option<u64>, current_start: Option<u64>) -> bool;
pub struct DownActions { pub delete_address: bool, pub kill_pid: Option<u32>, pub notes: Vec<String> };
pub fn decide_down(state: Option<&HostNetState>, listener_is_ours: bool) -> DownActions;
pub fn address_already_gone(stderr: &str) -> bool;
pub fn host_net_router() -> axum::Router;
pub async fn host_net_up() -> anyhow::Result<()>; pub async fn host_net_down() -> anyhow::Result<()>; pub async fn host_net_serve() -> anyhow::Result<()>;
// removed: HOST_NET_PID_FILE, read_pid_file, write_pid_file, remove_pid_file, process_matches
```
`listener.rs`
```rust
impl Listener { pub async fn start_with_on(bind: IpAddr, port: u16, router: Router) -> anyhow::Result<Listener>; }
// Hit: Debug is manual (authorization redacted, body_len); RemoteReceiver::new refuses non-loopback http
```
`proofs/mod.rs`
```rust
pub struct ProofDef { pub id: &'static str, pub title: &'static str, /* rest unchanged */ }
```
`main.rs` CLI: global `--out <dir>` (default `proofs/out`); `preflight` prints `msb_path:`; run/all exit 2
if any report could not be written.

