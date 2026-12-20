"""Exercise the acceptance runner with stand-ins for every live executable."""

import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import live_acceptance as live


FAKE = '''#!/usr/bin/env python3
import json
import os
from pathlib import Path
import sys

program = Path(sys.argv[0]).name
args = sys.argv[1:]
case = os.environ.get("FAKE_CASE", "")
state = Path(os.environ["XDG_STATE_HOME"])
with Path(os.environ["FAKE_CALLS"]).open("a") as trace:
    trace.write(json.dumps([program, args, str(state)]) + "\\n")
if program == "git":
    if args[0] == "rev-parse":
        print("a" * 40)
    elif case == "dirty":
        print(" M from-fixture.txt")
    sys.exit(0)

print("test-only-credential", file=sys.stderr)
if program == "contract-fake":
    test = args[args.index("--exact") + 1]
    if case == "zero-tests":
        print("running 0 tests")
    else:
        print("running 1 test")
        print(f"test {test} ... ok")
    print("test-only-credential")
    sys.exit(0)

if args == ["preflight"]:
    print("os: linux\\ncan_run_vms: true\\nruntime_installed: true")
    print("msb_runtime_version:", "wrong" if case == "wrong-runtime" else "0.8.5")
    sys.exit(2 if case == "preflight" else 0)
if args == ["cleanup"]:
    flag = state / "pending"
    if case == "cleanup" and flag.exists():
        print("removed proof-previous")
        sys.exit(0)
    flag.unlink(missing_ok=True)
    print("nothing to remove")
    sys.exit(0)
if args[0] == "all":
    run = Path(args[args.index("--out") + 1]) / "a1b2c3d4"
    run.mkdir()
    (state / "pending").touch()
    ids = ["P0-1", "P0-2", "P0-3", "P0-4", "P0-5", "P0-6", "P0-10", "P1-7", "P1-8", "P2-9"]
    for proof in ids[:-1] if case == "missing-report" else ids:
        meta = {"run_id": run.name, "os": "linux", "arch": "x86_64",
                "fixtures_mode": "controlled", "supplementary": False,
                "proofs_commit": ("b" if case == "mixed-commit" else "a") * 40,
                "msb_sdk_version": "0.8.5", "msb_runtime_version": "0.8.5"}
        (run / f"{proof}-linux-x86_64.json").write_text(json.dumps({"proof": proof, "meta": meta}))
    sys.exit(3 if case == "inconclusive" else 0)
sys.exit(50)
'''


class LiveAcceptanceTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.out = self.root / "operator bundle"
        self.trace = self.root / "calls.jsonl"
        bin_dir = self.root / "bin"
        bin_dir.mkdir()
        for name in ("git", "msb-proofs-fake", "contract-fake"):
            path = bin_dir / name
            path.write_text(FAKE)
            path.chmod(0o700)
        token = self.root / "receiver.token"
        token.write_text("test-only-credential\n")
        token.chmod(0o600)
        self.fixtures = self.root / "controlled fixtures.toml"
        self.fixtures.write_text(
            'provider_host = "api.fixture.example"\n'
            'provider_sibling_host = "alt.fixture.example"\n'
            'provider_suffix = ".fixture.example"\n'
            'control_host = "control.fixture.invalid"\n'
            'secret_receiver_url = "https://receiver.fixture.invalid"\n'
            'secret_receiver_admin_token_file = "receiver.token"\n'
        )
        self.argv = [
            "--run-live", "--fixtures", str(self.fixtures), "--out", str(self.out),
            "--proofs-bin", str(bin_dir / "msb-proofs-fake"),
            "--contract-bin", str(bin_dir / "contract-fake"),
        ]
        self.env = {
            "PATH": f"{bin_dir}:{os.environ['PATH']}", "FAKE_CALLS": str(self.trace),
            "XDG_STATE_HOME": str(self.root / "operator-state"),
        }

    def run_live(self, case="", *, elapsed=1800, argv=None, euid=1000):
        times = iter((0, elapsed, 0, elapsed))
        stream = io.StringIO()
        with (
            patch.dict(os.environ, self.env | {"FAKE_CASE": case}),
            patch.object(live.os, "geteuid", return_value=euid),
            patch.object(live.sys, "platform", "linux"),
            patch.object(live.platform, "machine", return_value="x86_64"),
            patch.object(live.time, "monotonic", side_effect=lambda: next(times)),
            contextlib.redirect_stdout(stream), contextlib.redirect_stderr(stream),
        ):
            code = live.main(self.argv if argv is None else argv)
        self.assertNotIn("test-only-credential", stream.getvalue())
        return code

    def summary(self):
        content = (self.out / "summary.json").read_text()
        self.assertNotIn("test-only-credential", content)
        return json.loads(content)

    def calls(self):
        return [json.loads(line) for line in self.trace.read_text().splitlines()]

    def guest_calls(self):
        return [call for call in self.calls() if call[0] != "git"]

    def test_refuses_without_opt_in_or_as_root(self):
        self.assertEqual(self.run_live(argv=self.argv[1:]), 2)
        self.assertEqual(self.run_live(euid=0), 2)
        self.assertFalse(self.trace.exists())
        self.assertFalse(self.out.exists())

    def test_refuses_incomplete_fixtures_and_dirty_checkout_before_live_tools(self):
        self.assertEqual(self.run_live("dirty"), 2)
        self.fixtures.write_text('provider_host = "public.example"\n')
        self.assertEqual(self.run_live(), 2)
        self.assertEqual(self.guest_calls(), [])
        self.assertFalse(self.out.exists())

    def test_refuses_to_reuse_output(self):
        self.out.mkdir()
        marker = self.out / "preserve"
        marker.write_text("operator data")
        self.assertEqual(self.run_live(), 2)
        self.assertEqual(marker.read_text(), "operator data")
        self.assertEqual(self.guest_calls(), [])

    def test_preflight_failure_and_unpinned_runtime_stop_before_tests(self):
        for index, case in enumerate(("preflight", "wrong-runtime")):
            with self.subTest(case=case):
                self.assertEqual(self.run_live(case), 1)
                summary = self.summary()
                self.assertEqual(summary["status"], "failed")
                self.assertEqual(summary["steps"]["preflight"]["status"], "failed")
                self.assertEqual(self.guest_calls()[index][1], ["preflight"])
                self.assertEqual(len(self.guest_calls()), index + 1)
                self.out = self.root / "another bundle"
                self.argv[self.argv.index("--out") + 1] = str(self.out)

    def test_success_calls_exact_tests_and_collects_one_linux_campaign(self):
        self.assertEqual(self.run_live(), 0)
        calls = self.guest_calls()
        self.assertEqual([args[0] for _, args, _ in calls], [
            "preflight", "--ignored", "--ignored", "all", "cleanup", "cleanup",
        ])
        self.assertEqual(calls[1][1], ["--ignored", "--exact", "microsandbox_contract", "--test-threads=1"])
        self.assertEqual(calls[2][1], [
            "--ignored", "--exact", "microsandbox_terminal_resizes_and_survives_thirty_minutes_idle",
            "--test-threads=1",
        ])
        self.assertEqual(calls[3][1], [
            "all", "--fixtures", str(self.fixtures), "--out", str(self.out / "reports"),
        ])
        self.assertTrue(all(Path(state) == self.out / "proof-state" for _, _, state in calls))
        self.assertEqual(self.out.stat().st_mode & 0o777, 0o700)
        summary = self.summary()
        self.assertEqual(summary["status"], "linux-collected")
        self.assertEqual(summary["linux_run_id"], "a1b2c3d4")
        self.assertEqual(summary["steps"]["terminal"]["elapsed_seconds"], 1800)
        self.assertEqual(len(list((self.out / "reports" / "a1b2c3d4").glob("*.json"))), 10)

    def test_zero_tests_is_a_failure_even_at_exit_zero(self):
        self.assertEqual(self.run_live("zero-tests"), 1)
        self.assertEqual(self.summary()["steps"]["sdk-contract"]["status"], "failed")
        self.assertEqual(len(self.guest_calls()), 2)

    def test_short_terminal_is_a_failure_even_with_a_passing_test(self):
        self.assertEqual(self.run_live(elapsed=1799), 1)
        self.assertEqual(self.summary()["steps"]["terminal"]["status"], "failed")
        self.assertEqual(len(self.guest_calls()), 3)

    def test_campaign_failure_preserves_evidence_and_checks_cleanup(self):
        self.assertEqual(self.run_live("inconclusive"), 1)
        self.assertEqual([call[1][0] for call in self.guest_calls()][-3:], ["all", "cleanup", "cleanup"])
        summary = self.summary()
        self.assertEqual(summary["linux_run_id"], "a1b2c3d4")
        self.assertEqual(summary["steps"]["campaign"]["exit_code"], 3)
        self.assertEqual(summary["steps"]["cleanup-check"]["status"], "passed")

    def test_cleanup_residue_prevents_success(self):
        self.assertEqual(self.run_live("cleanup"), 1)
        self.assertEqual(self.summary()["steps"]["cleanup-check"]["status"], "failed")

    def test_interrupted_campaign_runs_scoped_cleanup(self):
        run_command = live.run_command

        def interrupt_campaign(args, env=None, *, capture=True):
            result = run_command(args, env, capture=capture)
            if args[1] == "all":
                raise KeyboardInterrupt
            return result

        with patch.object(live, "run_command", side_effect=interrupt_campaign):
            self.assertEqual(self.run_live(), 130)
        summary = self.summary()
        self.assertEqual(summary["status"], "interrupted")
        self.assertEqual(summary["steps"]["cleanup-check"]["status"], "passed")
        self.assertEqual([call[1][0] for call in self.guest_calls()][-3:], ["all", "cleanup", "cleanup"])

    def test_missing_or_mixed_reports_prevent_success(self):
        for index, case in enumerate(("missing-report", "mixed-commit")):
            with self.subTest(case=case):
                self.assertEqual(self.run_live(case), 1)
                self.assertEqual(self.summary()["steps"]["report-inventory"]["status"], "failed")
                self.assertEqual(self.summary()["steps"]["cleanup-check"]["status"], "passed")
                self.assertEqual(len(self.guest_calls()), 6 * (index + 1))
                self.out = self.root / "another bundle"
                self.argv[self.argv.index("--out") + 1] = str(self.out)


if __name__ == "__main__":
    unittest.main()
