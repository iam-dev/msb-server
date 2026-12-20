#!/usr/bin/env python3
"""Collect the Linux/KVM portion of the microsandbox live acceptance suite."""

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import re
import stat
import subprocess
import sys
import time
import tomllib
from urllib.parse import urlsplit


ROOT = Path(__file__).resolve().parents[1]
VERSION = "0.8.5"
PROOFS = {"P0-1", "P0-2", "P0-3", "P0-4", "P0-5", "P0-6", "P0-10", "P1-7", "P1-8", "P2-9"}
TERMINAL_TEST = "microsandbox_terminal_resizes_and_survives_thirty_minutes_idle"
IDLE_SECONDS = 30 * 60


class CheckFailed(Exception):
    """An operator-facing error whose text never includes child output."""


def run_command(args, env=None, *, capture=True):
    try:
        return subprocess.run(
            args, cwd=ROOT, env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, check=False,
        )
    except OSError:
        raise CheckFailed("Could not start a required executable.") from None


def clean_commit():
    head = run_command(["git", "rev-parse", "--verify", "HEAD"])
    status = run_command(["git", "status", "--porcelain", "--untracked-files=normal"])
    commit = head.stdout.strip()
    if head.returncode or not re.fullmatch(rb"(?:[a-f0-9]{40}|[a-f0-9]{64})", commit):
        raise CheckFailed("Run from a Git checkout with a known commit.")
    if status.returncode or status.stdout:
        raise CheckFailed("Use a clean checkout before collecting approval evidence.")
    return commit.decode("ascii")


def controlled_fixtures(path):
    fields = (
        "provider_host", "provider_sibling_host", "provider_suffix", "control_host",
        "secret_receiver_url", "secret_receiver_admin_token_file",
    )
    try:
        with path.open("rb") as source:
            config = tomllib.load(source)
        if any(not isinstance(config.get(key), str) or not config[key].strip() for key in fields):
            raise CheckFailed("Configure controlled hosts and the HTTPS receiver in --fixtures.")
        receiver = urlsplit(config["secret_receiver_url"])
        if (receiver.scheme != "https" or not receiver.hostname or receiver.username is not None
                or receiver.query or receiver.fragment):
            raise CheckFailed("Use a receiver HTTPS URL without credentials, a query or a fragment.")
        token_path = path.parent / config["secret_receiver_admin_token_file"]
        token = token_path.stat()
        if (not stat.S_ISREG(token.st_mode) or token.st_mode & 0o077 or not token.st_size
                or not os.access(token_path, os.R_OK)):
            raise CheckFailed("The receiver token file must be readable, nonempty and owner-only.")
    except (OSError, ValueError):
        raise CheckFailed("Check the controlled TOML file and its receiver token file.") from None


class Evidence:
    def __init__(self, path, commit):
        self.path = path
        self.env = os.environ | {
            "XDG_STATE_HOME": str(path / "proof-state"),
            "TMPDIR": str(path / "sdk-tmp"),
        }
        self.reports = path / "reports"
        path.mkdir(mode=0o700)
        for directory in (Path(self.env["XDG_STATE_HOME"]), Path(self.env["TMPDIR"]), self.reports):
            directory.mkdir(mode=0o700)
        self.summary = {
            "status": "running",
            "started_at": datetime.now(timezone.utc).isoformat(),
            "commit": commit,
            "platform": "linux",
            "arch": platform.machine(),
            "kernel": platform.release(),
            "microsandbox_version": VERSION,
            "steps": {},
        }
        self.save()

    def save(self):
        pending = self.path / "summary.json.tmp"
        pending.write_text(json.dumps(self.summary, indent=2) + "\n", encoding="utf-8")
        pending.replace(self.path / "summary.json")

    def finish(self, status):
        self.summary["status"] = status
        try:
            self.save()
        except OSError:
            print("Could not save the final evidence summary.", file=sys.stderr)
            return False
        return True

    def step(self, label, passed=None, **details):
        status = "running" if passed is None else "passed" if passed else "failed"
        self.summary["steps"][label] = {"status": status, **details}
        self.save()
        print(f"{label} {status}", flush=True)


def run_preflight(proofs, evidence):
    evidence.step("preflight")
    result = run_command([proofs, "preflight"], evidence.env)
    required_lines = {
        b"os: linux", b"can_run_vms: true", b"runtime_installed: true",
        f"msb_runtime_version: {VERSION}".encode("ascii"),
    }
    passed = result.returncode == 0 and required_lines <= set(result.stdout.splitlines())
    evidence.step("preflight", passed, exit_code=result.returncode)
    if not passed:
        raise CheckFailed(f"Host preflight requires usable KVM and microsandbox {VERSION}.")


def run_sdk_test(contract, test, label, evidence, minimum_seconds=0):
    evidence.step(label)
    start = time.monotonic()
    result = run_command([contract, "--ignored", "--exact", test, "--test-threads=1"], evidence.env)
    elapsed = time.monotonic() - start
    lines = result.stdout.splitlines()
    passed = (
        result.returncode == 0 and b"running 1 test" in lines
        and f"test {test} ... ok".encode("ascii") in lines and elapsed >= minimum_seconds
    )
    evidence.step(label, passed, test=test, exit_code=result.returncode, elapsed_seconds=round(elapsed, 3))
    if not passed:
        raise CheckFailed(f"The {label} check did not establish a passing result.")


def linux_reports(run_dir, commit, arch):
    files = {f"{proof}-linux-{arch}.json": proof for proof in PROOFS}
    if {path.name for path in run_dir.iterdir()} != files.keys():
        return False
    try:
        for name, proof in files.items():
            path = run_dir / name
            if path.is_symlink() or not path.is_file():
                return False
            report = json.loads(path.read_text(encoding="utf-8"))
            meta = report["meta"]
            if report["proof"] != proof or meta["supplementary"] is not False:
                return False
            expected = {
                "run_id": run_dir.name, "os": "linux", "arch": arch, "proofs_commit": commit,
                "fixtures_mode": "controlled", "msb_sdk_version": VERSION, "msb_runtime_version": VERSION,
            }
            if any(meta.get(key) != value for key, value in expected.items()):
                return False
    except (KeyError, TypeError, AttributeError, OSError, ValueError):
        return False
    return True


def check_proof_cleanup(proofs, evidence):
    cleanup = run_command([proofs, "cleanup"], evidence.env)
    evidence.step("cleanup", cleanup.returncode == 0, exit_code=cleanup.returncode)
    check = run_command([proofs, "cleanup"], evidence.env)
    clean = check.returncode == 0 and check.stdout.strip() == b"nothing to remove"
    evidence.step("cleanup-check", clean, exit_code=check.returncode)
    return cleanup.returncode == 0 and clean


def run_campaign(proofs, fixtures, evidence):
    evidence.step("campaign")
    try:
        result = run_command(
            [proofs, "all", "--fixtures", fixtures, "--out", evidence.reports], evidence.env, capture=False,
        )
        evidence.step("campaign", result.returncode == 0, exit_code=result.returncode)
        runs = list(evidence.reports.iterdir())
        complete = False
        if len(runs) == 1:
            run = runs[0]
            if not run.is_symlink() and run.is_dir() and re.fullmatch(r"[a-f0-9]{8}", run.name):
                evidence.summary["linux_run_id"] = run.name
                complete = linux_reports(run, evidence.summary["commit"], evidence.summary["arch"])
        evidence.step("report-inventory", complete)
    finally:
        cleaned = check_proof_cleanup(proofs, evidence)
    if not cleaned:
        raise CheckFailed("Proof cleanup was incomplete. See the cleanup instructions in the live acceptance guide.")
    if result.returncode or not complete:
        raise CheckFailed("Linux campaign evidence is incomplete or has a nonpassing verdict. Review the saved reports.")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-live", action="store_true", help="authorize disposable microVMs on this test host")
    parser.add_argument("--fixtures", type=Path, required=True, help="controlled TOML fixture file")
    parser.add_argument("--proofs-bin", type=Path, required=True, help="msb-proofs executable from this commit")
    parser.add_argument("--contract-bin", type=Path, required=True, help="SDK-enabled contract test executable")
    parser.add_argument("--out", type=Path, required=True, help="new private evidence directory with an existing parent")
    args = parser.parse_args(argv)

    if not args.run_live or sys.platform != "linux" or os.geteuid() == 0:
        print("Use --run-live as an unprivileged user on a disposable Linux/KVM host.", file=sys.stderr)
        return 2

    previous_umask = os.umask(0o077)
    evidence = None
    try:
        fixtures = args.fixtures.absolute()
        controlled_fixtures(fixtures)
        commit = clean_commit()
        proofs = args.proofs_bin.resolve(strict=True)
        contract = args.contract_bin.resolve(strict=True)
        if any(not path.is_file() or not os.access(path, os.X_OK) for path in (proofs, contract)):
            raise CheckFailed("Supply executable files for --proofs-bin and --contract-bin.")
        evidence = Evidence(args.out.absolute(), commit)
        print(f"Private Linux evidence directory {evidence.path}", flush=True)
        run_preflight(proofs, evidence)
        run_sdk_test(contract, "microsandbox_contract", "sdk-contract", evidence)
        run_sdk_test(contract, TERMINAL_TEST, "terminal", evidence, IDLE_SECONDS)
        run_campaign(proofs, fixtures, evidence)
    except (CheckFailed, OSError) as error:
        if evidence is not None:
            evidence.finish("failed")
        message = (
            str(error) if isinstance(error, CheckFailed)
            else "Check executable paths and use a new writable output directory."
        )
        print(message, file=sys.stderr)
        return 1 if evidence else 2
    except KeyboardInterrupt:
        if evidence is not None:
            evidence.finish("interrupted")
        print("Interrupted. Follow the live acceptance cleanup instructions.", file=sys.stderr)
        return 130
    else:
        if not evidence.finish("linux-collected"):
            return 1
        print("Linux evidence collected. Add the Apple Silicon report and review the campaign matrix.", flush=True)
        return 0
    finally:
        os.umask(previous_umask)


if __name__ == "__main__":
    sys.exit(main())
