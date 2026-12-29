"""Run offline repository guards or the test commands from Quality."""
import argparse
import os
from pathlib import Path
import shlex
import subprocess
import stat
import sys
import tempfile

# Check the import chain before loading any repository code. Keep parent links visible.
ROOT = Path(__file__).absolute().parents[2]
SCRIPTS = ROOT / ".github/scripts"
for helper in (SCRIPTS.parent, SCRIPTS, SCRIPTS / "libtest_verify.py"):
    info = helper.lstat()
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        sys.exit(f"{helper.relative_to(ROOT).as_posix()}:1 [link] linked guard input")

from libtest_verify import require, runs, verify_runs

VERSIONS = ("1.99.1", "1.89.0")


def cargo_targets(command):
    start = 2 if len(command) > 1 and command[1].startswith("+") else 1
    require(command[:1] == ["cargo"] and command[start:start + 1] == ["test"], "expected cargo test")
    flags = command[start + 1:]
    if "--" in flags:
        flags = flags[:flags.index("--")]
    targets = []
    for i, flag in enumerate(flags):
        if flag in ("--lib", "--doc"):
            targets.append(flag)
        elif flag in ("--test", "--example"):
            require(i + 1 < len(flags) and not flags[i + 1].startswith("-"), "missing target name")
            targets.append((flag, flags[i + 1]))
    require(targets and len(set(targets)) == len(targets), "missing or duplicate test target")
    require("--doc" not in targets or len(targets) == 1, "mixed doc and binary targets")
    return len(targets), "--doc" in targets


def cargo(args):
    command = args.command
    require(command[:1] == ["--"], "expected -- before cargo")
    command = command[1:]
    count, doc = cargo_targets(command)
    end = command.index("--") if "--" in command else len(command)
    if "--offline" not in command[:end]:
        command.insert(end, "--offline")
    result = subprocess.run(command, stdout=subprocess.PIPE, text=True, encoding="utf-8")
    print(result.stdout, end="", flush=True)
    if result.returncode:
        return result.returncode
    case = dict(doc=doc, allowed_ignored_helpers=args.allow_ignored)
    if args.expect_passed is not None:
        case["expected_passed"] = args.expect_passed
    verify_runs(result.stdout, case, count)
    # A required test belongs to one binary in a multi-target Cargo invocation.
    if args.expect_test:
        missing = set(args.expect_test)
        for run in runs(result.stdout):
            missing.difference_update(run.successes)
        require(not missing, f"expected tests did not pass: {sorted(missing)}")
    return 0


def guards():
    python = [sys.executable, "-B", "-S"]
    for script in ("check-test-hygiene.py", "check-test-inventory.py", "check-repo-hygiene.py"):
        subprocess.run([*python, SCRIPTS / script], cwd=ROOT, check=True)
    (ROOT / "target").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "target") as work:
        index = Path(work) / "public-index.json"
        subprocess.run([*python, SCRIPTS / "check-public-inputs.py", "--export-index", index],
                       cwd=ROOT, check=True)
        contracts = [*python, SCRIPTS / "check-error-contracts.py", "--index", index]
        subprocess.run(contracts, cwd=ROOT, check=True)
    command = [*python, SCRIPTS / "run-python-tests.py", "--start-dir", ".github/scripts",
               "--pattern", "test_*.py", "-v"]
    if sys.platform == "win32":
        command.append("--allow-platform-skips")
    subprocess.run(command, cwd=ROOT, check=True)


def local(toolchains):
    guards()
    env = dict(os.environ, RUSTDOCFLAGS="-D warnings", CARGO_NET_OFFLINE="true")
    for key in (
        "VERYSYNC_RECEIPT_TEST_STORE", "VERYSYNC_RECEIPT_TEST_ID",
        "VERYSYNC_LAUNCHER_FIXTURE_MODE", "VERYSYNC_LAUNCHER_FIXTURE_ROOT",
        "VERYSYNC_CACHE_PERSISTENT_TEST_ROOT", "VERYSYNC_CACHE_PERSISTENT_TEST_EXE",
        "VERYSYNC_CACHE_PERSISTENT_TEST_SHA256", "VERYSYNC_STAGE_PROCESS_TEST_ROOT",
        "VERYSYNC_TEST_PREVIEW_EXAMPLE", "VERYSYNC_TEST_REOPEN_RECEIPT_EXAMPLE",
    ):
        env.pop(key, None)
    lines = (ROOT / ".github/workflows/quality.yml").read_text(encoding="utf-8").splitlines()
    prefix = "python3 -B -S .github/scripts/run-fast-checks.py cargo "
    for version in toolchains:
        commands = [line.strip().removeprefix("- run: ") for line in lines
                    if f" -- cargo +{version} test " in line]
        require(commands, "missing Quality test commands")
        for line in commands:
            require(line.startswith(prefix), "unexpected Quality command")
            command = shlex.split(line)
            if sys.platform == "win32" and "--lib" in command:
                helpers = ["managed::native::windows::tests::windows_rejects_the_foreign_owner_before_mutating_directory_or_file"]
                if "--features" in command:
                    helpers.append("managed::cache::windows_system_creates_and_reopens_the_real_cache_lease")
                if "transport_contract" in command:
                    helpers.append("download_receipt_controls::download_receipt_windows_same_call_recovery_after_rollback")
                for name in helpers:
                    command[5:5] = ["--allow-ignored", name]
            subprocess.run([sys.executable, *command[1:]], cwd=ROOT, env=env, check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    modes.add_parser("guards")
    for mode in ("local", "hosts"):
        command = modes.add_parser(mode)
        command.add_argument("--toolchain", choices=VERSIONS)
        command.add_argument("--candidate", type=Path, required=mode == "hosts")
        command.add_argument("--identity", type=Path, required=mode == "hosts")
        command.add_argument("--baseline", type=Path)
    test = modes.add_parser("cargo")
    test.add_argument("--allow-ignored", action="append", default=[])
    test.add_argument("--expect-test", action="append", default=[])
    test.add_argument("--expect-passed", type=int)
    test.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    if args.mode == "cargo":
        return cargo(args)
    if args.mode == "guards":
        guards()
        return
    if (args.candidate or args.identity or args.baseline) and not (args.candidate and args.identity):
        parser.error("--candidate and --identity must be paired")
    if args.mode == "local":
        local([args.toolchain] if args.toolchain else VERSIONS)
    if not args.candidate:
        return
    inputs = ["--candidate", args.candidate.absolute(), "--identity", args.identity.absolute()]
    if args.baseline:
        inputs.extend(["--baseline", args.baseline.absolute()])
    subprocess.run([sys.executable, "-B", "-S", SCRIPTS / "check-host-consumers.py",
                    "--toolchain", args.toolchain or "1.89.0", *inputs],
                   cwd=ROOT, check=True)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except ValueError as error:
        sys.exit(f"Fast checks failed: {error}")
    except subprocess.CalledProcessError as error:
        sys.exit(error.returncode)
