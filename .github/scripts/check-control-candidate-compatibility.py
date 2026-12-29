#!/usr/bin/env python3
"""Compare a candidate with one exact pinned prior crate in three API profiles."""
import argparse
from collections import namedtuple
from importlib import import_module
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import tomllib

from consumer_harness import checkout, sha256, unpack

# Published Git commit, crate SHA-256 and packaged Cargo.lock SHA-256.
BASELINES = {
    "0.1.0": (
        "99ee1036b70b9b115df26ca76c57559e7dc038a3",
        "1d1e7d0d3ef4ac4dcf063b8e4d3ac336bd823fd056e5aae84c5dbaaf24d6cbfe",
        "83050bba49e434ee4b24fbaa5a64ca367c52d2b29f4a8ae984d1d18113dbc692",
    ),
    "0.1.1": (
        "1918028860f710f67e5e1ae5266eefe408ff6519",
        "3b72ddcd6f28dbdfee7fd3153c318321a645efdb5aa76cd4957c5765834638bb",
        "c481d8d515916a28e34e00cf2fa1c2564043fc589fd3edf01a5596557e7269d0",
    ),
    "0.2.0": (
        "3a1fd4839493f288dc3879f29f74cc367b59bb92",
        "8592db909a7685bf4f02f7db8c6b4d9906d8b6b5c7f4d0e17fa0653cd4c92037",
        "f286535b73ea308bf92ddd2f4efc54c6415f176572e7dece9fb317c7e087b67f",
    ),
}
MIGRATION_GUIDE = "docs/public/migration-0.2-to-0.3.md"
RUSTUP_TOOLCHAIN = "1.99.1"
CHECKER_VERSION = "cargo-semver-checks 0.51.0"
CHECKER_PROFILES = {
    "minimal": "--only-explicit-features",
    "default": "--default-features",
    "all": "--all-features",
}
STABLE_CANDIDATE = re.compile(r"0\.[23]\.(?:0|[1-9][0-9]*)")
ComparisonPlan = namedtuple("ComparisonPlan", "baseline release_type migration_guide host_mode compatibility_line")


def candidate_identity(args):
    identity = json.loads(args.identity.read_text(encoding="utf8"))
    version = identity.get("version")
    if not isinstance(version, str) or not STABLE_CANDIDATE.fullmatch(version):
        raise ValueError("expected a stable 0.2.x or 0.3.x candidate")
    if args.candidate.stat().st_size >= 2**21 or sha256(args.candidate) != identity["candidate_crate_sha256"]:
        raise ValueError("candidate package size or checksum differs")
    root = Path.cwd()
    if checkout(root) != (identity["source"], identity["tree"]):
        raise ValueError("candidate identity differs from checkout")
    package = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf8"))["package"]
    if package["name"] != "verysync-sidecar" or package["version"] != version:
        raise ValueError("candidate manifest differs from checkout")
    return identity


def unpack_clean(archive, destination, identity):
    source = unpack(archive, destination, identity)
    stamp = json.loads((source / ".cargo_vcs_info.json").read_bytes())["git"]
    if stamp.get("dirty", False) is not False:
        raise ValueError("expected a clean Cargo VCS stamp")
    return source


def pinned_baseline(version):
    commit, digest, _ = BASELINES[version]
    return version, commit, digest


def unpack_baseline(archive, destination, version):
    commit, digest, lock = BASELINES[version]
    return unpack_clean(archive, destination, {
        "version": version, "source": commit, "candidate_crate_sha256": digest,
        "candidate_crate_bytes": archive.stat().st_size, "locked_source_dependencies_sha256": lock,
    })


def check_counts(output):
    summaries = re.findall(
        r"(?m)^ *Checked +\[ *[0-9]+\.[0-9]+s\] (\d+) checks: (\d+) pass, "
        r"(?:(\d+) fail, (\d+) warn, )?(\d+) skip$", output,
    )
    if len(summaries) != 1:
        raise ValueError("expected one cargo-semver-checks summary")
    total, passed, failed, warnings, skipped = (int(value or 0) for value in summaries[0])
    if not passed or passed + failed + warnings != total:
        raise ValueError("empty or inconsistent cargo-semver-checks counts")
    return dict(total=total, passed=passed, failed=failed, warnings=warnings, skipped=skipped)


def comparison_plan(version):
    if not isinstance(version, str) or not STABLE_CANDIDATE.fullmatch(version):
        raise ValueError("expected a stable 0.2.x or 0.3.x candidate")
    _, minor, patch = map(int, version.split("."))
    if minor == 2:
        return ComparisonPlan("0.2.0", "patch", None, "B+C", "0.2")
    if patch == 0:
        return ComparisonPlan("0.2.0", "minor", MIGRATION_GUIDE, "C", "0.3")
    if "0.3.0" not in BASELINES:
        raise ValueError("0.3.x patches require the published 0.3.0 pin")
    return ComparisonPlan("0.3.0", "patch", None, "B+C", "0.3")


def comparison_baseline(version):
    return comparison_plan(version).baseline


def check(args):
    candidate = candidate_identity(args)
    candidate_version = candidate["version"]
    plan = comparison_plan(candidate_version)
    baseline = plan.baseline
    if plan.migration_guide:
        if args.self_check or args.baseline_identity != baseline or args.release_type != plan.release_type:
            raise ValueError("0.3.0 requires an external 0.2.0 migration comparison with --release-type minor")
        # Run patch diagnostics even for an intentional break so every finding needs a mapping.
        results = import_module("check-migration-reconciliation").compare(args, candidate, control=True)
        write_report(args, candidate, pinned_baseline(baseline), results, migrated=True)
        return
    if candidate_version != "0.2.0" and (args.self_check or args.release_type != plan.release_type):
        raise ValueError("patch candidates require an external patch comparison")
    if args.release_type == "patch" and args.baseline_identity != baseline:
        raise ValueError(f"patch comparisons require the published {baseline} baseline")
    candidate_hash = candidate["candidate_crate_sha256"]
    with tempfile.TemporaryDirectory(prefix="control-api-comparison-", dir=args.parent) as directory:
        scratch = Path(directory)
        current = unpack_clean(args.candidate, scratch / "candidate", candidate)
        if args.self_check:
            published = current
            pin = candidate_version, candidate["source"], candidate_hash
        else:
            pin = pinned_baseline(args.baseline_identity)
            published = unpack_baseline(args.baseline, scratch / "baseline", args.baseline_identity)

        args.evidence.mkdir(mode=0o700, parents=True)
        version = subprocess.check_output([args.checker, "--version"], text=True, timeout=15).strip()
        if version != CHECKER_VERSION:
            raise ValueError("explicit pinned cargo-semver-checks 0.51.0 required")
        results = []
        env = dict(os.environ, RUSTUP_TOOLCHAIN=RUSTUP_TOOLCHAIN, CARGO_NET_OFFLINE="true",
                   PATH=str(args.cargo.parent) + os.pathsep + os.environ.get("PATH", ""))
        for profile, flag in CHECKER_PROFILES.items():
            log = args.evidence / f"{profile}.log"
            env["CARGO_TARGET_DIR"] = str(scratch / ("target-" + profile))
            command = [args.checker, "--manifest-path", current / "Cargo.toml",
                       "--baseline-root", published, "--release-type", args.release_type, "--color", "never", flag]
            with log.open("xb") as output:
                exit_code = subprocess.run(command, cwd=scratch, env=env, stdout=output,
                                           stderr=subprocess.STDOUT, timeout=360, check=False).returncode
            counts = check_counts(log.read_text(encoding="utf8"))
            results.append({"checks": counts, "profile": profile, "flags": [flag], "exit": exit_code,
                            "log": log.name, "log_sha256": sha256(log)})
    if scratch.exists():
        raise ValueError("comparison cleanup failed")
    write_report(args, candidate, pin, results)
    if any(result["exit"] != 0 or result["checks"]["failed"] for result in results):
        raise SystemExit(1)


def write_report(args, candidate, pin, results, migrated=False):
    baseline_version, baseline_commit, baseline_hash = pin
    rustc = subprocess.check_output(
        ["rustup", "run", RUSTUP_TOOLCHAIN, "rustc", "-vV"], text=True, timeout=20,
    ).strip()
    report = {
        "mode": "self-check" if args.self_check else "baseline", "release_type": args.release_type,
        "candidate_version": candidate["version"], "baseline_version": baseline_version,
        "candidate_commit": candidate["source"], "candidate_tree": candidate["tree"],
        "candidate_crate_sha256": candidate["candidate_crate_sha256"], "baseline_commit": baseline_commit,
        "baseline_crate_sha256": baseline_hash, "checker": CHECKER_VERSION,
        "checker_sha256": sha256(args.checker), "rustc": rustc, "profiles": results,
        "isolated_materials_removed": True,
    }
    if migrated:
        report.update(migration_guide=MIGRATION_GUIDE, diagnostic_release_type="patch")
    (args.evidence / "api-compatibility.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf8",
    )
    print(json.dumps(report))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("identity", "candidate", "checker", "cargo", "parent", "evidence"):
        parser.add_argument("--" + name, required=True, type=Path)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--baseline", type=Path)
    mode.add_argument("--self-check", action="store_true")
    parser.add_argument("--release-type", choices=("patch", "minor", "major"), default="patch")
    parser.add_argument("--baseline-identity", choices=BASELINES, default="0.2.0")
    args = parser.parse_args()
    if args.self_check and args.release_type != "patch":
        parser.error("--self-check requires --release-type patch")
    check(args)


if __name__ == "__main__":
    main()
