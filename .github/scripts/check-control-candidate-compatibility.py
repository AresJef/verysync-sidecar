#!/usr/bin/env python3
"""Compare a candidate with one exact pinned prior crate in three API profiles."""
import argparse
from hashlib import file_digest
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import tomllib

BASELINE_SHA = "3b72ddcd6f28dbdfee7fd3153c318321a645efdb5aa76cd4957c5765834638bb"
BASELINE_COMMIT = "1918028860f710f67e5e1ae5266eefe408ff6519"
BASELINE_VERSION = "0.1.1"
RUSTUP_TOOLCHAIN = "1.99.1"
CHECKER_VERSION = "cargo-semver-checks 0.51.0"
CHECKER_PROFILES = {
    "minimal": "--only-explicit-features",
    "default": "--default-features",
    "all": "--all-features",
}


def sha256(path):
    with path.open("rb") as contents:
        return file_digest(contents, "sha256").hexdigest()


def unpack(archive, dest, version, commit):
    dest.mkdir()
    with tarfile.open(archive, "r:gz") as package:
        package.extractall(dest, filter="data")
    source = dest / f"verysync-sidecar-{version}"
    stamp = json.loads((source / ".cargo_vcs_info.json").read_text(encoding="utf8"))["git"]
    manifest = tomllib.loads((source / "Cargo.toml").read_text(encoding="utf8"))["package"]
    if stamp["sha1"] != commit or stamp.get("dirty", False) or manifest["version"] != version:
        raise ValueError("unpacked crate identity does not match the checked package")
    return source


def pinned_baseline(identity):
    return {
        "0.1.0": (
            "0.1.0",
            "99ee1036b70b9b115df26ca76c57559e7dc038a3",
            "1d1e7d0d3ef4ac4dcf063b8e4d3ac336bd823fd056e5aae84c5dbaaf24d6cbfe",
        ),
        "0.1.1": (BASELINE_VERSION, BASELINE_COMMIT, BASELINE_SHA),
        "0.1.2-development": (
            "0.1.2",
            "1c1f4956aa850b9ff662e07de910c49e0c9320a1",
            "bad8ef3207c34ba0d3078d5a8866df3440aecff9fb25f7d26159077dc9e2e71e",
        ),
        "sdk-completion-rc10": (
            "0.1.2-rc.10",
            "5d2e04f8ed8ce0e0ed5978613ffab10cb26c02ab",
            "c58684b657e51db3052ac309740e7b84f32f7dce7dfc4ae058cde61590b9759d",
        ),
        "sdk-completion-rc20": (
            "0.1.2-rc.20",
            "53949e7d84957c40304d717bb3cc2d28c4e1ec46",
            "48c26401b49507dc04569774486d0759f78c4f0936aa41c6f87a075251ff7835",
        ),
    }[identity]


def check(args):
    candidate = json.loads(args.identity.read_text(encoding="utf8"))
    candidate_hash = sha256(args.candidate)
    if args.self_check:
        baseline_commit = candidate["source"]
        baseline_hash = candidate_hash
    else:
        baseline_version, baseline_commit, baseline_sha = pinned_baseline(args.baseline_identity)
        baseline_hash = sha256(args.baseline)
        if baseline_hash != baseline_sha:
            raise ValueError("pinned baseline package checksum differs")
    if candidate_hash != candidate["candidate_crate_sha256"]:
        raise ValueError("candidate package checksum differs")
    args.evidence.mkdir(mode=0o700, parents=True)
    version = subprocess.check_output([args.checker, "--version"], text=True, timeout=15).strip()
    if version != CHECKER_VERSION:
        raise ValueError("explicit pinned cargo-semver-checks 0.51.0 required")
    rustc = subprocess.check_output(
        ["rustup", "run", RUSTUP_TOOLCHAIN, "rustc", "-vV"], text=True, timeout=20,
    ).strip()

    results = []
    with tempfile.TemporaryDirectory(prefix="control-api-comparison-", dir=args.parent) as directory:
        scratch = Path(directory)
        current = unpack(args.candidate, scratch / "candidate", candidate["version"], candidate["source"])
        published = current if args.self_check else unpack(
            args.baseline, scratch / "baseline", baseline_version, baseline_commit,
        )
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
            results.append({"profile": profile, "flags": [flag], "exit": exit_code,
                            "log": log.name, "log_sha256": sha256(log)})
    report = {
        "mode": "self-check" if args.self_check else "baseline", "release_type": args.release_type,
        "candidate_commit": candidate["source"], "candidate_tree": candidate["tree"],
        "candidate_crate_sha256": candidate_hash, "baseline_commit": baseline_commit,
        "baseline_crate_sha256": baseline_hash, "checker": version,
        "checker_sha256": sha256(args.checker), "rustc": rustc, "profiles": results,
        "isolated_materials_removed": not scratch.exists(),
    }
    (args.evidence / "api-compatibility.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf8",
    )
    print(json.dumps(report))
    if any(result["exit"] != 0 for result in results):
        raise SystemExit(1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("identity", "candidate", "checker", "cargo", "parent", "evidence"):
        parser.add_argument("--" + name, required=True, type=Path)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--baseline", type=Path)
    mode.add_argument("--self-check", action="store_true")
    parser.add_argument("--release-type", choices=("patch", "minor", "major"), default="patch")
    parser.add_argument("--baseline-identity",
                        choices=["0.1.0", "0.1.1", "0.1.2-development", "sdk-completion-rc10", "sdk-completion-rc20"],
                        default="0.1.1")
    args = parser.parse_args()
    if args.self_check and args.release_type != "patch":
        parser.error("--self-check requires --release-type patch")
    check(args)
