#!/usr/bin/env python3
"""Seal and verify the diagnostic crate and the same-attempt handshake receipts."""
import argparse
import hashlib
import io
import json
import os
import platform
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile

CRATE = "verysync-sidecar-0.1.2.crate"
VCS_INFO = "verysync-sidecar-0.1.2/.cargo_vcs_info.json"
MAX_CRATE = 4 * 1024 * 1024
MAX_JSON = 24 * 1024
FAIL_EXIT = 37
FAIL_MARKER = "section32-intentional-failure-after-write"
ARCH = {"windows_handshake": ("Windows", "ARM64"), "linux_handshake": ("Linux", "X64")}


def identity():
    run, attempt, commit, job = (os.environ[k] for k in
                                  ("GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_SHA", "GITHUB_JOB"))
    if not run.isdecimal() or attempt != "1" or not re.fullmatch("[a-f0-9]{40}", commit):
        raise ValueError("invalid diagnostic event identity")
    return {"run": run, "attempt": attempt, "commit": commit, "job": job}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read(path, cap):
    with path.open("rb") as stream:
        result = stream.read(cap + 1)
    if not result or len(result) > cap:
        raise ValueError(f"{path.name} is outside its size limit")
    return result


def json_read(path):
    return json.loads(read(path, MAX_JSON))


def json_write(path, value):
    data = (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()
    if len(data) > MAX_JSON:
        raise ValueError("receipt is outside its size limit")
    with path.open("xb") as stream:
        stream.write(data)


def publish(key, value):
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as output:
        print(f"{key}={value}", file=output)


def frozen_source(event, data):
    def git(*args):
        return subprocess.check_output(["git", *args], stderr=subprocess.PIPE)

    commit = git("rev-parse", "HEAD").decode().strip()
    if commit != event["commit"]:
        raise ValueError("checked out source differs from the diagnostic commit")
    tree = git("rev-parse", "HEAD^{tree}").decode().strip()
    source_lock = git("show", "HEAD:Cargo.lock")
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        def member(path, cap):
            entry = archive.getmember(path)
            if not entry.isfile() or not 0 < entry.size <= cap:
                raise ValueError("crate identity member has an invalid shape")
            return archive.extractfile(entry).read(cap + 1)

        vcs = json.loads(member(VCS_INFO, MAX_JSON))
        if (vcs["git"] != {"sha1": commit}
                or member("verysync-sidecar-0.1.2/Cargo.lock", MAX_CRATE) != source_lock):
            raise ValueError("crate commit or lock does not bind the frozen source")
    return {"tree": tree, "cargo_lock_sha256": digest(source_lock)}


def package_identity(directory, event, expected_sha):
    current = json_read(directory / "package.json")
    data = read(directory / CRATE, MAX_CRATE)
    expected = {**event, "job": "package", "file": CRATE,
                "bytes": len(data), "sha256": digest(data)}
    if any(current.get(key) != value for key, value in expected.items()) or expected["sha256"] != expected_sha:
        raise ValueError("crate length, SHA-256, or same-attempt identity differs")
    expected.update(frozen_source(event, data))
    if current != expected:
        raise ValueError("crate tree or lock receipt differs from the frozen source")
    return expected


def seal(directory, other):
    event = identity()
    if event["job"] != "package":
        raise ValueError("only the package job may seal the crate")
    data = read(directory / CRATE, MAX_CRATE)
    if data != read(other, MAX_CRATE):
        raise ValueError("two independent packages differ")
    sha = digest(data)
    manifest = {**event, **frozen_source(event, data), "file": CRATE, "bytes": len(data), "sha256": sha}
    json_write(directory / "package.json", manifest)
    publish("sha256", sha)


def controls(directory, event, sha):
    good = package_identity(directory, event, sha)
    with tempfile.TemporaryDirectory(prefix="section32-package-control-") as temp:
        root = Path(temp)
        payload = read(directory / CRATE, MAX_CRATE)
        cases = {"wrong-bytes": (bytes([payload[0] ^ 1]) + payload[1:], good),
                 "truncated": (payload[:-1], good),
                 "wrong-attempt": (payload, {**good, "attempt": "2"}),
                 "wrong-run": (payload, {**good, "run": good["run"] + "1"})}
        for name, (data, manifest) in cases.items():
            trial = root / name
            trial.mkdir()
            (trial / CRATE).write_bytes(data)
            json_write(trial / "package.json", manifest)
            try:
                package_identity(trial, event, sha)
            except ValueError as error:
                if str(error) != "crate length, SHA-256, or same-attempt identity differs":
                    raise
            else:
                raise ValueError(f"{name} was accepted")
    return good, sorted(cases)


def handshake(directory, expected_sha, evidence):
    event = identity()
    expected_platform, expected_arch = ARCH[event["job"]]
    reported_arch = os.environ["RUNNER_ARCH"]
    system, machine = platform.system(), platform.machine()
    valid_machine = {"X64": {"x86_64", "amd64"}, "ARM64": {"arm64", "aarch64"}}
    if ((system, reported_arch) != (expected_platform, expected_arch)
            or machine.lower() not in valid_machine[expected_arch]):
        raise ValueError("handshake is on the wrong native platform")
    package, rejections = controls(directory, event, expected_sha)
    fail = event["job"] == "windows_handshake"
    marker = FAIL_MARKER if fail else "section32-success-after-write"
    owner = tempfile.TemporaryDirectory(prefix="section32-handshake-control-")
    root = Path(owner.name)
    file = root / "effect.bin"
    sentinel = root / "sentinel.bin"
    sentinel.write_bytes(b"section32 independent handshake sentinel")
    command = (
        "from pathlib import Path; import sys; "
        "Path(sys.argv[1]).write_bytes(sys.argv[2].encode()); "
        "print(sys.argv[2], flush=True); sys.exit(int(sys.argv[3]))"
    )
    try:
        child = subprocess.run(
            [sys.executable, "-c", command, str(file), marker, str(FAIL_EXIT if fail else 0)],
            capture_output=True, timeout=30, check=False,
        )
        effect = file.read_bytes()
        result = {**event, "system": system, "runner_arch": reported_arch, "native_machine": machine,
                  "package": package, "required_rejections": rejections,
                  "child_exit": child.returncode, "child_stdout": child.stdout.decode().strip(),
                  "effect_bytes": len(effect), "effect_sha256": digest(effect),
                  "sentinel_preserved": sentinel.read_bytes() == b"section32 independent handshake sentinel"}
    finally:
        owner.cleanup()
    result["owned_directory_removed"] = not root.exists()
    evidence.mkdir()
    json_write(evidence / "handshake.json", result)
    return child.returncode


def verify(windows, linux, package_directory, expected_sha):
    event = identity()
    if event["job"] != "verify":
        raise ValueError("only the independent job can release the next gate")
    package = package_identity(package_directory, event, expected_sha)
    for directory, name, marker, status, machine_names in [
        (windows, "windows_handshake", FAIL_MARKER, FAIL_EXIT, {"arm64", "aarch64"}),
        (linux, "linux_handshake", "section32-success-after-write", 0, {"amd64", "x86_64"}),
    ]:
        observed = json_read(directory / "handshake.json")
        machine = observed.get("native_machine", "")
        if machine.lower() not in machine_names:
            raise ValueError(f"{name} native machine mismatch")
        expected = {**event, "job": name, "system": ARCH[name][0],
                    "runner_arch": ARCH[name][1], "native_machine": machine, "package": package,
                    "required_rejections": ["truncated", "wrong-attempt", "wrong-bytes", "wrong-run"],
                    "child_exit": status, "child_stdout": marker, "effect_bytes": len(marker),
                    "effect_sha256": digest(marker.encode()), "sentinel_preserved": True,
                    "owned_directory_removed": True}
        if observed != expected:
            fields = sorted(k for k in expected if observed.get(k) != expected[k])
            raise ValueError(f"{name} receipt differs: {', '.join(fields)}")
    publish("admitted", "true")
    print(json.dumps({"verified_jobs": list(ARCH), "package": package}, sort_keys=True))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="mode", required=True)
    for name, keys in {"seal": ("directory", "other"), "check": ("directory",),
                       "handshake": ("directory", "evidence"),
                       "verify": ("windows", "linux", "package_directory")}.items():
        sub = commands.add_parser(name)
        for key in keys:
            sub.add_argument(key, type=Path)
        if name != "seal":
            sub.add_argument("--sha256", required=True)
    args = parser.parse_args()
    if args.mode == "seal":
        seal(args.directory, args.other)
    elif args.mode == "check":
        print(json.dumps(package_identity(args.directory, identity(), args.sha256), sort_keys=True))
    elif args.mode == "handshake":
        return handshake(args.directory, args.sha256, args.evidence)
    else:
        verify(args.windows, args.linux, args.package_directory, args.sha256)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (KeyError, OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"section32 artifact: {error}", file=sys.stderr)
        raise SystemExit(2)
