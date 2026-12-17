#!/usr/bin/env python3
"""Explicit CI-only download of one fixed, checksum-verified semver tool."""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import tarfile
import tempfile
import time
import urllib.request


MAX_EXECUTABLE_BYTES = 256 * 1024 * 1024
MAX_MEMBERS = 10_000


def validated_members(members):
    if len(members) > MAX_MEMBERS:
        raise ValueError("archive member count exceeds the test setup limit")
    seen = set()
    result = []
    for member in members:
        name = member.name
        path = PurePosixPath(name)
        if ("\\" in name or "\0" in name or path.is_absolute()
                or ".." in path.parts or (path.parts and ":" in path.parts[0])):
            raise ValueError("unsafe archive member path")
        normalized = path.as_posix()
        if normalized in seen:
            raise ValueError("duplicate archive member path")
        seen.add(normalized)
        result.append((member, normalized))
    return result


def copy_bounded(source, target, size):
    if size <= 0 or size > MAX_EXECUTABLE_BYTES:
        raise ValueError("unexpected executable size")
    written = 0
    with target.open("xb") as destination:
        while True:
            chunk = source.read(64 * 1024)
            if not chunk:
                break
            written += len(chunk)
            if written > size or written > MAX_EXECUTABLE_BYTES:
                raise ValueError("executable expanded beyond its declared limit")
            destination.write(chunk)
    if written != size:
        raise ValueError("incomplete executable in archive")
    target.chmod(0o700)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent", type=Path, required=True)
    parser.add_argument("--github-env", type=Path, required=True)
    args = parser.parse_args()
    directory = Path(tempfile.mkdtemp(prefix="vss-semver-0.51.0-", dir=args.parent.resolve(strict=True)))
    archive = directory / "tool.tar.gz"
    url = ("https://github.com/obi1kenobi/cargo-semver-checks/releases/download/v0.51.0/"
           "cargo-semver-checks-x86_64-unknown-linux-gnu.tar.gz")
    expected = "cacadafaa5cd27ae6d05a74a103266917ebab4c5e43c898360e177d4fbf06a65"
    count = 0
    started = time.monotonic()
    with urllib.request.urlopen(url, timeout=30) as response, archive.open("xb") as output:
        while chunk := response.read(65536):
            count += len(chunk)
            if count > 8397378 or time.monotonic() - started > 120:
                raise ValueError("fixed tool download exceeded its bounded size or time")
            output.write(chunk)
    if count != 8397378 or hashlib.sha256(archive.read_bytes()).hexdigest() != expected:
        raise ValueError("official semver tool archive size/SHA-256 differs")
    binary = directory / "cargo-semver-checks"
    with tarfile.open(archive, "r:gz") as package:
        members = validated_members(package.getmembers())
        selected = [member for member, name in members if name == binary.name]
        if len(selected) != 1 or not selected[0].isfile():
            raise ValueError("expected one regular semver executable")
        with package.extractfile(selected[0]) as source:
            copy_bounded(source, binary, selected[0].size)
    value = str(binary)
    if "\n" in value or "\r" in value:
        raise ValueError("tool path cannot be represented in a GitHub environment file")
    with args.github_env.open("a", encoding="utf-8") as output:
        output.write(f"VERYSYNC_SEMVER_CHECKER={value}\n")
    print(json.dumps({"version": "0.51.0", "url": url, "archive_sha256": expected,
                      "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest()}))


if __name__ == "__main__":
    main()
