#!/usr/bin/env python3
"""Build the supervised resource workload from an exact, clean Cargo package."""

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import subprocess
import tarfile


def git(root, *arguments):
    return subprocess.check_output(("git", *arguments), cwd=root, text=True, timeout=15).strip()


def digest(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def unpack(package, destination):
    prefix = package.name.removesuffix(".crate")
    names = set()
    total = 0
    with tarfile.open(package, "r:gz") as archive:
        for entry in archive:
            name = PurePosixPath(entry.name)
            folded = entry.name.casefold()
            if (len(name.parts) < 2 or name.parts[0] != prefix or not entry.isfile()
                    or len(names) >= 1000 or total + entry.size > 8 * 1024**2
                    or str(name) != entry.name or {"..", "."}.intersection(name.parts)
                    or "\\" in entry.name or ":" in entry.name or folded in names):
                raise ValueError("unsafe or oversized production package contents")
            names.add(folded)
            total += entry.size
            archive.extract(entry, path=destination, filter="data")
    if not names:
        raise ValueError("empty production package")
    return destination / prefix


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--work", type=Path, required=True, help="new private build directory")
    p.add_argument("--commit", required=True, help="exact clean Git commit")
    p.add_argument("--package", type=Path, help="reuse the canonical archive published by this run's package job")
    p.add_argument("--toolchain", required=True)
    p.add_argument("--cargo", default="cargo")
    options = p.parse_args()
    checkout = Path.cwd().resolve()
    if (Path(git(checkout, "rev-parse", "--show-toplevel")).resolve() != checkout
            or git(checkout, "rev-parse", "HEAD") != options.commit
            or git(checkout, "status", "--porcelain")):
        raise RuntimeError("start the production build from the exact clean checkout")
    lock_sha256 = digest(checkout / "Cargo.lock")
    source_tree = git(checkout, "rev-parse", "HEAD^{tree}")
    work = options.work
    work.mkdir(mode=0o700)
    work = work.resolve(strict=True)
    cargo = [options.cargo, "+" + options.toolchain]
    if options.package is None:
        subprocess.run(
            cargo + ["package", "--no-verify", "--locked", "--offline", "--target-dir", str(work / "package")],
            check=True, timeout=120, cwd=checkout,
        )
        packages = list((work / "package" / "package").glob("*.crate"))
        if len(packages) != 1:
            raise RuntimeError("expected a single frozen Cargo archive")
        crate = packages[0]
    else:
        crate = options.package.resolve(strict=True)
    source = unpack(crate, work / "unpacked")
    vcs = json.loads((source / ".cargo_vcs_info.json").read_bytes())
    if (vcs["git"]["sha1"] != options.commit or vcs["git"].get("dirty", False)
            or digest(source / "Cargo.lock") != lock_sha256):
        raise RuntimeError("unpacked candidate identity differs from the clean source")
    log = work / "build.jsonl"
    target = work / "target"
    with log.open("x", encoding="utf-8") as stdout:
        subprocess.run(
            cargo + ["test", "--release", "--locked", "--offline", "--no-run",
                     "--features", "engine-tests,download", "--test", "file_transfer_engine",
                     "--target-dir", str(target), "--message-format=json"],
            check=True, timeout=40 * 60, cwd=source, stdout=stdout,
        )
    executables = []
    for line in log.read_text(encoding="utf-8").splitlines():
        row = json.loads(line)
        if (row.get("reason") == "compiler-artifact" and row.get("executable")
                and row.get("target", {}).get("name") == "file_transfer_engine"):
            executable = Path(row["executable"]).resolve(strict=True)
            if not executable.is_relative_to(target):
                raise RuntimeError("test binary is outside the private build directory")
            executables.append(executable)
    if len(executables) != 1:
        raise RuntimeError("expected one actual package-built workload executable")
    receipt = {
        "commit": options.commit, "tree": source_tree, "cargo_lock_sha256": lock_sha256,
        "crate": str(crate), "crate_size": crate.stat().st_size, "crate_sha256": digest(crate),
        "sdk_binary": str(executables[0]), "sdk_binary_sha256": digest(executables[0]),
        "toolchain": options.toolchain,
    }
    cwd = Path.cwd().resolve()
    if git(cwd, "rev-parse", "HEAD") != options.commit or git(cwd, "status", "--porcelain"):
        raise RuntimeError("the clean source changed while building the production workload")
    output = work / "build-receipt.json"
    with output.open("x", encoding="utf-8") as file:
        json.dump(receipt, file, indent=2, sort_keys=True)
        file.write("\n")
        file.flush()
        os.fsync(file.fileno())
    print(json.dumps({name: value for name, value in receipt.items() if name not in {"sdk_binary", "crate"}}, sort_keys=True))


if __name__ == "__main__":
    main()
