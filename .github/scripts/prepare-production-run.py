#!/usr/bin/env python3
"""Build the supervised resource workload from an exact, clean Cargo package."""

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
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


def portable_binary_name():
    return "workload.exe" if os.name == "nt" else "workload"


def write_receipt(path, receipt):
    with path.open("x", encoding="utf-8") as file:
        json.dump(receipt, file, indent=2, sort_keys=True)
        file.write("\n")
        file.flush()
        os.fsync(file.fileno())


def restore_workload(origin, target, identity):
    origin = origin.resolve(strict=True)
    receipt = json.loads((origin / "build-receipt.json").read_bytes())
    if any(receipt.get(name) != value for name, value in identity.items()):
        raise ValueError("calibration build does not match the formal candidate or toolchain")
    binary_name = portable_binary_name()
    if receipt.get("sdk_binary") != binary_name:
        raise ValueError("calibration workload has an unexpected platform executable name")
    binary = origin / binary_name
    if not binary.is_file() or binary.is_symlink() or digest(binary) != receipt.get("sdk_binary_sha256"):
        raise ValueError("calibration workload executable differs from its sealed receipt")
    target.mkdir()
    executable = target / binary_name
    shutil.copyfile(binary, executable)
    if digest(executable) != receipt["sdk_binary_sha256"]:
        raise ValueError("the restored workload bytes differ")
    executable.chmod(0o700)
    return executable


def export_workload(destination, receipt):
    destination.mkdir(mode=0o700)
    binary_name = portable_binary_name()
    binary = destination / binary_name
    shutil.copyfile(receipt["sdk_binary"], binary)
    if digest(binary) != receipt["sdk_binary_sha256"]:
        raise ValueError("exporting the workload changed its bytes")
    write_receipt(destination / "build-receipt.json",
                  {**receipt, "sdk_binary": binary_name, "crate": Path(receipt["crate"]).name})


def build_workload(cargo, target, source, log):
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
    return executables[0]


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--work", type=Path, required=True, help="new private build directory")
    p.add_argument("--commit", required=True, help="exact clean Git commit")
    p.add_argument("--package", type=Path, help="reuse the canonical archive published by this run's package job")
    p.add_argument("--toolchain", required=True)
    p.add_argument("--cargo", default="cargo")
    transfer = p.add_mutually_exclusive_group()
    transfer.add_argument("--export-workload", type=Path, help="new directory for the exact calibration executable")
    transfer.add_argument("--restore-workload", type=Path, help="directory containing the sealed calibration executable")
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
    target = work / "target"
    identity = {
        "commit": options.commit, "tree": source_tree, "cargo_lock_sha256": lock_sha256,
        "crate_size": crate.stat().st_size, "crate_sha256": digest(crate),
        "toolchain": options.toolchain,
    }
    if options.restore_workload is None:
        executable = build_workload(cargo, target, source, work / "build.jsonl")
    else:
        executable = restore_workload(options.restore_workload, target, identity)
    receipt = {**identity, "crate": str(crate), "sdk_binary": str(executable),
               "sdk_binary_sha256": digest(executable)}
    cwd = Path.cwd().resolve()
    if git(cwd, "rev-parse", "HEAD") != options.commit or git(cwd, "status", "--porcelain"):
        raise RuntimeError("the clean source changed while building the production workload")
    write_receipt(work / "build-receipt.json", receipt)
    if options.export_workload is not None:
        export_workload(options.export_workload, receipt)
    print(json.dumps({name: value for name, value in receipt.items() if name not in {"sdk_binary", "crate"}}, sort_keys=True))


if __name__ == "__main__":
    main()
