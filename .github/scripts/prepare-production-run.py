#!/usr/bin/env python3
"""Build the supervised resource workload from an exact, clean Cargo package."""

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tomllib

from consumer_harness import checkout, copy_tests, sha256, unpack, write_manifest

TRANSFER_TESTS = (
    "file_transfer_engine.rs", "file_transfer_engine/file_only_download.rs",
    "file_transfer_engine/heap_observation.rs", "file_transfer_engine/production_reliability.rs",
    "file_transfer_engine/production_upload_fault.rs", "file_transfer_engine/single_file_version_probe.rs",
    "file_transfer_engine/verified_file_download.rs",
    "common/concurrent_http.rs", "common/download_failure_diagnostics.rs", "common/env.rs",
    "common/http_proxy.rs", "common/http_wire.rs", "common/lifecycle.rs", "common/managed_fixture.rs",
    "common/net.rs", "common/private_fixture_directory.rs", "common/resource_faults.rs",
    "common/resource_fixture.rs", "common/windows_fixture.rs",
)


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
    if not binary.is_file() or binary.is_symlink() or sha256(binary) != receipt.get("sdk_binary_sha256"):
        raise ValueError("calibration workload executable differs from its sealed receipt")
    target.mkdir()
    executable = target / binary_name
    shutil.copyfile(binary, executable)
    if sha256(executable) != receipt["sdk_binary_sha256"]:
        raise ValueError("the restored workload bytes differ")
    executable.chmod(0o700)
    return executable


def export_workload(destination, receipt):
    destination.mkdir(mode=0o700)
    binary_name = portable_binary_name()
    binary = destination / binary_name
    shutil.copyfile(receipt["sdk_binary"], binary)
    if sha256(binary) != receipt["sdk_binary_sha256"]:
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
    root = Path.cwd().resolve()
    commit, source_tree = checkout(root, options.commit)
    lock_sha256 = sha256(root / "Cargo.lock")
    version = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))["package"]["version"]
    work = options.work
    work.mkdir(mode=0o700)
    work = work.resolve(strict=True)
    cargo = [options.cargo, "+" + options.toolchain]
    if options.package is None:
        subprocess.run(
            cargo + ["package", "--no-verify", "--locked", "--offline", "--target-dir", str(work / "package")],
            check=True, timeout=120, cwd=root,
        )
        packages = list((work / "package" / "package").glob("*.crate"))
        if len(packages) != 1:
            raise RuntimeError("expected a single frozen Cargo archive")
        crate = packages[0]
    else:
        crate = options.package.resolve(strict=True)
    archive_hash = sha256(crate)
    archive_size = crate.stat().st_size
    package = unpack(crate, work / "unpacked", {
        "source": commit, "version": version, "locked_source_dependencies_sha256": lock_sha256,
        "candidate_crate_sha256": archive_hash, "candidate_crate_bytes": archive_size,
    })
    target = work / "target"
    identity = {
        "commit": options.commit, "tree": source_tree, "cargo_lock_sha256": lock_sha256,
        "crate_size": archive_size, "crate_sha256": archive_hash,
        "toolchain": options.toolchain,
    }
    if options.restore_workload is None:
        consumer = work / "consumer"
        copy_tests(root, commit, consumer / "tests", TRANSFER_TESTS)
        write_manifest(root, consumer, package, "production-reliability-consumer",
                       ("bzip2", "flate2", "lz4_flex", "lzma-rust2", "rawzip", "reqwest", "serde",
                        "serde_json", "sha2", "snap", "tar", "tempfile", "tokio"),
                       features={"engine-tests": ["verysync-sidecar/engine-tests"],
                                 "download": ["verysync-sidecar/download"]})
        # Keep the calibrated package's transitive versions when adding the consumer root.
        shutil.copyfile(package / "Cargo.lock", consumer / "Cargo.lock")
        subprocess.run(cargo + ["tree", "--offline", "--all-features", "--depth", "0"],
                       cwd=consumer, stdout=subprocess.DEVNULL, check=True, timeout=60)
        executable = build_workload(cargo, target, consumer, work / "build.jsonl")
    else:
        executable = restore_workload(options.restore_workload, target, identity)
    receipt = {**identity, "crate": str(crate), "sdk_binary": str(executable),
               "sdk_binary_sha256": sha256(executable)}
    checkout(root, commit, source_tree)
    write_receipt(work / "build-receipt.json", receipt)
    if options.export_workload is not None:
        export_workload(options.export_workload, receipt)
    print(json.dumps({name: value for name, value in receipt.items() if name not in {"sdk_binary", "crate"}}, sort_keys=True))


if __name__ == "__main__":
    main()
