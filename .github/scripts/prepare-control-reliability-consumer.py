"""Compile an independent example consumer using the actual candidate archive."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tomllib

from consumer_harness import checkout, sha256, unpack, write_manifest

EXAMPLES = {
    "manage_owned": "VERYSYNC_TEST_MANAGED_EXAMPLE",
    "gui_listener_recovery": "VERYSYNC_TEST_RECOVERY_EXAMPLE",
    "observe_control": "VERYSYNC_TEST_OBSERVATION_EXAMPLE",
    "preview_control": "VERYSYNC_TEST_PREVIEW_EXAMPLE",
    "preflight_control": "VERYSYNC_TEST_PREFLIGHT_EXAMPLE",
}


def checked(command, cwd, log):
    with log.open("xb") as output:
        exit_status = subprocess.run(command, cwd=cwd, stdout=output, stderr=subprocess.STDOUT,
                                     timeout=900, check=False).returncode
    if exit_status:
        print("\n".join(log.read_text(encoding="utf-8", errors="replace").splitlines()[-30:]))
        raise SystemExit(exit_status)


def prepare(args):
    source = args.source.resolve(strict=True)
    root = args.work.resolve()
    root.mkdir(mode=0o700)
    proof = args.evidence.resolve()
    proof.mkdir(mode=0o700, parents=True)
    identity = checkout(source)
    manifest = tomllib.loads((source / "Cargo.toml").read_text(encoding="utf-8"))
    package = manifest["package"]
    crate_name, version = package["name"], package["version"]
    if crate_name != "verysync-sidecar":
        raise ValueError("unexpected candidate crate")
    examples = EXAMPLES.copy()
    if args.reopen_receipt:
        examples["reopen_receipt"] = "VERYSYNC_TEST_REOPEN_RECEIPT_EXAMPLE"
    cargo_path = args.cargo or shutil.which("cargo")
    if not cargo_path:
        raise ValueError("Cargo was not located")
    cargo = [str(Path(cargo_path).absolute()), "+" + args.toolchain]
    managed_helper = Path("examples/common/owned_shutdown.rs")
    source_record = {
        "owned_shutdown_example_helper_sha256": sha256(source / managed_helper),
        "source": identity[0],
        "tree": identity[1],
        "version": version,
        "locked_source_dependencies_sha256": sha256(source / "Cargo.lock"),
        "example_source_sha256": sha256(source / "examples/gui_listener_recovery.rs"),
        "example_sources_sha256": {
            name: sha256(source / "examples" / f"{name}.rs") for name in examples
        },
    }
    if args.candidate is None:
        packed = root / "package-target"
        checked([*cargo, "package", "--locked", "--offline", "--target-dir", str(packed)],
                source, proof / "package.log")
        archive = packed / "package" / f"{crate_name}-{version}.crate"
    else:
        archive = args.candidate.resolve(strict=True)
    package_record = {
        **source_record,
        "candidate_crate_sha256": sha256(archive),
        "candidate_crate_bytes": archive.stat().st_size,
    }
    if args.candidate_identity is not None:
        frozen = json.loads(args.candidate_identity.read_text(encoding="utf-8"))
        if frozen != package_record:
            raise ValueError("candidate artifact does not match the frozen package and checkout")
    candidate = unpack(archive, root / "unpacked", package_record)
    if args.package_only:
        frozen_archive = proof / "candidate.crate"
        shutil.copyfile(archive, frozen_archive)
        if sha256(frozen_archive) != package_record["candidate_crate_sha256"]:
            raise ValueError("the frozen archive differs from the verified package")
        (proof / "package.json").write_text(json.dumps(package_record, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(package_record))
        return

    fixture = root / "consumer"
    (fixture / "src").mkdir(parents=True)
    (fixture / "src/main.rs").write_text("fn main() {}\n", encoding="utf-8")
    (fixture / "examples").mkdir()
    for name, expected in source_record["example_sources_sha256"].items():
        source_example = candidate / "examples" / f"{name}.rs"
        if sha256(source_example) != expected:
            raise ValueError(f"packaged example differs from the candidate source: {name}")
        shutil.copyfile(source_example, fixture / "examples" / source_example.name)
    if sha256(candidate / managed_helper) != source_record["owned_shutdown_example_helper_sha256"]:
        raise ValueError("packaged shutdown helper differs from the checked-out version")
    (fixture / managed_helper.parent).mkdir()
    shutil.copyfile(candidate / managed_helper, fixture / managed_helper)
    options = {
        "default": "",
        "minimal": ", default-features = false",
        "all": ", features = " + json.dumps(sorted(set(manifest["features"]) - {"default"})),
    }[args.profile]
    write_manifest(source, fixture, candidate, "listener-recovery-candidate-consumer",
                   ("serde", "serde_json", "tempfile", "tokio"), options=options)
    consumer_target = root / "consumer-target"
    checked([*cargo, "generate-lockfile", "--offline"], fixture, proof / "consumer-lock.log")
    checked([*cargo, "build", "--locked", "--offline", "--target-dir", str(consumer_target),
             "--examples"], fixture, proof / "consumer-build.log")
    suffix = ".exe" if os.name == "nt" else ""
    executables = {
        name: consumer_target / "debug" / "examples" / (name + suffix) for name in examples
    }
    result = {
        **package_record,
        "consumer_lock_sha256": sha256(fixture / "Cargo.lock"),
        "example_executable_sha256": sha256(executables["gui_listener_recovery"]),
        "example_executables_sha256": {
            name: sha256(executable) for name, executable in executables.items()
        },
        "consumer_feature_profile": args.profile,
        "consumer_uses_independently_unpacked_candidate": True,
        "used_shared_candidate_archive": args.candidate is not None,
    }
    (proof / "build.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    with args.github_env.open("a", encoding="utf-8") as output:
        for name, executable in executables.items():
            env_path = executable.absolute().as_posix()
            if "\n" in env_path or "\r" in env_path:
                raise ValueError("external example path contains an environment separator")
            output.write(f"{examples[name]}={env_path}\n")
    print(json.dumps(result))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=Path.cwd())
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--github-env", type=Path)
    parser.add_argument("--package-only", action="store_true")
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--candidate-identity", type=Path)
    parser.add_argument("--profile", choices=["default", "minimal", "all"], default="default")
    parser.add_argument("--reopen-receipt", action="store_true",
                        help="include the section 31 receipt example in the frozen identity and consumer")
    parser.add_argument("--cargo")
    parser.add_argument("--toolchain", default="1.89.0")
    args = parser.parse_args()
    if (args.candidate is None) != (args.candidate_identity is None):
        parser.error("an external candidate requires its archive and recorded identity")
    if args.package_only and args.candidate is not None:
        parser.error("packing a candidate requires the clean source checkout")
    if not args.package_only and args.github_env is None:
        parser.error("the compiled consumer requires a private environment output")
    prepare(args)
