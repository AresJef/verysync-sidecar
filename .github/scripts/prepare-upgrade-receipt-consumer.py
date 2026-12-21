"""Build a test consumer of an independently unpacked frozen upgrade crate."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

from consumer_harness import REPOSITORY, checkout, copy_tests, sha256, unpack, write_manifest

UPGRADE_TESTS = (
    "upgrade_engine.rs", "upgrade_receipt_contract.rs",
    "upgrade_engine/full_index_upgrade_cases.rs", "upgrade_engine/state_copy_retention_native.rs",
    "upgrade_engine/upgrade_process_contracts.rs",
    "common/concurrent_http.rs", "common/env.rs", "common/http_wire.rs", "common/lifecycle.rs",
    "common/managed_fixture.rs", "common/net.rs", "common/preferences.rs",
    "common/private_fixture_directory.rs", "common/process_window.rs", "common/setting_dat.rs",
    "common/test_scripts.rs", "common/upgrade_receipt_native.rs",
    "common/windows_cleanup_diagnostic.rs", "common/windows_fixture.rs",
    *("upgrade_engine/receipt_native/" + name + ".rs" for name in (
        "admission", "blocked_cli", "boundaries", "checkpoint", "fixture", "imports",
        "lost_reply", "partial_archive", "readiness", "replacement", "unanswered",
    )),
)


def native_digest(hashes):
    receipt = {name: digest for name, digest in hashes.items()
               if name.startswith("upgrade_engine/") or name == "common/upgrade_receipt_native.rs"}
    return hashlib.sha256(json.dumps(receipt, sort_keys=True).encode()).hexdigest()


def prepare(args):
    identity = json.loads(args.identity.read_bytes())
    if checkout(args.source) != (identity["source"], identity["tree"]):
        raise ValueError("wrong candidate checkout")
    if sha256(args.source / "Cargo.lock") != identity["locked_source_dependencies_sha256"]:
        raise ValueError("wrong candidate source lockfile")
    args.work.mkdir(mode=0o700)
    package = unpack(args.crate, args.work / "unpacked", identity)
    consumer = args.work / "consumer"
    hashes = copy_tests(args.source, identity["source"], consumer / "tests", UPGRADE_TESTS)
    scripts = args.scripts_dir.resolve(strict=True)
    if not (scripts / "verify-owned-processes.py").is_file():
        raise ValueError("missing host process inventory helper")
    config = consumer / ".cargo"
    config.mkdir()
    (config / "config.toml").write_text(
        f'[env]\nVERYSYNC_TEST_SCRIPTS_DIR = {json.dumps(str(scripts), ensure_ascii=False)}\n',
        encoding="utf-8")
    # External egress uses the same two targets in both feature configurations.
    features = {"engine-tests": []}
    if args.sdk_completion:
        features.update({"default": ["tls"], "tls": ["verysync-sidecar/tls"],
                         "download": ["verysync-sidecar/download"]})
    write_manifest(args.source, consumer, package, "verysync-upgrade-receipt-consumer",
                   ("rmpv", "serde", "serde_json", "sha2", "tempfile", "tokio", "url"),
                   features=features)
    subprocess.run(["cargo", "+" + args.toolchain, "generate-lockfile", "--offline"],
                   cwd=consumer, timeout=60, check=True)
    print(json.dumps({
        "VERYSYNC_TEST_SCRIPTS_DIR": str(scripts),
        "source": identity["source"],
        "tree": identity["tree"],
        "crate_sha256": identity["candidate_crate_sha256"],
        "consumer_lock_sha256": sha256(consumer / "Cargo.lock"),
        "unpacked_crate_lock_sha256": sha256(package / "Cargo.lock"),
        "native_test_source_sha256": native_digest(hashes),
        "consumer_test_sources_sha256": hashes,
        "consumer_fixture_sources_sha256": {},
        "consumer_uses_separately_unpacked_package": True,
    }, sort_keys=True))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", "--source-root", type=Path, default=REPOSITORY,
                        help="checkout to verify against the frozen crate identity")
    parser.add_argument("--scripts-dir", type=Path, default=Path(__file__).resolve().parent)
    parser.add_argument("--work", required=True, type=Path)
    parser.add_argument("--crate", required=True, type=Path)
    parser.add_argument("--identity", required=True, type=Path)
    parser.add_argument("--toolchain", required=True)
    parser.add_argument("--sdk-completion", action="store_true",
                        help="enable the SDK completion shard feature set")
    prepare(parser.parse_args())
