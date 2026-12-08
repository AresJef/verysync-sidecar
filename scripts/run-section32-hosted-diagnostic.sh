#!/usr/bin/env bash
set -euo pipefail
root="$RUNNER_TEMP/section32-a"
build="$root/build"
evidence="$root/evidence"
checkout="$build/unpacked/verysync-sidecar-0.1.2"
archive="$RUNNER_TEMP/k3-package/verysync-sidecar-0.1.2.crate"

record_exit() {
    local stage="$1" code=0
    shift
    if "$@"; then
        code=0
    else
        code=$?
    fi
    printf '{"stage":"%s","exit":%d}\n' "$stage" "$code" >"$evidence/exit-$stage.json"
    return "$code"
}

case "$1" in
  prepare)
    mkdir -p "$evidence"
    # Keep engine downloads, binaries and data outside the upload directory.
    rustup toolchain install "$TOOLCHAIN" --profile minimal
    cargo +"$TOOLCHAIN" fetch --locked
    python -m pip install --no-cache-dir -r scripts/resource-test-requirements.txt
    prepare_sdk=(python scripts/prepare-production-run.py --commit "$GITHUB_SHA"
                 --toolchain "$TOOLCHAIN" --package "$archive" --work "$build")
    prepare_engine=(python scripts/prepare-test-engine.py prepare --package "$ENGINE_TARGET"
                    --parent "$root" --github-env "$GITHUB_ENV")
    if [[ "$ENGINE_TARGET" == linux-amd64-standard ]]; then
      record_exit linux-engine-prepare "${prepare_engine[@]}" >"$root/prepared-engine.json"
      python -c '
import json, sys
from pathlib import Path
record = json.loads(Path(sys.argv[1]).read_bytes())
catalog = json.loads(Path("releases/verysync-v2.33.2-standard-binaries.json").read_bytes())
pinned, = (row for row in catalog["packages"] if row["id"] == record["package"])
if record["version"] != catalog["version"] or any(
        record[key] != pinned[key] for key in ("archive_sha256", "binary_sha256")):
    raise SystemExit("The Linux engine bytes differ from the fixed official program.")
print(json.dumps({key: record[key] for key in ("package", "version", "archive_sha256", "binary_sha256")}, sort_keys=True))
' "$root/prepared-engine.json" >"$evidence/linux-engine-prepared.json"
      record_exit linux-sdk-build "${prepare_sdk[@]}"
    else
      "${prepare_engine[@]}"
      "${prepare_sdk[@]}"
    fi
    ;;
  windows)
    export TEMP="$root" TMP="$root" TMPDIR="$root"
    export SECTION32_DOWNLOAD_RECEIPTS="$evidence"
    record_exit windows-loopback cargo +"$TOOLCHAIN" test --manifest-path "$checkout/Cargo.toml" --target-dir "$build/target" \
      --release --locked --offline --features engine-tests,download --test transport_contract \
      download_receipt_ -- --test-threads=1 --nocapture
    record_exit windows-os-control cargo +"$TOOLCHAIN" test --manifest-path "$checkout/Cargo.toml" --target-dir "$build/target" \
      --release --locked --offline --features engine-tests,download --lib \
      download_staging_recovers_after_a_real_sharing_conflict_releases -- --test-threads=1 --nocapture
    record_exit windows-smoke python scripts/run-production-reliability.py --scope smoke --root "$root/windows-smoke" \
      --build-receipt "$build/build-receipt.json"
    ;;
  linux)
    export TMPDIR="$root"
    record_exit linux-diagnostic python scripts/section32-linux-rss.py --root "$root/linux-diagnostic" \
      --receipt "$build/build-receipt.json" --timeline "$evidence/linux-timeline.jsonl"
    ;;
  cleanup)
    mkdir -p "$evidence"
    cleanup=0
    if [[ -n "${VERYSYNC_TEST_BINARY:-}" ]]; then
      record_exit engine-cleanup python scripts/prepare-test-engine.py check-cleanup || cleanup=$?
    else
      printf '{"stage":"engine-cleanup","exit":null,"reason":"engine_not_prepared"}\n' >"$evidence/exit-engine-cleanup.json"
    fi
    exit "$cleanup"
    ;;
  *)
    exit 2
    ;;
esac
