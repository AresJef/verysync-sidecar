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
    python scripts/prepare-test-engine.py prepare --package "$ENGINE_TARGET" --parent "$root" --github-env "$GITHUB_ENV"
    python scripts/prepare-production-run.py --commit "$GITHUB_SHA" --toolchain "$TOOLCHAIN" \
      --package "$archive" --work "$build"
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
      --build-receipt "$build/build-receipt.json" --crate "$archive" --crate-sha256 "$PACKAGE_SHA256"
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
    exported=0
    record_exit evidence-export python scripts/section32-diagnostic-evidence.py "$root" "$evidence" || exported=$?
    if [[ $cleanup != 0 ]]; then exit "$cleanup"; fi
    exit "$exported"
    ;;
  *)
    exit 2
    ;;
esac
