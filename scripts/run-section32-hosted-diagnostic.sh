#!/usr/bin/env bash
set -euo pipefail
root="$RUNNER_TEMP/section32-a"
build="$root/build"
checkout="$build/unpacked/verysync-sidecar-0.1.2"
archive="$RUNNER_TEMP/k3-package/verysync-sidecar-0.1.2.crate"
case "$1" in
  prepare)
    mkdir -p "$root"
    # All output is limited to fixed identities and test-side readbacks.
    rustup toolchain install "$TOOLCHAIN" --profile minimal
    cargo +"$TOOLCHAIN" fetch --locked
    python -m pip install --no-cache-dir -r scripts/resource-test-requirements.txt
    python scripts/prepare-test-engine.py prepare --package "$ENGINE_TARGET" --parent "$root" --github-env "$GITHUB_ENV"
    python scripts/prepare-production-run.py --commit "$GITHUB_SHA" --toolchain "$TOOLCHAIN" \
      --package "$archive" --work "$build"
    ;;
  windows)
    export TEMP="$root" TMP="$root" TMPDIR="$root"
    cargo +"$TOOLCHAIN" test --manifest-path "$checkout/Cargo.toml" --target-dir "$build/target" \
      --release --locked --offline --features engine-tests,download --test transport_contract \
      download_receipt_ -- --test-threads=1 --nocapture
    cargo +"$TOOLCHAIN" test --manifest-path "$checkout/Cargo.toml" --target-dir "$build/target" \
      --release --locked --offline --features engine-tests,download --lib \
      download_staging_recovers_after_a_real_sharing_conflict_releases -- --test-threads=1 --nocapture
    python scripts/run-production-reliability.py --scope smoke --root "$root/windows-smoke" \
      --build-receipt "$build/build-receipt.json"
    for record in "$root/windows-smoke/instruments"/download-*.jsonl; do
      test -f "$record"
      cat "$record"
    done
    ;;
  linux)
    export TMPDIR="$root"
    python scripts/section32-linux-rss.py --root "$root/linux-diagnostic" --receipt "$build/build-receipt.json"
    ;;
  cleanup)
    if [[ -n "${VERYSYNC_TEST_BINARY:-}" ]]; then
      python scripts/prepare-test-engine.py check-cleanup
    fi
    for lane in "$root/windows-smoke" "$root/linux-diagnostic"; do
      if [[ -f "$lane/execution.json" ]]; then cat "$lane/execution.json"; fi
      if [[ -f "$lane/cleanup.log" ]]; then cat "$lane/cleanup.log"; fi
    done
    ;;
  *)
    exit 2
    ;;
esac
