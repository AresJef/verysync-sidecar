#!/usr/bin/env python3
"""Render the copyable Section 31.1 replay from its sealed candidate identity."""

import argparse
import json
from pathlib import Path
import shlex
import sys


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", required=True, type=Path)
    args = parser.parse_args()
    evidence = args.candidate.resolve(strict=True)
    identity = json.loads((evidence / "candidate.json").read_bytes())
    print(f"""# Replay the frozen Section 31.1 candidate

Source: `{identity['source']}`  
Tree: `{identity['tree']}`  
Crate: {identity['candidate_crate_bytes']:,} bytes, SHA-256 `{identity['candidate_crate_sha256']}`.

Run the whole block from any working directory with Git, Python 3.13, Rust
1.85.0, an offline Cargo cache, and permission to use an isolated loopback
fixture. All outputs go to the new private directory printed at the end.
Set `VERYSYNC_REPLAY_PYTHON` to an alternative Python 3.13 binary if needed.

```sh
(
set -eu
evidence={shlex.quote(str(evidence))}
py="${{VERYSYNC_REPLAY_PYTHON:-{sys.executable}}}"
export PATH="${{CARGO_HOME:-$HOME/.cargo}}/bin:$PATH"
scratch=$(mktemp -d /private/tmp/vss-s311-review.XXXXXX)
chmod 700 "$scratch"
printf 'Starting directory: %s\\nReplay directory: %s\\n' "$PWD" "$scratch"
(cd "$evidence" && shasum -a 256 -c --quiet SHA256SUMS)
"$py" -B "$evidence/replay-section31.py" --candidate "$evidence" --output "$scratch/first"
"$py" -B "$evidence/replay-section31.py" --candidate "$evidence" --output "$scratch/second"
for f in matrix.tsv matrix.json coverage-74.json strengthened-25.json operation-navigation.json summary.json diagnostics.json local-recovery-wire.json paired-read-retry-comparison.json hosted/execution-map.tsv hosted/artifacts-index.json; do
  cmp "$scratch/first/$f" "$scratch/second/$f"
done
src="$scratch/first/source"
crate="$evidence/package-a/candidate.crate"
identity="$evidence/candidate.json"
git -C "$src" rev-parse HEAD 'HEAD^{{tree}}'
shasum -a 256 "$crate"
"$py" -B "$src/scripts/prepare-upgrade-receipt-consumer.py" --source "$src" \\
  --toolchain 1.85.0 --sdk-completion --work "$scratch/consumer" --crate "$crate" --identity "$identity"
"$py" -B "$src/scripts/prepare-control-reliability-consumer.py" --source "$src" \\
  --toolchain 1.85.0 --reopen-receipt --work "$scratch/examples" \\
  --evidence "$scratch/examples-evidence" --candidate "$crate" \\
  --candidate-identity "$identity" --github-env "$scratch/examples.env"
set -a
. "$scratch/examples.env"
set +a
export CARGO_TARGET_DIR="$scratch/test-target"
manifest="$scratch/consumer/consumer/Cargo.toml"
review="$(dirname "$evidence")/independent-p9-20261203"
(cd "$review" && shasum -a 256 -c --quiet SHA256SUMS)
cat "$review/device-review.rs" "$review/download-review.rs" >> "$scratch/consumer/consumer/tests/common/control_device_receipt_contracts.rs"
for selector in p9_independent_ sdk311_ sdk31_; do
  cargo +1.85.0 test --locked --offline --manifest-path "$manifest" --test transport_contract "$selector" -- --nocapture --test-threads=1
done
for suite in events_contract upgrade_receipt_contract; do
  cargo +1.85.0 test --locked --offline --manifest-path "$manifest" --test "$suite" -- --nocapture --test-threads=1
done
"$py" -B "$evidence/verify-replay-negative-controls.py" --candidate "$evidence" \\
  --source-tmp "$scratch" --output "$scratch/expected-rejections.json"
"$py" -B "$src/scripts/verify-section31-1-inputs.py" --candidate "$evidence" \\
  --replay "$scratch/first" --output "$scratch/input-checks.json"
printf 'Replay complete. Results: %s\\n' "$scratch"
)
```

The local package tests use a loopback fixture and synthetic files. The six
original native jobs, real file and process receipts, account effects, and
first-use routes are checked from their archived materials by the replay
scripts. To repeat the native first-use routes, use
`scripts/verify-first-success.py` in a separate private workspace with the
matching official VerySync v2.33.2 program and its verified SHA-256.
""")


if __name__ == "__main__":
    main()
