# API compatibility

The first stable series, 0.1.x, began with 0.1.0. Within each stable minor
series, compatible updates keep existing public Rust APIs usable. Intentional
breaking changes require a SemVer-incompatible version and a complete migration
guide. See the [0.1 to 0.2 migration guide](migration-0.1-to-0.2.md).
Updates within 0.2.x will maintain SemVer compatibility.

In application code, match public error variants and inspect typed status and
outcome fields. Log messages and dialog text can change to explain the same
result more clearly. Keep documented machine output and explicit protocol
values stable.

## Verify the checker

CI uses
[`cargo-semver-checks v0.51.0`](https://github.com/obi1kenobi/cargo-semver-checks/releases/tag/v0.51.0)
and Rust 1.99.1, separately from the SDK's Rust 1.89 minimum. Installation is an
explicit CI step with an official fixed archive size and SHA-256. Cargo does not
download or execute this tool while building or consuming the SDK.

From a source checkout, `.github/scripts/check-api-compatibility-tool.py` verifies the checker against
independent toy crates. Identical APIs must pass. Removing a public function must produce
exit 100 and the specific `function_missing` diagnostic. A removed optional API
is invisible in the default feature set but must fail with `--all-features`.
Any unexpected exit, including an infrastructure/build error, fails the self-test.
The fixtures have no dependencies and their checks run with Cargo offline.

## Compare the release candidate

Use the first published stable release of each series as its immutable
baseline. The published pins below identify each `verysync-sidecar-<version>.crate`.
Keep the 0.1.x pins for historical comparisons and migration review.

| Tag | Source commit | Archive SHA-256 |
| --- | --- | --- |
| `v0.1.0` | `99ee1036b70b9b115df26ca76c57559e7dc038a3` | `1d1e7d0d3ef4ac4dcf063b8e4d3ac336bd823fd056e5aae84c5dbaaf24d6cbfe` |
| `v0.1.1` | `1918028860f710f67e5e1ae5266eefe408ff6519` | `3b72ddcd6f28dbdfee7fd3153c318321a645efdb5aa76cd4957c5765834638bb` |
| `v0.2.0` | `3a1fd4839493f288dc3879f29f74cc367b59bb92` | `8592db909a7685bf4f02f7db8c6b4d9906d8b6b5c7f4d0e17fa0653cd4c92037` |

For 0.2.0 itself and every stable 0.2.x patch, `package-compatibility.yml`
downloads and verifies `verysync-sidecar-0.2.0.crate`. It runs
`.github/scripts/check-control-candidate-compatibility.py` with the frozen
`--candidate` and `--identity`, plus
`--baseline <path-to-0.2.0.crate> --baseline-identity 0.2.0 --release-type patch`.
Each profile must execute at least one rule and exit successfully. Check
`minimal` (`--only-explicit-features` with none selected), `default` and `all`
(`--all-features`). Record the source, package and feature coverage for each
supported target. Also review APIs added by later stable releases in the series.

For 0.2.1 and subsequent 0.2.x patches, the checker rejects `--self-check`,
a different baseline and release types `minor` or `major`. Bump the version in
`Cargo.toml` before introducing changes that require a minor or major release.
Reserve patch self-checks for offline testing of 0.2.0.

Separately, pass the frozen package metadata to
`.github/scripts/check-migration-reconciliation.py` with `--identity`. It
verifies the candidate archive, version and source, then reconciles the
`v0.1.1 -> v{candidate_version}` findings against the migration guide.
The development snapshot used for reconciliation cannot serve as a patch baseline.

Version and migration review must handle intentional incompatible changes before
publishing them. Do not suppress a failed check or change its baseline just to
obtain a green result. A changed checker/compiler needs a new controlled self-test.

SemVer checks complement API review, compile tests for callers and actual native
behavior tests. They do not prove authentication, data retention, process cleanup,
licensed capabilities, WAN behavior or resource use. Passing the tool self-test
does not pass the SDK's formal compatibility or complete release gate.
