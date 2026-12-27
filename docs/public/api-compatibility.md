# API compatibility

The first stable series, 0.1.x, began with 0.1.0. Within each stable minor
series, compatible updates keep existing public Rust APIs usable. Intentional
breaking changes require a SemVer-incompatible version and a complete migration
guide. See the [0.1 to 0.2 migration guide](migration-0.1-to-0.2.md).
For 0.3.0 follow the [0.2 to 0.3 migration guide](migration-0.2-to-0.3.md)
and [error handling guide](error-handling.md). Updates within 0.3.x maintain
SemVer compatibility.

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

For 0.3.0, run `.github/scripts/check-control-candidate-compatibility.py`
with the frozen `--candidate` and `--identity` and the verified external
`--baseline <path-to-0.2.0.crate> --baseline-identity 0.2.0 --release-type minor`.
The driver uses patch diagnostics to enumerate breaks in each profile.
It reconciles those diagnostics and rustdoc signatures, fields, payloads
and trait implementations against the 0.3.0 migration appendix. A missing,
extra or stale mapping fails the comparison. Require successful reconciliation
for `minimal` (no features), `default` and `all`. Preserve the archive and
checker hashes, feature flags, counts and logs for each profile.

For 0.3.x patches, first pin the published 0.3.0 archive, source commit and
lockfile checksum. Compare against that external baseline with
`--baseline-identity 0.3.0 --release-type patch` and require zero breaks
in all three profiles. A self-comparison cannot qualify a release. Keep the
historical 0.1.1 to 0.2.0 reconciliation separate.

Version and migration review must handle intentional incompatible changes before
publishing them. Do not suppress a failed check or change its baseline just to
obtain a green result. A changed checker/compiler needs a new controlled self-test.

SemVer checks complement API review, compile tests for callers and actual native
behavior tests. They do not prove authentication, data retention, process cleanup,
licensed capabilities, WAN behavior or resource use. Passing the tool self-test
does not pass the SDK's formal compatibility or complete release gate.
