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

For each stable series, record the baseline package's exact crates.io version
and checksum together with the commit at the corresponding GitHub tag. For
0.1.x, use the published `verysync-sidecar` 0.1.0 and the commit at `v0.1.0`.
Bind the source, package and verified feature and platform scope in the release
record. Use the first accepted, published release of each subsequent series
as its immutable baseline.

For compatible updates, compare the candidate's complete public Rust API against
that baseline using `--baseline-rev` with the recorded commit or
`--baseline-version` with the exact published version. On each supported target,
check default features, `--only-explicit-features` with no features selected,
and `--all-features`. Also check public Rust APIs added by every previously
accepted stable release in the same series, including subsequent patch or
minor releases within that series.

Version and migration review must handle intentional incompatible changes before
publishing them. Do not suppress a failed check or change its baseline just to
obtain a green result. A changed checker/compiler needs a new controlled self-test.

SemVer checks complement API review, compile tests for callers and actual native
behavior tests. They do not prove authentication, data retention, process cleanup,
licensed capabilities, WAN behavior or resource use. Passing the tool self-test
does not pass the SDK's formal compatibility or complete release gate.
