# CI execution and acceptance

Use the recorded commit and attempt to decide which CI results count toward a
release. A passing pull request alone cannot qualify a release candidate. To
choose an SDK version for your application, see the [0.3.0 compatibility
policy](api-compatibility.md).

Ten of the sixteen workflows bind release evidence. Check all 61 jobs at
their recorded commits and final attempts. Pull request results help review
changes. For release acceptance, dispatch the five heavy workflows manually.

| Lane | Workflow | Jobs and evidence |
| --- | --- | --- |
| quality | quality.yml | 2 compiler, test, lint, docs and RustSec jobs |
| contracts | cross-os-contracts.yml | 3 offline contract jobs on Linux, macOS and Windows |
| hygiene | repo-hygiene.yml | 1 repository and history check |
| package | package-compatibility.yml | 1 archive, SemVer, consumer and 32-bit check |
| release_contracts | `.github/workflows/release-contracts.yml` | 1 release metadata and repository contract job |
| engine | engine-tests.yml | 29 native and catalog jobs |
| resources | resource-collection.yml | 6 v35 profiles including Intel bounds |
| platform | platform-matrix.yml | 15 static link, compatibility and QEMU jobs |
| windows_amd64_packets | windows-sdk-wire.yml | 2 jobs, `fixture` and `wire` |
| windows_arm64_packets | windows-arm64-sdk-wire.yml | 1 native packet job |

The first five lanes always run on the candidate, by dispatch or a push to
main or `ci/release/**`. Tier 1 runs all ten on that commit. Tier 0 permits
heavy results from one verified ancestor after both input digests and the
major and minor versions match. Follow the [release checklist](release-checklist.md)
for scheduling, ancestry and publication checks. Skipped steps, incomplete
attempts and unsuccessful cleanup cannot establish acceptance.

The native manifest `.github/native-shards.json` expands six platforms across
four shards (core lifecycle, configuration and sync, files and storage with
P2P, and external egress), plus one catalog and four host jobs. Check the
controlled loopback upgrade metadata witness and pinned archive in the
external egress shard. The 16 Linux and Windows shards run in a separate matrix
from the eight macOS shards. The two independent matrices `native-macos-amd64`
and `native-macos-arm64` each use `needs: artifact-catalog`, `max-parallel: 2`
and `fail-fast: false`. Neither architecture waits for the other. The first
three shards each have 60 minutes. External egress has 35 minutes, or 40 on
Intel macOS.
Only newer pull request runs on the same ref cancel earlier runs.
The shared preparation action leaves verification and cleanup visible in
each job. All 29 display names remain required.

In `windows-sdk-wire.yml`, the Linux `fixture` job supplies the peer ISO.
The 25-minute `wire` job builds the SDK harness once on native Windows AMD64
and checks its digest before use. There is no separate sender job.

The read-only release contracts workflow uses `contents: read`. Only a manual
`workflow_dispatch` starts `release.yml`. Its `publish` job alone receives
`contents: write`, `actions: read` and `checks: read`.

## Additional workflows and artifact retention

In `production-continuity.yml`, six independent platform jobs depend only on
`package`. Each invokes the local `workflow_call` in
`.github/workflows/production-continuity-platform.yml`. On that platform,
`calibration` (145 minutes) precedes `hosted` (310 minutes). Before download,
`hosted` checks the attempt-specific input name against the package and
`producer_attempt`. It recomputes the SHA-256 of the sorted file manifest and
checks `origin.json` for the same commit, run and producer attempt, which
cannot exceed the current attempt. Rerun that platform pair if its inputs
expire. Rerun the whole round if the continuity package expires.

In `packet-qos-validation.yml`, one `observe` matrix covers four profiles
with `fail-fast: false` and a 30-minute timeout per profile.
Verify IPv4 results and cleanup before preparing an isolated IPv6
test. Each profile uploads one combined report per attempt.

The nine upload sites set retention by role. Keep the Windows ISO, continuity
package and calibration inputs for two days, `native-frozen-package` and the
three calibration, hosted and packet reports for three days, and both
`native-resources-*` reports for seven days. No workflow grants `actions: write`
or deletes artifacts automatically. Retries of `wire` and `hosted` need their
transfer inputs.

## Native test boundaries

Use `acceptance-node-validation.yml` for finite isolated node checks.
For isolated Unix socket fixtures, including on macOS, use a private
`TMPDIR` whose raw and resolved paths each fit in 53 bytes. The wrapper checks
both paths and never silently rewrites `TMPDIR`. Run the fixture in a subshell
with a fresh directory (mode 0700) and remove it after fixture cleanup.

```sh
(
  TMPDIR="$(mktemp -d /tmp/vs-ci.XXXXXX)" || exit 1
  export TMPDIR
  # Run the isolated fixture and its cleanup here.
  rmdir "$TMPDIR"
)
```

Tier 2 live probes in `upstream-live-probes.yml` cover upgrade metadata,
Bing wallpaper, official tracker registration and public-CA LDAP separately.
They cannot replace the deterministic Tier 1 checks.

The Windows native-browser acceptance job is required on applicable pull requests
and manual runs for both AMD64 and ARM64. It first verifies owned protocol
capture and exact restoration of the current effective per-user association,
then runs the public Rust SDK browser case against a fixed private core. Both
steps must succeed; neither is enabled by a research-branch prefix or optional
manual flag. The case checks actual verified/unverified dispatch, continuing
owned actors, observed native-root cancellation, preserved caller data and
identity, normal owned process exit and final exact-program cleanup. Existing
UserChoice values and installed browser files remain untouched. A guarded refusal
or skipped/incomplete execution does not establish native browser support. The
original opt-in observations retain their actual source identity; complete current
Windows execution remains required for final acceptance.
