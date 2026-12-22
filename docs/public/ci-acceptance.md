# CI execution and acceptance

Nine of the fourteen workflows bind release evidence. Check all 61 jobs at
their recorded commits and final attempts. Pull request results help review
changes. For release acceptance, dispatch the five heavy workflows manually.

| Lane | Workflow | Jobs and evidence |
| --- | --- | --- |
| quality | quality.yml | 2 compiler, test, lint, docs and RustSec jobs |
| contracts | cross-os-contracts.yml | 3 offline contract jobs on Linux, macOS and Windows |
| hygiene | repo-hygiene.yml | 1 repository and history check |
| package | package-compatibility.yml | 1 archive, SemVer, consumer and 32-bit check |
| engine | engine-tests.yml | 29 native and catalog jobs |
| resources | resource-collection.yml | 6 v35 profiles including Intel bounds |
| platform | platform-matrix.yml | 15 static link, compatibility and QEMU jobs |
| windows_amd64_packets | windows-sdk-wire.yml | 3 peer, sender and packet jobs |
| windows_arm64_packets | windows-arm64-sdk-wire.yml | 1 native packet job |

The first four lanes always run on the candidate, by dispatch or a push to
main or `ci/release/**`. Tier 1 runs all nine on that commit. Tier 0 permits
heavy results from one verified ancestor after both input digests and the
major and minor versions match. Follow the [release checklist](release-checklist.md)
for scheduling, ancestry and publication checks. Skipped steps, incomplete
attempts and unsuccessful cleanup cannot establish acceptance.

The native manifest `.github/native-shards.json` expands six platforms across
four shards (core lifecycle, configuration and sync, files and storage with
P2P, and external egress), plus one catalog and four host jobs. Check the
controlled loopback upgrade metadata witness and pinned archive in the
external egress shard. The 16 Linux and Windows shards run in a separate matrix
from the eight macOS shards. macOS runs in two sequential matrices,
`native-macos-wave1` and `native-macos-wave2`. Each allows three concurrent
jobs for pull requests or four for manual dispatches. The second wave waits
for the first to finish, even if it fails. It requires a successful
`artifact-catalog` and skips cancelled runs (`!cancelled()`).
Only newer pull request runs on the same ref cancel earlier runs.
The shared preparation action leaves verification and cleanup visible in
each job. All 29 display names remain required.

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
