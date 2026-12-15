# CI execution and acceptance

Eight of the twelve workflows bind release evidence. Check all 58 jobs at
their recorded commits and final attempts. Pull request results help review
changes. For release acceptance, dispatch the five heavy workflows manually.

| Lane | Workflow | Jobs and evidence |
| --- | --- | --- |
| quality | quality.yml | 2 compiler, test, lint, docs and RustSec jobs |
| hygiene | repo-hygiene.yml | 1 repository and history check |
| package | package-compatibility.yml | 1 archive, SemVer, consumer and 32-bit check |
| engine | engine-tests.yml | 29 native and catalog jobs |
| resources | resource-collection.yml | 6 v35 profiles including Intel bounds |
| platform | platform-matrix.yml | 15 static link, compatibility and QEMU jobs |
| windows_amd64_packets | windows-sdk-wire.yml | 3 peer, sender and packet jobs |
| windows_arm64_packets | windows-arm64-sdk-wire.yml | 1 native packet job |

The first three lanes always run on the candidate, by dispatch or a push to
main or `ci/release/**`. Tier 1 runs all eight on that commit. Tier 0 permits
heavy results from one verified ancestor after both input digests and the
major and minor versions match. Follow the [release checklist](release-checklist.md)
for scheduling, ancestry and publication checks. Skipped steps, incomplete
attempts and unsuccessful cleanup cannot establish acceptance.

The native manifest `.github/native-shards.json` expands six platforms across
four shards (core lifecycle, configuration and sync, files and storage with
P2P, and external egress), plus one catalog and four host jobs. Check the
controlled loopback upgrade metadata witness and pinned archive in the
external egress shard. A manual `probe_live_upgrade_metadata` run observes
the upstream feed separately and cannot replace that gate.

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
