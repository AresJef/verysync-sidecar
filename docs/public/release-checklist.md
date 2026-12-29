# Release checks

Use this checklist to decide which package, platform and network results support
a release. Earlier runs apply to their recorded inputs and cannot by themselves
qualify a new candidate. If you are upgrading an application, follow the
[migration guide for SDK 0.3.0](migration-0.2-to-0.3.md).

Review the exact candidate crate, generated API docs, examples and user-facing
output. Sign off each message or page against the behavior it describes.
Check that caller examples use the candidate's error types and verify that
machine output and private diagnostics retain their contracts.

Release claims describe the behavior verified through the public Rust API on
the recorded test commits with the fixed VerySync v2.33.2 engine. Identify
reused evidence separately. Verify actual consumption of the published package.

## First stable release coverage

The [initial alpha scope](alpha-scope.md) lists the operations tested before the
first stable release.

Release 0.1.0 with VerySync v2.33.2 verified entitled selective sync,
global audit history and automatic local storage jobs in isolated tests.
Separate account tests verified paid license readback, one refresh, persistence
after restart and activation of a trial on an account without Pro. These are
historical results for the tested accounts, program and setups.

The official Pro management tunnel still needs a licensed cross-network session
with verified target identity and actual management operations. Explicit
caller-configured HTTP(S) management retains its separate coverage.

Positive [Local-API](local-api.md) cases that require an official entitlement
remain deferred. The 28 typed entries, ordinary native effects and actual
license refusals retain their separate evidence. Enterprise control is also
deferred until the official caller contract and a dedicated entitlement are
available.

Release 0.1.0 verified live [ordinary cloud account](official-accounts.md)
sign-in, wrong-password rejection (code 2404), persistence across restart
and sign-out followed by an empty account state. The native isolated
blocked-network check returned 5000. Keep those results separate from Pro
session, trial and license validation.

Generating, reading and dismissing a real nonempty pending-device record was
outside the final 0.1.0 acceptance scope under R32. Typed reads, native empty
results and missing-record rejection retain their evidence. Pending-folder
validation has its own checks. [Invitations](invitations.md)

For the current candidate, verify actual disconnection and retained file bytes
with `DeviceRemovalMode::DisconnectFirst { timeout }`. With
`DeviceRemovalMode::Direct`, verify the configuration snapshot after a single
DELETE and confirm file retention, then verify native readmission and a new
transfer with the existing shared keys. See [device configuration](devices.md).

Use a fixed isolated test instance with the required entitlement for
positive licensed cases. Record applicable outcomes and gaps with release
evidence.

For v2.33.2 on Windows AMD64 and ARM64, the [directory mutation check](file-mutations.md)
covers the observed native HTTP 500 and partial contents after directory
move-and-merge or recursive deletion. Require the typed unknown outcome,
actual filesystem effects and exact cleanup. Verify complete positive effects
for ordinary file operations and the other applicable native profiles.

The six required native functional profiles cover macOS, Windows and Linux
on AMD64 and ARM64. Use the [platform index](https://github.com/AresJef/verysync-sidecar/blob/v0.3.0/docs/platforms.csv) to identify
additional targets and their actual execution mode.

### Minimum verified systems

R31 established minimum verified systems for 0.1.0 and fixed v2.33.2 from
actual standard hosted runs. These cover Ubuntu 22.04.5 on AMD64 and ARM64,
macOS 15.7.9 on Intel and 15.8.2 on ARM64, Windows Server 2022 on x64 and
Windows 11 desktop on ARM64. The Windows x86 standard package has a separate
WOW64 result on Server 2022 x64. The initially considered older systems
remain historically untested. Check exact builds, original jobs and scope in
[Platform validation](platform-validation.md#verified-release-baselines).

### Field network evidence

Release 0.1.0 completed the five VS-035 field cases with fixed v2.33.2 and
isolated peers: attributable direct transfer, link-loss recovery with
retained data, discovery followed by authenticated transfer, controlled
native QUIC traversal through NAT with matching bytes on both rounds, and a
selected relay carrying authenticated file traffic. Those results cover the
observed peers and routes. The Pro official management tunnel retains its
separate entitlement requirement.

The [controlled network evidence](controlled-network-acceptance.md) retains
the observed IPv4 and IPv6 routed paths, file effects, recovery and node
lifecycle checks. Revalidate the applicable controlled cases on the final
candidate. Run the separate [Windows packet validation](controlled-network-acceptance.md#windows-packet-traffic-class)
for IPv4 and IPv6. The fixed Windows AMD64 direct TCP check includes the
observed default-octet boundary. For the fixed Windows ARM64 direct TCP path,
IPv4 and the IPv6 zero control must match the configured class. For IPv6
settings 16 and 32, independent capture can also confirm the observed all-zero
v2.33.2 behavior. Both architectures require the applicable same-link controls,
persisted settings, actual file effects, authenticated identity and exact cleanup.

### Resource measurements

The [resource measurement record](resource-measurements.md) explains which
workloads, limits and rerun results belong to each profile.

Release 0.1.0 completed four formal and two independent Intel resource cycles
on macOS 15.7.9 with the approved per-process resident memory bounds. The
accepted 24 workloads and the five other standard profiles remain linked to
their frozen inputs. The later 0.1.1-rc.2 v33 run stopped at input fingerprint
checks before any sample. Candidate resource claims require measured results
from the corresponding frozen inputs.
[Intel release result](https://github.com/AresJef/verysync-sidecar/actions/runs/44906299987/job/136852498144) and
[RC2 input checks](https://github.com/AresJef/verysync-sidecar/actions/runs/44998190563)

The final [capability index](https://github.com/AresJef/verysync-sidecar/blob/v0.3.0/docs/capabilities.csv), platform index and release
notes record the precise support, conditions and evidence. A deferral contributes
no passing evidence. Keep a prerelease candidate with accurate gaps whenever an
applicable required outcome remains open.

## Source, effects and scope

- Select one exact clean candidate and record its source/tree, crate version and
  official fixed-engine archive/executable checksums.
- Run `python3 .github/scripts/publish-github-release.py plan --baseline <B>`
  with the prior commit substituted for `<B>`. The candidate defaults to HEAD.
  Verify the candidate branch still resolves to that commit before using the
  printed dispatch commands. Use `--require-fresh all` for full revalidation.
- Check all 61 jobs across the ten [release lanes](ci-acceptance.md).
  Tier 1 requires ten fresh runs. Start the five light lanes (`quality`,
  `contracts`, `hygiene`, `package` and `release_contracts`) with `engine`.
  The two native macOS matrices and cross-OS contracts use at most five
  concurrent macOS runners. Then dispatch `resources`, `platform`,
  `windows_amd64_packets` (only `fixture` and `wire`) and `windows_arm64_packets`.
  Dispatch all heavy lanes manually.
- Accept light lanes only from manual dispatch or qualifying pushes to
  `main` or `ci/release/**`. Reject pull request runs. Require `plan` to
  include a fresh `release_contracts` run of
  `.github/workflows/release-contracts.yml`. Before this workflow exists on
  the default branch `main`, verify its first run by pushing the workflow
  change on the approved release branch so the push path filter matches.
  Confirm the exact candidate SHA. Manual dispatch requires registration on
  the default branch. Never push to `main` just to register the workflow.
- Tier 0 always runs the five light lanes on the candidate. Record one
  `reuse_baseline` with its source, tree and stable version. It must be a
  distinct ancestor in Git and GitHub with the same major and minor versions
  and matching release and resource input digests. Each heavy lane must run
  on that exact baseline or freshly on the candidate. Never chain reuse.
- In private JSON record `repository` (`AresJef/verysync-sidecar`), `crate`
  (`verysync-sidecar`), `version`, `source`, `tree`, `package_sha256`, `publisher`
  (`AresJef`) and `publisher_id` (448021). Map all ten lane keys under
  `candidate_runs` to distinct run IDs (`id`), final successful `attempt` numbers
  and `origin` (`fresh` by default or `reused`). Omit the baseline in Tier 1.
  Run `python3 .github/scripts/publish-github-release.py --metadata release.json --check-actions`
  with GitHub read access. Review the six resource profiles, native effects,
  cleanup and applicable licensed, minimum-system and network evidence.
- Retain the controlled loopback proxy observations from `engine-tests.yml`.
  Keep manual `upstream-live-probes.yml` results separate from acceptance,
  including any dated observation of upgrade metadata.
- Execute current/minimum compiler contracts, doc-tests, feature checks, strict
  lint/docs and dependency advisories. Preserve failures and unverified conditions.
- Keep actual version/platform/transport/authorization coverage explicit. Raw
  transport, successful HTTP, compilation and previous candidates are not a
  replacement for the candidate's required effects.

### Audit every attempt

Audit each lane by run ID through its final successful attempt. Apply
`non_exempt_failures <= 2` and `non_exempt_attempts <= 3`, counting the final
success. The raw attempt number can exceed three. Three real failures followed
by a fourth green attempt still fail verification.

Exempt an earlier failed or cancelled attempt only when at least one cancelled
job ran zero steps with no assigned runner and complete GitHub Actions check
annotations prove hosted runner non-acquisition for every such cancellation.
The only other permitted non-successes are zero-step, runnerless skips caused
by that exact dependency in the same attempt. A blocked `artifact-catalog`
can explain its native shards or uniquely identified unexpanded matrix
placeholders. A blocked Windows `fixture` can explain `wire`. Neither excuses
independent jobs. Placeholders supply no execution evidence. Count mixed
failures, timeouts and unrelated cancellations. Stop on incomplete evidence
or a change in run identity or attempt during verification.

## Package and dependencies

- For 0.3.0, compare all three feature profiles against the
  [published 0.2.0 archive](api-compatibility.md) with `--release-type minor`.
  Supply the frozen package JSON as `--identity` and reconcile every finding
  against the [migration appendix](migration-0.2-to-0.3.md#breaking-change-appendix).
  For later 0.3.x patches, pin the published 0.3.0 archive and require
  zero breaks with `--release-type patch`. Check that `check-doc-snippets.py`
  reports the current manifest version and equal, positive expected and
  executed counts.
- Check the offline host report from `check-host-consumers.py`. For 0.3.0 run
  `python3 -B -S .github/scripts/run-fast-checks.py hosts --candidate <C.crate> --identity <package.json>`
  from the clean checkout without a host baseline. For later 0.3.x patches,
  pass the same candidate arguments directly to the host driver with
  `--ci-baseline <external-0.3.0.crate>`. Require the frozen candidate inputs
  to pass against both SDKs. Verify 47 passes per SDK, no skips and cleanup.
  Synthetic loopback checks cannot establish official engine effects.
- Inspect `cargo package --list --locked` and the actual `.crate` archive. Include
  owned source, English documentation, licenses and sanitized metadata only.
  Official program binaries, credentials, state, raw private logs and internal
  development records stay outside the package.
- From the clean candidate checkout, run
  `python3 .github/scripts/publish-github-release.py --metadata /absolute/private/release.json --check-package /absolute/package.crate`.
  Give the metadata the candidate commit, tree and independently obtained
  archive SHA-256. Use the same Cargo toolchain as for the supplied archive.
  The offline check assembles a temporary reference package, checks the exact
  member list and normalized manifest, and matches packaged public source files
  to the candidate's Git blobs. It also checks the generated manifest's feature,
  license and registry settings. Use the same package checksum for subsequent
  registry verification. Review native and authorization evidence separately.
- Once the archive and hosted run attempts are available, run the combined
  read-only check from the clean candidate checkout with the same Cargo toolchain
  and GitHub CLI access.

  `python3 .github/scripts/publish-github-release.py --metadata /absolute/private/release.json --check-candidate /absolute/package.crate`

  A successful check reports one source, tree and archive digest together with
  the verified hosted attempts and job counts. Complete the other applicable
  release checks in this guide before authorizing upload.
- Check declared dependency licenses and current RustSec advisories without
  silently changing dependency compatibility or suppressing warnings.
- Run `cargo publish --dry-run --locked --registry crates-io` from a clean source.
  Keep the unpacked-package build and VCS identity associated with that candidate.
- Consume the unpacked artifact from a new Rust 1.89 project and separate target
  directory. Verify ordinary dependency construction has no implicit VerySync
  download, process startup, global logger, signal handler or exit policy.
- Exercise the compiled consumer examples on an explicit isolated engine before
  upload, retaining actual configuration/file hashes and cleanup evidence.

## Identity and upload

- Verify the repository/publisher account, target crate name and credential
  presence. Name availability is a dated observation, not a reservation.
- Use the configured Cargo credential provider. Do not put a token in command
  arguments, source, environment logs, issue bodies or release notes.
- Restrict the manifest and command to the intended `crates-io` registry. Confirm
  that the exact final candidate has passed required source and reuse checks.
- Confirm that `CHANGELOG.md` describes the narrow implemented scope and
  pending work.
- Upload the real package only after those checks. Record name acquisition only
  after successful registry publication, and check the registry if an upload's
  index-wait result is inconclusive.
- Create/check the matching immutable version tag and GitHub release against the
  same accepted source.

## Verify a stable publication

Use the selected `MAJOR.MINOR.PATCH` version in the accepted candidate's private
metadata. Include `publisher` and `publisher_id` for the intended crates.io
account alongside the existing source, tree, archive digest and workflow attempts.
From the clean candidate checkout, run this read-only check after registry upload.

```sh
python3 .github/scripts/publish-github-release.py --metadata /absolute/private/release.json --verify-stable-registry /absolute/package.crate
```

The command repeats the candidate preflight and compares the downloaded registry
archive, publisher and ownership record with the local candidate. It also checks
that Cargo's sparse index lists the exact version and checksum as available.

After registry verification, confirm that the accepted release metadata covers
all ten lanes. Start `release.yml` on `main` by `workflow_dispatch` only, with
the accepted credential-free JSON in `metadata_json`. Only `publish` receives
`contents: write`, `actions: read` and `checks: read`. It rechecks the checkout,
runs and registry.

Before writing, the publisher uses its write-capable token to inspect every
page of the bounded release listing. A same-tag draft, conflict or truncated
listing stops publication. A read-only listing can hide drafts. Require a GET
before creating each missing tag or release. Never retry a POST automatically,
move a tag or edit an existing release.

After `release.yml` succeeds, read back `GET /releases/tags/{tag}` for both new
and existing releases. Verify that the public GitHub Release Notes link to all
ten lanes. Require `tag_name` and `name` to equal the tag, `body` to match the
generated notes verbatim, `draft` to be false and `prerelease` to match the
version. Verify the release URL, a nonempty `published_at` and the tag target
against the accepted commit. Run the complete read-only check from the same
checkout.

```sh
python3 .github/scripts/publish-github-release.py --metadata /absolute/private/release.json --verify-stable-release /absolute/package.crate
```

This also resolves the version tag to the accepted commit and verifies the
published stable GitHub release for that tag. Retain both receipts with the
manual native, licensed, minimum-system and WAN evidence.

## Registry consumption

- Start a fresh consumer with an exact `=version` registry dependency.
- Check the registry checksum/owner/version and resolved dependency source.
- Rebuild and execute actual isolated examples through that registry dependency.
- Record remaining work in the same project ledger; alpha success does not
  complete owned runtime, P2P, events/tasks or other full-delivery requirements.

The [Cargo publishing reference](https://doc.rust-lang.org/cargo/reference/publishing.html)
describes package verification and registry upload. [RustSec](https://rustsec.org/)
provides the advisory database used by the explicit dependency-audit check.
