# Upgrade a program and preserve a recovery path

| Starting point | Action |
| --- | --- |
| Running owner and a catalog archive | [Install and verify](#install-and-verify-a-fixed-kernel) the executable. Keep a backup from a previous normal stop. |
| Replacement executable already on disk | [Stop and snapshot](#stop-snapshot-and-select-a-program) before starting it. |
| Interrupted request | Preserve the receipt and compare the executable digest and device identity before another write. |

The functions below run on your Tokio runtime. Use a dedicated installation.
A provider check can contact the configured feed.

The default accepted version remains **v2.33.2**. An older/newer program
requires `VersionPolicy::AllowUnverified`; this opt-in does not waive identity,
authentication, configuration-schema or platform checks. Startup compares actual
CLI and authenticated management versions. A successful version change does not
establish compatibility with every previous database format.

## Install and verify a fixed kernel

Select a local official archive and a supported standard v2.33.2 build
matching the owned engine’s OS and architecture. A catalog entry alone
does not guarantee a trusted executable digest for installation.
The archive must stay unchanged while the SDK reads it. Use a dedicated
managed executable and keep a normal stopped-state backup before upgrading.

For availability, use `upgrades().query_provider` with a finite operation deadline.
Enable `Client::with_transient_read_retries` to allow one extra read after an
eligible timeout or connection failure. Inspect the first failure and final
attempt in the report. HTTP 500 responses and modifying requests receive no
automatic retry. Before a write, save the device identity, target digest and
backup location. Retain the operation receipt. After an interrupted write,
check the original process, executable digest and authenticated identity
before deciding whether to resume startup or restore state.

`install_kernel_upgrade` submits at most one upload. It waits for the original
owner to exit and verifies the executable on disk against the target digest.
A verified installation can be reported even if the upload reply was lost.
The report retains both the original request and the later disk observation.
This call starts no SDK-owned process. The kernel can request its own restart
as part of its upgrade procedure.

`upgrade_kernel_and_wait_ready` adds permission to start the verified program
on the same private state. Its readiness report verifies the target digest,
version and device identity. If the target file was already installed and the
same instance was ready, the SDK skips both the upload and startup. Verify
application-specific files or migrations separately.

```rust,no_run
async fn install(
    core: &verysync_sidecar::ManagedInstance,
    archive: std::path::PathBuf,
    target: &verysync_sidecar::OfficialProgram,
) -> verysync_sidecar::Result<verysync_sidecar::managed::KernelInstallationReport> {
    let archive = verysync_sidecar::LocalAbsolutePath::new(archive)?;
    let timeout = verysync_sidecar::NonZeroTimeout::from_secs(45)?;
    core.install_kernel_upgrade(archive, target, verysync_sidecar::OperationOptions::new(timeout))
        .await
}
```

`install(...).await?` returns a report. Save `report.installation.receipt`
privately and inspect `report.installation.result` separately from
`report.outcome` and `report.completion()`. For example, a missing archive
can produce `NotInstalled`, a `NotSubmitted` receipt and an inner error.
For `Unconfirmed`, keep the receipt and check the disk observation and
`verification_error` before deciding what to do. Check `persistence_error`
even after a verified installation. A matching file cannot recover a lost reply.

Set one total timeout with `OperationOptions`. Add
`ManagedOptions::with_transient_read_retries` to permit one extra read of the
running version and device after a recognized transient failure. For the
standalone `client.upgrades().query_provider`, set the same preference on the
client handle. `OperationOptions::without_read_retry` disables it for one
call. Clients in the same application process that authenticate the same
device share at most four extra reads in one rolling second. The report
records whether the first failure qualified and
whether that allowance was available. To stop waiting,
pass a cancellation channel with `cancel_wait_on` and send `true`. The
returned report says how far the SDK got. The native operation may continue
after an upload was dispatched, so inspect the report before trying again.

The example uses no checkpoint callback. If the application exits before
saving the returned receipt, it can lose the request evidence. To persist
checkpoints during the operation, configure
`OperationOptions::save_upgrade_checkpoints`. Save the before-upload and
request-finished receipts in separate private slots for the same operation ID.
Use the finished slot when present. A before-upload receipt by itself leaves
submission uncertain because the earlier process may have handed off the
request after saving it. A failed before-upload save prevents dispatch. A
late storage write can complete after its wait has timed out, so each stage
needs its own slot. Saving the finished receipt can fail after a request has
already been sent. The installation report retains the original request and,
when verified, the program on disk.

`UpgradeReceipt::decode` reopens the stored facts for inspection. The bytes
carry neither an executable location nor an original process owner. A new
application can call `managed::observe_current_upgrade_program` with
its separately trusted private state and dedicated executable. The state
must be stopped and match the receipt's device. The return value compares the
current file against the recorded digests and preserves an unknown original
reply. It neither reclaims ownership nor establishes readiness.
[Reopen a receipt](reopen-receipts.md)

## Stop, snapshot and select a program

`restart` normally stops the owned tree, retains the explicit new
`LocalProgram`, then starts and authenticates the same state under one total
deadline. It performs no download, executable overwrite or automatic rollback.
The selected program remains selected after failed/cancelled new startup. The
last ready `program_info` remains a separate snapshot. A later plain `restart`
retries the new selection instead of silently opening a possibly migrated
database with the old executable. Cleanup may still be ending when an immediate
retry reports the state busy.

Use `record_stop` to capture the original shutdown result and any later
observation before checking exit. Supply a `save_pin` callback that durably stores the manifest digest separately
from the backup. If it fails, the function leaves the owner stopped. Check the
restart report for a transition before using the new generation.

```rust,no_run
async fn change(
    core: &mut verysync_sidecar::ManagedInstance,
    destination: std::path::PathBuf,
    next: verysync_sidecar::LocalProgram,
    record_stop: impl FnOnce(&verysync_sidecar::managed::ManagedShutdownReport),
    save_pin: impl FnOnce([u8; 32]) -> verysync_sidecar::Result<()>,
) -> Result<verysync_sidecar::managed::ManagedRestartReport, Box<dyn std::error::Error>> {
    use verysync_sidecar::managed::StateBackupOptions;
    let shutdown = core
        .shutdown(verysync_sidecar::OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::from_secs(10)?,
        ))
        .await?;
    record_stop(&shutdown);
    let stopped = shutdown.confirmed_exit().ok_or("Exit is still uncertain")?;
    if !stopped.tree_stopped || !stopped.state_released || stopped.forced || stopped.code != Some(0) {
        return Err("Check the exit report before taking a backup".into());
    }
    let saved = core
        .backup_state(StateBackupOptions::new(
            verysync_sidecar::LocalAbsolutePath::new(destination)?,
        )?)
        .await?;
    save_pin(saved.info().manifest_sha256)?;
    let report = core
        .restart(
            Some(next),
            verysync_sidecar::OperationOptions::new(verysync_sidecar::NonZeroTimeout::from_secs(
                45,
            )?),
        )
        .await?;
    Ok(report)
}
```

Take the snapshot from the latest owner after its normal exit. The SDK checks
the recorded run and executable hash while holding the state lease. Even a
failed or cancelled newer startup can invalidate an earlier owner's backup
eligibility. Start the intended program and let it exit normally before taking
a new snapshot. The SDK also checks the upstream lock while copying.
It copies regular state files with 64-KiB buffers, file sizes, SHA-256, file
modification times and owner executable bits. It skips runtime lock files,
`gui.sock` and `tmp`, and rejects symbolic links, Windows reparse points and
special files. Default limits are 1 GiB of file contents, 65,536 entries, a
16-MiB manifest and a 120-second cooperative deadline. Native I/O already in
progress cannot be interrupted at every instruction.
Manifest relative names must be UTF-8; non-UTF-8 names are refused without
lossy rewriting. Local filesystem operations continue to use native paths.

The snapshot contains private keys, API/GUI authentication and database data.
Its directories/files use the native private-resource policy. Do not publish
or log its contents. The manifest pin authenticates the manifest bytes when
separately retained; it is not encryption or a substitute for trusted storage.
The caller must coordinate external writers to state and snapshot directories.

`StateBackup::open(directory, pin, timeout)` checks pinned metadata; restoration
checks every copied file's size and hash. `restore_to(new_absolute_path, timeout)`
never overwrites an existing destination or starts an engine. It rejects unsafe
paths, duplicate entries, missing parents and a mismatched host OS/architecture.
It writes a restore-incomplete flag first and admits the directory only after
all copies and identity checks complete. Symbolic-link ancestors are refused.
Partial backup/restore directories remain for explicit diagnosis; they are not
automatically erased. Cancelling the future cooperatively stops the worker,
which retains its lease until its actual I/O/cleanup ends. Cancellation may race
a completed commit, so inspect the actual resulting directory before retrying.

Restoring private state does not restore synchronized payloads outside that
state directory. An old snapshot may reference newer or independently changed
external files. Coordinate them separately. Native tests populate an actual
v2.33.1 SQLite index, snapshot it, run v2.33.2 and change its index/configuration,
then restore the saved old state into a fresh directory and run v2.33.1 again.
They check identity, sharing/authentication, old index counts and retained
external samples. This is evidence for that specific version pair, not a
general database downgrade or power-loss recovery guarantee.

### Plan cleanup of a private backup directory

Keep backup and restore copies in a dedicated directory that your application
controls. `inspect_state_copies` distinguishes completed snapshots, incomplete
backups, incomplete restores, restored state, active copies, and entries the SDK
could not identify. The scan reports observed logical bytes. A blank byte count
means the SDK could not verify the size.

`preview_state_copy_cleanup` estimates what a count, byte, or age limit would
remove. It reads existing data only. Call `StateBackup::open` with a manifest
SHA-256 saved outside the snapshot, then call `verify_recovery` with a different,
new private destination to establish a replacement. Open and read back that
new restore before considering older snapshots of the same device for cleanup.
A good manifest alone does not establish recoverable data. The verification
destination contains the same private state and credentials as a regular restore.

Inspect the proposed removals and retained space. Call
`apply_state_copy_cleanup` only after selecting that preview. It checks the
replacement and each selected copy again. A copy that changed, is in use, or
has unclear ownership stays protected. If cleanup stops after reserving a copy,
the inventory may show it as unverified and restores from it may be refused.
Inspect the cleanup result and keep the independently verified replacement
available. Old copies without ownership records stay available for manual
review.

### Inspect cached programs

Enable `download` and open a [program cache](program-cache.md).
On that handle, `cache.inventory(references, limit).await` takes an `InventoryLimit` and reads an existing cache. It lists the current
indexed generation, retained generations with verified provenance, and
unknown directories. It reports measured executable hashes and logical bytes
where available. You can supply a running observation from a managed handle
or a verified program that your application retains for a possible rollback.

The cache inventory makes zero modifications. A persistent core can continue
running after its original caller exits. Without affirmative evidence, leave
its use unverified and keep the generation.

## Kernel check, trigger and streaming upload

The default managed core receives `--no-upgrade`; its check endpoint can return
501. `ManagedUpgradeChecks::Manual` explicitly enables manual availability
checks while forcing periodic upgrade checks to zero before serving. Merely
selecting it performs no check, download or upgrade. Disabling the check flag
does not establish that separate upload/trigger handlers are unavailable.

`client.upgrades().query_provider_once(timeout).await?` returns an
`UpgradeOperationResult<KernelUpgradeCheck>`. Preserve its `.receipt` before
checking `.result`. A successful result contains `running`, `latest`, `newer`
and `major_newer` with retained unknown metadata. This is the kernel's current
provider feed, independent of `OfficialProgram`'s fixed SDK catalog. A successful
check cannot atomically pin a subsequent provider-selected upgrade.

`UpgradeReleaseUnavailable` preserves the fixed kernel's known no-matching-release
refusal. The [official v2.33.2 provider metadata](https://upgrades.verysync.cn/meta.json)
observed on 2026-11-13 and checked again on 2026-11-16 omits Windows ARM64,
although that architecture has a fixed official download. Availability checks
and provider-trigger requests therefore refuse that target. The absence is
separately tested without claiming positive provider-mediated upgrading there.
Explicit program selection, archive upload and CLI `FromUrl` remain separate
paths with their own acceptance. For this fixed version and the observed feed,
provider-mediated upgrading on Windows ARM64 is unavailable. The tested result
is the native refusal, with the executable, configuration, identity, folder
index and files retained; it is not a successful provider upgrade. Native CLI
checks and provider commands likewise retain the known missing-release result.
If the feed changes, check it again before assuming this boundary still holds.
This does not relax positive upgrade requirements for other platforms or for
the explicit archive and URL paths on Windows ARM64.

`upgrades().request_provider_upgrade` explicitly asks that provider to choose and
install a release. It can overwrite the kernel executable and end the process.
The provider's own asset transport and verification are upstream behavior; the
observed feed uses HTTP asset URLs. This method does not provide the separate
SDK downloader's HTTPS/full-archive-SHA guarantees. Coordinate provider policy
and network access before calling it.

`upgrades().upload_archive(absolute_archive_path, &official_program, timeout)`
takes a `NonZeroTimeout` deadline. It verifies the
complete fixed catalog size and SHA-256 before making its modifying request,
then streams from the same open regular file with bounded buffering. No implicit
download/extraction occurs. Keep the input immutable until the operation ends:
an open descriptor cannot prevent another writer changing its contents.
Read-only hashing may finish in the runtime blocking pool after cancellation.
The kernel separately checks system/archive compatibility; archives above its
128-MiB upload bound are refused before sending.

Both modifying HTTP calls accept the observed `ok: restarting` acknowledgement.
That response is separate from actual replacement, process exit and readiness.
No mutation is automatically retried. Cancellation, a malformed response or a
transport failure can leave `MutationOutcomeUnknown`; explicitly reconcile the
program bytes and process state. Use a dedicated writable executable copy for
kernel-managed upgrades, never a shared program or immutable cache generation.
After `wait_for_exit`, verify the new program independently and explicitly pass
its new hash to `restart`; the old pinned hash remains stale.
Manual archive upload does not depend on a successful provider availability
check. The SDK performs no automatic fallback from a missing provider release.

## Explicit contained CLI operation

`run_cli_upgrade(KernelUpgradeCommand, Option<&OfficialProgram>, NonZeroTimeout)`
requires a normally stopped owner. `Check`, `Provider` and `FromUrl` map to the actual native
`upgrade --check-only`, `upgrade` and `upgrade --from URL` forms with an explicit
private `--home`. URLs require HTTP(S), a host and no credentials/fragment.
Choose the second argument before calling the CLI.

| Command | Target argument | What you can recover |
| --- | --- | --- |
| `Check` | `None` | A query receipt. Supplying `Some` yields `QueryFailed` and inner `InvalidInput` before launch. |
| `Provider` or `FromUrl` | `Some(&target)` | Successful binding records the original and target digests for later comparison. A binding failure prevents launch. |
| `Provider` or `FromUrl` | `None` | The command can modify the executable. The receipt has no trusted comparison target and cannot acquire one later. |

For comparison, choose a supported standard v2.33.2 build matching the
engine’s OS and architecture with a digest different from the current file.
The target neither selects nor verifies the kernel’s download. The kernel
handles the provider or URL transport and extraction.

The SDK lease remains held, and the upstream lock is checked then released for
the CLI to acquire. The child has exact process-group/Job containment, bounded
private output and a deadline; it changes no caller-wide signals or logger.
The returned exit code and private diagnostic preserve the native outcome,
including a nonzero availability-check exit. Zero does not imply a new program
was installed. Cancellation requests exact cleanup and retains state until it
ends; a program mutation may already have happened. The old clean-generation
backup claim is invalidated even by a check. Explicitly start/stop before a new
snapshot, and verify/select new executable bytes before restarting an upgrade.
`KernelUpgradeExit::release_unavailable` identifies only a `Check`/`Provider`
exit 1 containing the fixed kernel's known missing-release diagnostic; other
failures stay unclassified. `FromUrl` errors do not set this flag.

A failed metadata fetch can produce `no version to select` with exit 1 while
`release_unavailable` remains false. An empty selection alone does not identify
a missing platform archive. Preserve the private diagnostic and distinguish
metadata transport/decoding failure from the known missing-archive response
before deciding how to proceed. A controlled blocked-metadata case verified
unchanged program/configuration bytes and a normal restart with the same identity.

For the tested v2.33.1-to-v2.33.2 pair, the provider CLI actually replaces the
program and exits 4, while a forced archive URL exits 0. Both are checked using
the resulting program SHA and authenticated restart, independent of the code.
Dedicated cancellation tests interrupt actual partial CLI downloads, streaming
HTTP uploads, state copies and new-version startup. They verify the specific
interrupted window; cancellation racing a completed replacement still requires
explicit outcome reconciliation.

Native acceptance uses writable copies of fixed official v2.33.1 programs and
already SHA-verified v2.33.2 archives, independent identities and synthetic data.
The required provider test serves controlled metadata on loopback with
`--serve-controlled-upgrade-metadata` and pinned official signed archives
with `--serve-pinned-upgrade-archive`. The proxy must record controlled
requests and zero official metadata connections. Check the actual executable
and authenticated restart separately from the HTTP or CLI reply.

For a dated observation of the official feed, manually dispatch
`upstream-live-probes.yml` with `probe_upgrade_metadata` enabled. This selects
`--allow-upgrade-metadata` in place of controlled metadata and keeps the
archive local. Record the feed date, target and refusals separately. This
probe cannot establish public asset delivery or replace the controlled gate.

## Keep a receipt for the attempt

Use `client.upgrades()` for the management check, installation request or
archive upload. Each attempt returns its receipt alongside the original result.
Pass a total time allowance. Each HTTP request also keeps the deadline
configured on the connection.

```rust,no_run
use verysync_sidecar::managed::{KernelUpgradeCheck, UpgradeOperationResult};

async fn check(
    client: &verysync_sidecar::Client,
) -> verysync_sidecar::Result<UpgradeOperationResult<KernelUpgradeCheck>> {
    client.upgrades()
        .query_provider_once(verysync_sidecar::NonZeroTimeout::from_secs(12)?)
        .await
}
```

Save `attempt.receipt` before reading `attempt.result`. On a successful
query, `newer` reflects the provider’s answer at that time.

The outer result reports whether the SDK could start recording the attempt.
The inner result retains the original operation's error and its cause. The
receipt is versioned and can be serialized for private records. It leaves out
credentials, archive URLs and local paths. The operation ID is for correlation.

For a management request, the receipt distinguishes handing the request to the
HTTP client, reading response headers and reading the complete response. Only
an independent server observation can establish receipt at the other end. A
complete refusal can be distinguished from a connection lost after the headers.
A `restarting` acknowledgement is a good point to check process exit and program
files before continuing.

For a normally stopped owner, `run_cli_upgrade` also records whether
a contained helper started and whether the worker saw it exit. Use the native
exit code and private diagnostic to explain a failed check. The documented
provider-installation exit code 4 is preserved as observed; independently
compare the executable before proceeding. The attempt can return an uncertain
outcome after a timeout or a lost response. Preserve the receipt and verify the
selected program before deciding whether to continue.

## Check a dedicated executable after an uncertain upgrade

For a running owner, pass the trusted target to `ManagedInstance::upload_kernel_upgrade`.
For a stopped owner, pass `Some(&target)` to a modifying
[CLI command](#explicit-contained-cli-operation) before dispatch. With `None`,
a later comparison can only report `Unconfirmed(NoTrustedTarget)`.
Keep the owning handle and the returned receipt together. Use your own
writable copy of the program. Keep other applications from changing it.

When you get `UpgradeOutcome::Unknown`, wait for the original owned tree and
any upgrade helper to finish. Then call `observe_upgrade_program` with its
receipt. The SDK checks the saved generation and reads the dedicated program
under a time limit. It starts no processes and sends no requests.

- `Target` means the current file matches the selected executable.
- `Previous` means it still matches the original file.
- `Other` means the current bytes match neither digest. Keep them for diagnosis.
- `Unconfirmed` supplies a reason, such as a replaced owner, a still-busy state
  directory, or a file that cannot be read safely.

Keep the original unknown outcome even when the file now matches. A matching
file does not establish that VerySync can start or that its data migrated.
A serialized receipt is a record for review. Use the retained in-memory receipt
with the owning handle for this observation.
