# Explicit file transfers

File transfers work without the `download` feature. That feature prepares
the engine. To publish a new file only after checking its full SHA-256,
use `files().download_file_and_verify`. To continue in another process,
[save a checkpoint](#resume-a-verified-download-across-processes).

Use `files().download_resource()` for one regular file. Supply a range to download
only the requested bytes. To export a directory or selected entries, use an
explicit archive method. A regular ZIP is a file and downloads as-is. An empty
file can produce a successful, zero-byte download.

Choose a new local destination. If the download stops after opening that file,
check it for incomplete data before using it or trying a new destination.

File-manager mounts and synchronization folders have separate identities. Select
an actual `ResourceVolumeId` and use `ResourcePath` with the connected target's
syntax, as described in [file resources](file-resources.md). These operations
transfer bytes through the authenticated management connection. They do not
register synchronization folders or promise delivery to other peers.

`files().download_resource` streams a complete file or one finite inclusive
`ResourceByteRange`. Pass the destination as `&LocalAbsolutePath` for both file
and archive downloads. The client uses `create_new` and refuses an existing
file or symbolic link. You choose the destination. The client ignores upstream
Content-Disposition filenames. For direct file and archive downloads, choose
an existing directory you control with no symbolic links or Windows reparse
points anywhere in the parent path.
A concurrent actor could change those directories during the download.

On the fixed v2.33.2 engine, a complete-file request disables the native
directory archive branch on that same request. The engine's file response can
still contain a regular ZIP or zero bytes. A directory refusal is returned
before a local destination is created. This relies on the fixed native handler
and has no verified guarantee on other engine versions. Use an explicit archive
method for a directory or a selection.

Construct download destinations and upload sources with `LocalAbsolutePath::parse`
or `LocalAbsolutePath::new`. Both require an absolute path with a final file
name. They reject relative paths, `.` or `..` components and NUL (`\0`) without
normalizing the path or querying the filesystem. For example, an absolute path
ending in `link/../output.txt` fails at construction. An absolute path ending
in `link/alias.txt` can pass validation. If `link` is a symbolic link or a
Windows reparse point, a direct file or archive download can still fail
when the SDK opens the parent directory to create the output.

Remote `ResourcePath` components follow the connected target's syntax and
reject parent traversal. Case sensitivity and Unicode filename equivalence depend
on the target filesystem. The SDK does not normalize or fold names to infer
those properties.

An earlier macOS test probed the filesystem independently and checked metadata,
content, checksums and a download through a linked local parent. It exercised
a path exceeding 320 UTF-16 units, literal Chinese/percent/space names, case and
Unicode-equivalent name pairs, and a remote directory link. These observations
apply only to the tested filesystem. Repeat these checks on each target
platform with the current source. For each transfer method, verify whether
it accepts or rejects symbolic links and Windows reparse points in the local
parent path.

Native paths that the management protocol cannot represent must return
`InvalidInput` while preserving the complete native folder configuration.
Local downloads use native paths without that conversion.

```rust,no_run
use verysync_sidecar::{
    files::ResourceDownload,
    files::ResourcePath,
    files::{ResourceByteRange, ResourceTransferOptions},
    Client, LocalAbsolutePath,
};

async fn first_kib(
    client: &Client,
    remote: &ResourcePath,
    output: &LocalAbsolutePath,
) -> verysync_sidecar::Result<ResourceDownload> {
    let limits = ResourceTransferOptions::default();
    client
        .files()
        .download_resource(
            remote,
            output,
            Some(ResourceByteRange::new(0, 1023)?),
            &limits,
        )
        .await
}
```

Offsets 0 through 1023 include both endpoints. On success `bytes` is 1024
and `sha256` covers those bytes. Pass `None` instead of `Some(range)` for
the complete file.

Ranges require HTTP 206 and the exact requested Content-Range. A server that
ignores the range, returns another interval, or truncates the body produces an
error. Open-ended and suffix ranges are not inferred. A JSON file containing an
`error` field remains ordinary downloaded data. Authentication/HTTP errors are
separate and retain bounded private diagnostics where available.

Use `files().download_file_and_verify` if you want the SDK to publish a whole file only
after it checks the bytes against the authenticated v2.33.2 source checksum.
Supply `expected_sha256` when you already know the digest you want. Select
`resume_once` to permit one suffix request after an interrupted body. The SDK
checks the source digest again and rereads the private local prefix before
requesting the exact remaining bytes. It checks the entire staged file before
making it visible at your destination. Schedule enough time for the reads,
verification and publication within one operation deadline.

```rust,no_run
use verysync_sidecar::{
    files::ResourcePath, files::VerifiedDownloadOptions, files::VerifiedDownloadReport, ByteLimit,
    Client, LocalAbsolutePath, NonZeroTimeout,
};

async fn checked_download(
    client: &Client,
    remote: &ResourcePath,
    output: &LocalAbsolutePath,
) -> verysync_sidecar::Result<VerifiedDownloadReport> {
    let options = VerifiedDownloadOptions::new(
        ByteLimit::new(64 * 1024 * 1024)?,
        NonZeroTimeout::from_secs(60)?,
    )
    .resume_once();
    client
        .files()
        .download_file_and_verify(remote, output, options)
        .await
}
```

Invalid paths or operation setup can fail directly. In `Ok(report)`, check
`completed` for publication, `error` for failure and `initial_error` for a
previous interruption. Inspect `cleanup_error` even after success. A retained
staging path alone cannot establish a verified output.

Choose a new absolute destination in an existing directory you control. The
local filesystem needs to support hard links so the SDK can publish without
overwriting another file. On Windows, the SDK briefly retries a local sharing
conflict during publication within your operation deadline. It checks the staged
file again and reuses the downloaded bytes. If a transfer ends with retained
staging, the report provides the private path for inspection or removal. A
cancellation stops the SDK's wait, and previously submitted filesystem work may
still settle. Inspect the returned report and the destination before deciding how
to proceed. Archives and caller-selected byte ranges use separate entry points.

If the waiting task was aborted or its process exited before returning a
report, await `inspect_download_staging(parent, options)` with a `LocalAbsolutePath`
and `DownloadStagingInspectOptions::new(limit)`. Select an `InventoryLimit`.
A successful scan can return `indexes_complete == false`. Check that flag before
concluding that staging is absent. If its own scan is incomplete,
`reclaim_abandoned_download_staging(parent, cleanup_options).await` refuses cleanup
with `LimitExceeded` for `LimitResource::InventoryEntries`. Both operations can
return `LocalIo` for filesystem failures.

Use `StagingQuota` to bound admitted bytes and entries. Automatic cleanup
defaults to `StagingAutoCleanup::Disabled`.
The inventory lists staging owned by an active download, returned to a caller, abandoned,
of unverified ownership, or idle with a valid v2 checkpoint
(`DownloadStagingState::Checkpointed`). Resume or discard a checkpoint with
its receipt. Read the current state before deciding what to do.
For an abandoned operation, pass its identifier and the same parent to
`reclaim_download_staging(parent, &id).await`. Reclamation checks ownership again and preserves
any published destination. Review entries with unverified ownership manually.
Older downloads without a registration remain unverified.

On Windows, the SDK can retry a short sharing conflict during setup after it
verifies and removes the temporary entries from that attempt. If registration
still fails, the SDK reports the local error before requesting the file body.
The SDK checks ownership before removing temporary entries. An interrupted
setup or a changed directory can leave an unverified entry for your
application to inspect.

A returned staging path belongs to your application. Take any copy you need
and coordinate cleanup when no one is using it. The private staging directory
contains the payload and its registration, so removing only the partial file
can leave disk space in use. The SDK will not reclaim staging it has handed
to your application.

## Resume a verified download across processes

For a large regular file, prepare a v2 checkpoint in a trusted directory that
supports hard links. Preparation checks the authenticated metadata and byte
limit without fetching the body. Choose `ResumableDownloadOptions`.
The `resume_once` setting belongs to single-call `VerifiedDownloadOptions`.
Save the **49 original receipt bytes once**
in durable private application storage before the first body request. Keep
them out of logs. Retain the original device, resource path and absolute
destination alongside the receipt. A later process can reconnect and use the
same receipt after any number of interrupted attempts.

```rust,no_run
use verysync_sidecar::{
    files::ResourcePath,
    files::{ResumableDownloadOptions, VerifiedDownloadReport},
    managed::DownloadCheckpoint,
    ByteLimit, Client, LocalAbsolutePath, NonZeroTimeout, OperationOptions,
};

async fn prepare(
    client: &Client,
    remote: &ResourcePath,
    output: &LocalAbsolutePath,
) -> verysync_sidecar::Result<DownloadCheckpoint> {
    let options = ResumableDownloadOptions::new(
        ByteLimit::new(8_u64 << 30)?,
        NonZeroTimeout::from_secs(900)?,
    );
    client
        .files()
        .prepare_resumable_download(remote, output, options)
        .await
}
async fn resume(
    client: &Client,
    remote: &ResourcePath,
    output: &LocalAbsolutePath,
    saved: &[u8],
) -> verysync_sidecar::Result<VerifiedDownloadReport> {
    let checkpoint = DownloadCheckpoint::from_bytes(saved)?;
    let options = OperationOptions::new(NonZeroTimeout::from_secs(900)?);
    client
        .files()
        .download_from_checkpoint(remote, output, &checkpoint, options)
        .await
}
```

Persist the bytes from `prepare` using the checkpoint’s `as_bytes()`.
Pass the original bytes to `resume` after reconnecting. Unlike the single-call
workflow, an unsuccessful resume can return a direct error. Keep the receipt.

Each attempt checks the local prefix and compares the source's total length
and full SHA-256 with the sealed version. A change to `modified` alone is
irrelevant. The client checks the engine version, OS and device identity
before reading checkpoint metadata. A changed length or digest returns
`Error::DownloadSourceChanged { staging_id, data_requests, .. }` and preserves
staging. The count covers body requests in this attempt only. A missing
source (HTTP 404) returns `Error::Http`. A non-regular file returns
`Error::PreconditionFailed`. Review the source before preparing a
fresh download.
A rejected receipt or local binding returns `Error::DownloadCheckpointRejected`.
Check the original paths, receipt and any active writer.

The client requests only the missing inclusive interval and requires HTTP 206
with one exact Content-Range. Both full and partial verified downloads
request identity encoding and accept only an absent Content-Encoding or
a single `identity` value. An empty checkpoint needs no body request. There is
no automatic suffix retry. Budget each `OperationOptions` for engine checksum
reads, local rehashing, transfer, disk sync and publication. A single reusable
write-ahead log holds up to 4 MiB. Writing each batch to the log and then the
payload costs roughly twice the logical data writes, plus metadata. A short
batch can survive an interruption if time remains to commit it. Resume from
the recorded progress even if the network delivered more bytes.

Publication starts open. If cancellation or timeout wins first, the attempt
returns the ordinary cancellation or timeout error and cannot publish. Once
publication wins, an interrupted wait returns `Error::MutationOutcomeUnknown`.
Check the destination and digest before taking further action. Reopening a
pending publication can confirm an existing link to the verified file. It
never repeats that link or replaces a different file. A missing or occupied
target leaves the outcome uncertain. After publication is confirmed, a
cleanup failure, timeout or cancellation appears in `report.cleanup_error`
and the report still records the completed download.

Success normally removes private staging. After confirming publication or
choosing to abandon the transfer, await cleanup directly with
`verysync_sidecar::discard_download_checkpoint(output.clone(), &checkpoint).await`.
The SDK runs blocking work internally. Inspect the `DownloadStagingReclaim`
result. `Reclaimed` confirms removal and `Missing` means no staging remains.
For `Preserved(state)`, review the state and keep the receipt. Keep it on
error too.
Discard leaves the destination intact. The v1 `download_file_and_verify`
and `resume_once` behavior is unchanged. A v1 partial file cannot serve as a
v2 checkpoint.

## Uploads and archives

`files().upload_file_and_verify` hashes the complete local file before making one
upload request, then reads the destination's size and SHA-256. Choose
the overwrite policy explicitly. Check `outcome`, `write`, `original` and
`observation_error` in `Ok(report)`. With `RejectExisting`, an existing
target fails preflight inside the report. A matching destination with `Replace`
needs no new upload. If the original reply is lost, the report can still
describe the current destination. Keep the source unchanged until the call
returns and inspect a differing destination before sending another upload.
When VerySync reports that an upload or its verification requires a license,
the report keeps the license error and advises checking the license on
the original device before you send another request.

`files().download_resource_archive` asks the engine to archive a directory.
`files().download_selected_resources` accepts explicit relative target paths within one
base resource directory. Both stream the native archive to a new local file.
The native formats are ZIP, TAR, TAR with gzip, bzip2, XZ, LZ4 frames or Snappy
frames, selected through `ResourceArchiveFormat`. The SDK does not extract or
recompress them. Archive methods first require bounded directory metadata; very
large listings can require a larger configured management response limit. Untrusted archive member names are not local output paths.
Selection is bounded to 1..=1024 distinct paths and 64 KiB of encoded native
selection text. Paths are relative to the explicit base in the Rust API; the
SDK sends full volume-relative resource URIs to the native root endpoint. Each
URI is escaped before the whole comma-separated query value, preserving literal
commas, percent signs, Unicode and Unix control filenames. Native archive member
layout can retain volume-relative directory prefixes, including on Windows;
no fixed directory-relative layout is promised.
Archive methods check the requested directory before streaming and require
the expected native archive media type. A regular archive file can use that
same media type. If another writer can replace the source after the directory
check, keep the source stable while exporting and verify the received entries.

`ResourceTransferOptions` defaults to a one-GiB payload bound and a five-minute
complete-operation deadline. The deadline includes identity checks and local
I/O; uploads also include input hashing and remote checksum verification.
Individual management reads, including checksum requests, retain the connection's
request timeout and buffered-response bound. Streamed payloads bypass the small
management-body buffer without buffering the complete file. No throughput,
process-memory or disk-durability guarantee is implied by these limits.

Stopping the owned engine can interrupt a transfer independently of cancelling
its Rust future. A native fault test explicitly force-stops the exact owned tree
after a nonempty incomplete download, requires a connection/integrity error, and
checks the retained bytes against the source prefix. It then explicitly restarts
the same state, verifies identity and configuration, and downloads the complete
source into a new destination without changing the old partial file. An earlier
macOS run passed. The current six-profile fault evidence remains required.

If the SDK fails to receive the data or you cancel the download, it tries to remove
the new file. On Unix, a shared parent directory or a change in its ownership can
leave an empty or partial file behind. Check whether the destination exists and,
if you received an error, inspect `secondary_error()` for a cleanup failure.
Do not assume the file remains or that its contents were flushed. Tokio filesystem
I/O already submitted to its blocking pool can finish after the future is
dropped. A successful receipt gives the actual flushed byte count and SHA-256;
it does not establish that another writer left the remote file unchanged.

```rust,no_run
use verysync_sidecar::{
    files::ResourcePath,
    files::ResourceUpload,
    files::{ResourceTransferOptions, ResourceUploadConflict},
    Client, LocalAbsolutePath,
};

async fn upload(
    client: &Client,
    remote: &ResourcePath,
    input: &LocalAbsolutePath,
) -> verysync_sidecar::Result<ResourceUpload> {
    client
        .files()
        .upload_resource(
            remote,
            input,
            ResourceUploadConflict::RejectExisting,
            &ResourceTransferOptions::default(),
        )
        .await
}
```

Uploads take a source `&LocalAbsolutePath` pointing to a regular file. They
reject a final symbolic link or Windows reparse point. The input is opened
once, hashed with a fixed 64-KiB working buffer, rewound, and streamed with
the observed length and byte bound.
Keep it immutable until the future completes. An open handle cannot prevent a
separate writer from changing file contents. The known native acknowledgement
must be followed by a matching remote SHA-256; an acknowledgement alone is not a
successful verified upload.

`RejectExisting` asks the kernel to refuse an existing target. `Replace`
explicitly permits destructive replacement; neither is a transaction against
other writers. A request failure, deadline or cancellation after POST may leave
the old target replaced, partial, complete or absent. In the isolated baseline
case, an in-flight new upload disappeared after request cancellation. This is
an observed kernel outcome, not SDK rollback. The same isolated test observed
an existing target disappear after cancelling an explicit in-flight replacement. The SDK never retries the write,
deletes a partially uploaded target, or restores an old target automatically.
Inspect the exact target before choosing recovery or retry. Failures after a
possible write use `MutationOutcomeUnknown`; an upload deadline before POST
remains a read/preparation timeout.

Archive decoding libraries used by the isolated tests are development
dependencies. Applications using these streaming methods do not require them.
See the release checks for the native platform and archive verification scope.

## Real disk-full boundary

The interruption fixture performs large synthetic-file generation and independent
hash verification on Tokio's blocking pool. These checks preserve the full byte
and hash assertions while allowing the single-threaded test runtime to service
the management connection before the final normal shutdown.

The explicit CI driver `.github/scripts/run-bounded-disk-full-tests.py` provisions a small owned filesystem only in the matching GitHub runner environment. It uses a private tmpfs on Linux, an owned disk image on macOS, and an owned VHD on Windows. Actual capacity is checked by both the driver and the Rust case before creating payloads. No physical disk is selected, and cleanup checks the exact mount or image identity. The driver is never invoked by Cargo builds or library calls.

After verified detach, the driver removes only its exact mount-directory entry,
including a dangling Windows volume mount point whose target no longer exists.
Unknown siblings still cause a cleanup failure; cleanup never recursively walks
a mounted filesystem. Native provisioning failures retain bounded diagnostics.

The `disk_full_engine` case requires a real native disk-full local I/O error while streaming a 64 MiB resource to that filesystem. It verifies the nonempty retained prefix, source bytes, configuration, identity, and volume sentinel. Only the caller explicitly removes its partial output; a new 1 MiB download must then complete and match its hash. Engine state and source data remain outside the bounded filesystem. Both architectures of macOS, Linux and Windows passed this isolated test with VerySync v2.33.2. See the [six native platform results](https://github.com/AresJef/verysync-sidecar/actions/runs/45216803374).
