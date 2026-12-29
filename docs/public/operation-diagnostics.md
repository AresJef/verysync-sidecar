# Keep the first failure when an operation loses its reply

Attach `OperationDiagnostics` to one call when you need to know where it
stopped. The capture stays in memory. It does not add requests, start a
program or write a log file.

Add `verysync-sidecar = "0.3.0"` under `[dependencies]` and copy this into `src/main.rs`.

```rust
use verysync_sidecar::{operation::OperationDiagnostics, OperationOptions};

fn main() -> verysync_sidecar::Result<()> {
    let trace = OperationDiagnostics::new();
    let _options = OperationOptions::new(verysync_sidecar::NonZeroTimeout::from_secs(15)?)
        .with_diagnostics(trace.clone());
    // Pass options to the operation that needs diagnosis.
    let snapshot = trace.snapshot();
    println!("Operation started: {}", snapshot.operation_id.is_some());
    Ok(())
}
```

This prints `Operation started: false`. Building options alone does not claim
the capture. Pass the options to a call, then use `trace.snapshot().encode()?`
to export the evidence.

Allocate one capture per call. The first call to claim it gets a nonzero
`operation_id`, unique within this process. That ID stays the same across
snapshots of the call. A later call that reuses the capture runs without
adding to it. Another task can read a snapshot while the operation runs.
Events are ordered by sequence and include elapsed time and time remaining
on the original deadline.

The capture keeps the first general failure, the first download staging
setup failure, and the latest verified read when it drops older events.
It retains at most 32 events and emits at most 16 KiB of JSON using schema 1.
Check `omitted_events` to see how many events were dropped. Named write counts
include dispatches whose individual events were dropped.

`files().download_file_and_verify` records staging setup before requesting the file
body. Attempt numbers start at 1 and advance with each retry.

- `DownloadStagingSetupFailed` records the attempt, the typed cause, the
  numeric OS error when available, and a staging identifier if one was
  generated. `rollback_complete` is true only after the SDK verifies and
  removes the private directory created by that attempt. `will_retry` marks
  entry into the existing backoff. The next attempt can still be prevented
  by cancellation or the original deadline.
- `DownloadStagingReady` records the successful setup attempt and its staging
  identifier.

The identifier is a `DownloadStagingToken` with 16 opaque bytes. Its display,
debug and JSON forms use the same 32 lowercase hex digits as the corresponding
`DownloadStagingId`. It carries no path. A retry has a new staging identifier
under the same operation ID.

An HTTP status from headers can arrive before the body is complete. Check
the response boundary and the original report before making a new request.
A native license envelope carries its own code, separate from HTTP 403.
Neither an accepted reply nor a successful repeat read proves that a file
was delivered.

Fixed upgrade, owned shutdown or restart, Local Sync execution, and the
GUI credential workflow record their selected writes and result evidence.
Other workflows using these options can expose phases, failure types and
known management dispatches. Use their returned reports for the precise
effects and any facts the capture did not record.

The exported failure data contains typed causes and numeric codes. It omits
passwords, keys, cookies, paths, OS error text and diagnostic bodies. If you
choose to store the export, handle it with your application's private storage. Keep
hosted job status separate from an SDK result. A cancelled job can contain
finished test logs without having completed all job steps.
