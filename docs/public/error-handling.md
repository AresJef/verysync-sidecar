# Decide what to do after a failure

If a write might have reached VerySync, keep the original result and read
the same object on the trusted device before considering another write.
A timeout explains why you stopped waiting. It cannot tell you whether
the engine changed anything.

## Find the failure stage

| Stage | What to check next |
| --- | --- |
| `Validate` | Use `location()` to find the entry, parameter, field or list index. Correct the input before resubmitting. |
| `Preflight` | Check identity, permissions and current state. Inspect dispatch for earlier steps in a multi-step operation. |
| `Dispatch` or `Receive` | Check `dispatch()` and `reply()`. Headers alone leave the response body unknown. |
| `Verify` or `Observe` | Restore read access and check the original object or run. Preserve any earlier reply. |
| `Persist` or `Cleanup` | Keep the in-memory report. Check stored evidence or resource ownership separately from the original change. |

For example, this URL contains a query. Run this in `src/main.rs` with
[the SDK dependency](getting-started.md#add-the-sdk). It makes no request.

```rust
use verysync_sidecar::ManagementEndpoint;

fn main() {
    if let Err(error) = ManagementEndpoint::http("https://synthetic.invalid/?page=1") {
        println!("{} {:?}", error.location().entry(), error.stage());
    }
}
```

It prints `ManagementEndpoint::http Validate`. Remove the query from the
base address and pass query parameters to the individual request.

## Separate the cause from the write outcome

`Error::is_timeout` follows the underlying cause. `Error::is_outcome_unknown`
checks whether the outer error is `MutationOutcomeUnknown`.

| Error returned | `is_timeout()` | `is_outcome_unknown()` |
| --- | --- | --- |
| `Timeout` | true | false |
| `MutationOutcomeUnknown` wrapping `Timeout` | true | true |
| `MutationOutcomeUnknown` wrapping `Cancelled` | false | true |

For either wrapped case, check current state first. A bare timeout still
requires checking what the operation did and any earlier dispatch evidence.
A false uncertainty flag alone never authorizes replay.

## Decide what the result establishes

Most fallible entries return `verysync_sidecar::Result<T>`. The error is the
non-exhaustive `Error` enum. Version 0.3.0 defines 58 variants, listed in the
[migration guide](migration-0.2-to-0.3.md#error-variants). Match the cases you
handle with `..` and keep a fallback arm. Never parse English messages or
persist enum discriminants.

A verified workflow may return `Ok(report)` even when the goal was missed.
For example, a folder change can be `NotSubmitted` before dispatch, `Rejected`
by the engine, `Unconfirmed` after an inconclusive read, or `CurrentDiffers`
after a successful read of different settings. Check the operation's own
outcome and [operation summary](operation-results.md). Keep the original
reply separate from later observations. A matching read cannot prove which
writer changed the state.

Keep the full report if the reply and the verification disagree. After an
application restart, [reopen a receipt](reopen-receipts.md) where available.

## Inspect the error

| Question | Methods and interpretation |
| --- | --- |
| Which boundary failed? | `category()` gives the broad `ErrorCategory`. `location()` identifies the public entry. `stage()` identifies the phase. |
| What crossed the boundary? | `dispatch()` and `reply()` return optional request and response evidence. `http_status()` can retain a status even after an interrupted body. Missing evidence leaves the fact unknown. |
| Might a mutation have happened? | `is_outcome_unknown()` detects the outer uncertainty wrapper. `operation_cause()` looks through it. Preserve the wrapper when reporting the result. |
| What recovery is appropriate? | `is_transient_read_error()`, `is_access_refused()`, `is_timeout()`, `is_cancelled()` and `is_callback_panic()` classify specific conditions. |
| Which details are available? | `response()`, `process_diagnostic()` and `io_error()` expose optional evidence. Treat its contents as private. |
| What else went wrong? | `secondary_error()` records a separate evidence collection failure. `diagnostic_cause()` supplies the classification for operation diagnostics. |

Each variant carries an `ErrorContext`. Use the methods above to inspect it.
An `ErrorLocation` has a static `entry()` and optional static `parameter()`
and `field()` names, plus an optional `index()` for a collection element.
They identify the input without echoing its value.

## Retry only an idempotent read

Check the operation's semantics first. Some reads trigger native activity.
Only consider another attempt for a known idempotent read, within a finite
attempt budget and the original deadline, while cancellation remains clear.
`is_transient_read_error()` recognizes selected connection and body failures
and transport timeouts with source evidence. It excludes observed HTTP status
codes of 400 or higher, even when only the headers arrived. It also excludes
TLS certificate rejection, callbacks and uncertain writes. Never strip a
`MutationOutcomeUnknown` wrapper to authorize another attempt. A timeout or
cancellation stops waiting and cannot roll back a dispatched request.

## Keep the source chain private

Use the `source()` method of `std::error::Error` to inspect causes. SDK dependency failures
cross the boundary as `OpaqueError`, which exposes classification, transport
kind and available I/O facts without exposing third-party error types.
A pure OS `std::io::Error` may be the final source. An I/O wrapper carrying
an arbitrary library payload does not qualify. A chain can end without an
OS error. Keep raw codes for local diagnosis only.

Two entry-specific errors retain additional decisions.

- `admin::GuiLoginError` gives the login phase, cause, possible session issuance
  and any secondary rejection-body error. Check session issuance before login
  again, especially after a failed identity check.
- `managed::ManagedStartError` gives launch dispatch evidence and the cause.
  Check process ownership before another start.

Both implement `From<SubError> for Error`. Conversion moves the same underlying
cause out of the wrapper. Inspect the wrapper's extra evidence before using
`?` to convert it.

## Persist a checkpoint

Pass an asynchronous writer to `operation::CheckpointSink::new`. The writer
may borrow caller state. Its error can be any `std::error::Error + Send +
Sync + 'static`. Upgrade checkpoints and Local Sync receipts use
`OperationOptions::save_upgrade_checkpoints` and `save_local_sync_receipt`.

Add this helper to the module that owns your control workflow. Pass
`checkpoint(store)` a nonblocking function that accepts private encoded bytes.
Constructing the sink only registers the writer. The workflow invokes it
when a checkpoint is ready.

```rust
use verysync_sidecar::operation::CheckpointSink;

pub fn checkpoint(
    store: fn(&[u8]) -> std::io::Result<()>,
) -> CheckpointSink<'static> {
    CheckpointSink::new(move |receipt| async move {
        let bytes = receipt.encode().map_err(std::io::Error::other)?;
        store(&bytes)
    })
}
```

`CallbackError` stores the caller's original error. `CallbackFailed` exposes
that original value through `source()` for downcasting. This caller-controlled
exception to the opaque dependency boundary can include private information.
An unwind during callback creation, polling or normal future destruction
becomes `CallbackPanicked`. An abort cannot be caught. Inspect the workflow's
persistence result before relying on a stored receipt. Never infer that an
earlier write failed because its checkpoint did.

## Choose evidence safe for the destination

A successful `ResponseReceipt` exposes the status and accepted body bytes.
On failure a `ResponseDiagnostic` retains at most 4 KiB, with 64 KiB shared
across a batch. A `ProcessDiagnostic` retains at most 64 KiB and a
`VersionDiagnostic` at most 256 bytes. A retained prefix cannot stand in for
the full response. Inspect `PayloadState` for `Complete`, `Truncated`,
`Incomplete`, `Unavailable` or `Redacted`. Compare observed and original
lengths when available.

Raw `body_bytes()` can contain credentials or private files. Prefer
`safe_text_preview()` for reviewed diagnostics. Its `SafeTextPreview` uses a
512-byte budget, masks known secrets with `[REDACTED]` and escapes unsafe
controls. Default diagnostic formatting hides private content. Unknown
application secrets can still appear in explicitly extracted data. Apply
your own disclosure policy before showing even a preview.
