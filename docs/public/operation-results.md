# Read the result of a change

A reply tells you what VerySync returned. To find out whether a setting was
saved, read it back on the same device. To find out whether it took effect,
check the running service or the files that should have changed.

## Did the change take effect?

Suppose you asked VerySync to disable its GUI listener.

1. **Submission.** Check `dispatch`. If the request might have entered
   transport, inspect the listener before considering another write.
2. **Reply.** Read `reply`. HTTP headers can arrive without a complete body.
   Even a complete HTTP 200 needs a check for an application refusal.
3. **Saved setting.** Read back the enable flag. A matching value establishes
   the configuration reported now. It cannot identify the writer or prove
   that the value will survive a restart.
4. **Runtime effect.** Check the original endpoint independently. VerySync
   v2.33.2 can keep listening after the flag changes. Keep access controls
   in place and follow [listener recovery](gui-listener.md).

## Read the request, effect and next step

On reports that provide `operation_summary()`, pass its return value to
this function in your application. It reads the report without contacting
the engine, opening files or copying result pages.

```rust
use verysync_sidecar::OperationSummary;

pub fn show_result<Effect>(result: OperationSummary<'_, Effect>) {
    println!("Request: {:?}. Reply: {:?}.", result.dispatch, result.reply);
    println!("Goal: {:?}. Evidence: {:?}.", result.completion, result.observation);
    println!("{}", result.next_step);
}
```

The first line preserves the initiating call. The second shows how much of
the selected goal was verified (`completion`) and what the evidence covers
(`observation`). `CurrentState` describes a snapshot. `OriginalOperation`
ties evidence to the original run or process. Check `effect` for individual
unknowns. The last line suggests an action without executing it.

Keep the full report for receipts, result rows and [typed errors](error-handling.md).
`original_error`, `observation_error` and `persistence_error` can describe
different failures. A lost reply stays lost even if the next read matches.

## Keep separate facts when a reply or read is missing

| Report | What you can check |
| --- | --- |
| [Program installed](program-upgrades.md) | A lost upload reply can remain `Unobserved` after the disk file matches the target. A previous, third or inaccessible file has a different comparison. Read readiness only from a workflow that asked to verify it. |
| [Owned process stopped or restarted](managed-instances.md) | A timeout can leave the original reply unknown even if the original process later exits. For a restart, check both the previous exit and the new readiness. |
| [Device removed](devices.md) | A complete DELETE response can coexist with a denied registration read. Use `CheckReadAccess` to regain access and read the original device. Today's registration can differ from an earlier one. |
| [Local Sync run](local-sync.md) | A verified cancellation can retain earlier successful selected actions. A result page of uncertain origin does not add successes. The native completion state and the destination file's bytes require separate checks. |
| [Listener change](gui-listener.md) | Keep the original PATCH reply. Reconnect explicitly to the trusted device to check the selected listener settings and confirm reachability. |
| [Folder changes](getting-started.md#choose-the-next-check) | A pause flag and observed folder activity are separate. A missing registration says nothing about bytes on disk. |
| [File changes](file-transfers.md) | An upload can have verified bytes after a lost reply. A verified download reports the published local file and any earlier read interruption. If a remote read is refused, check your read access. A failure saving the verified file calls for checking the local destination. |
| [Receiving-side evidence](sync-observation.md) | A scan reply and receiving file bytes are separate. Keep any verified receiver when another is unavailable. |

`ManagedInstance::start` returns an owned, authenticated instance on
success. On failure, check `dispatch()` on the error for independent creation
evidence and `cause()` for the ordinary SDK error. An owned core can start and
still miss readiness before cleanup.

An ordinary read such as `version()` already returns a typed snapshot.
Check when and where you read it and handle its actual error. The
[operation index](sdk-operations.md) links to the right read or report for each task.

## Retain and reopen application receipts

Keep saved receipts in private application storage. Mark a receipt terminal
only when your application has established that it needs no more recovery.
Keep receipts with an unknown outcome, active recovery, current references,
or a date within your retention window. Choose the cutoff for your application.

The `receipt_retention` example shows a local store for encoded control
receipts. Use `--help` to see its commands. `preview` lists only expired terminal
receipts with zero references. `reopen` decodes a saved receipt without contacting
an engine. An explicit `apply` rechecks the record while holding the store
lock. If recovery holds the shared lock, cleanup leaves the receipt in place.

All writers and readers of the sample store must use its lock. Place the
store beneath a private directory, including when you use it on Windows.
For a trusted read of the native device, use the [read-only recovery command](reopen-receipts.md)
with the reopened receipt, trusted address, and expected device identity.

For a failure that is difficult to reproduce, see
[Keep the first failure](operation-diagnostics.md).
