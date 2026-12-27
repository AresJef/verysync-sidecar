# Read the result of a change

Start with `operation_summary()` on a workflow report that provides it. The
method reads facts already held in the report. It does not contact VerySync,
start a program, inspect a file, or copy result pages. Keep the full report
for typed errors, exact result rows and private receipts.

See [error handling](error-handling.md) for diagnostic limits and retry decisions.

## Read the request, effect and next step

```rust
use verysync_sidecar::{operation::OperationNextStep, OperationSummary};

fn show_result<Effect>(result: OperationSummary<'_, Effect>) {
    println!("Request: {:?}. Reply: {:?}.", result.dispatch, result.reply);
    println!("Goal: {:?}. Verified effect: {:?}.", result.completion, result.observation);
    match result.next_step {
        OperationNextStep::Done => println!("The selected goal was verified."),
        other => println!("{other}"),
    }
}
```

- `dispatch` says whether the request entered transport. A possibly sent
  request needs a read-back before you decide whether to send it again.
- `reply` distinguishes headers, a complete reply, and a reply that was
  never observed. Keep that fact even after a later read succeeds.
- `completion` says how much of the selected goal was established.
  `observation` describes the scope. A current snapshot records what was
  true when read. Some conditions are verifiable for the original run.
- `effect` gives small facts specific to the selected operation. An
  unavailable value leaves that part open. The original and verification
  errors, when present, borrow the same typed errors held in the full report.
- `next_step` is a typed suggestion. Printing it gives an English action
  for the user. Reading it does not take that action.

## Keep separate facts when a reply or read is missing

| Report | What you can check |
| --- | --- |
| [Program installed](program-upgrades.md) | A lost upload reply can remain `Unobserved` after the disk file matches the target. A previous, third or inaccessible file has a different comparison. Read readiness only from a workflow that asked to verify it. |
| [Owned process stopped or restarted](managed-instances.md) | A timeout can leave the original reply unknown even if the original process later exits. For a restart, check both the previous exit and the new readiness. |
| [Device removed](devices.md) | A complete DELETE response can coexist with a denied registration read. Use `CheckReadAccess` to regain access and read the original device. Today's registration can differ from an earlier one. |
| [Local Sync run](local-sync.md) | A verified cancellation can retain earlier successful selected actions. A result page of uncertain origin does not add successes. The native completion state and the destination file's bytes require separate checks. |
| [Listener change](gui-listener.md) | Keep the original PATCH reply. Reconnect explicitly to the trusted device to check the selected listener settings and confirm reachability. |
| [Folder changes](sharing.md) | A pause flag and observed folder activity are separate. A missing registration says nothing about bytes on disk. |
| [File changes](file-transfers.md) | An upload can have verified bytes after a lost reply. A verified download reports the published local file and any earlier read interruption. If a remote read is refused, check your read access. A failure saving the verified file calls for checking the local destination. |
| [Receiving-side evidence](control-observation.md) | A scan reply and receiving file bytes are separate. Keep any verified receiver when another is unavailable. |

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
For a trusted read of the native device, use the existing recovery command
with the reopened receipt, trusted address, and expected device identity.

For a failure that is difficult to reproduce, see
[Keep the first failure](operation-diagnostics.md).
