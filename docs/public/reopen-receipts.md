# Check an earlier operation after restarting your application

Reopen the saved receipt and verify the target independently. The commands
below read evidence without repeating a change, starting a process or
resubmitting a Local Sync run.

1. Choose a receipt from private storage and check its origin, operation ID
   and stage against your application's records.
2. For a management read, obtain the address, key and expected device ID from
   a trusted configuration independent of the receipt. Stop on a mismatch.
3. Compare the new observation with the original reply. If the read fails,
   keep the old receipt and restore read access. Leave the effect unconfirmed.

## Choose the evidence you can recover

| What you have | What the new process can verify |
| --- | --- |
| An acknowledged Local Sync run receipt | Read that exact run and pages that still belong to it. After a replacement or expired history, keep any earlier verified action rows and report which results are unknown. |
| A saved listener change or device removal | Read the selected fields or peer registration on the trusted device. A matching snapshot shows what is true now. A peer can register again after the earlier removal. |
| A fixed-upgrade receipt plus separately trusted private state and program | Compare the current stopped program against the recorded old and target digests. Running writers, changed identities and missing materials leave the comparison unverified. |
| No usable receipt | Check the current configuration or file through an independently trusted path. Leave the earlier request outcome unknown. |

Save control checkpoints and the returned final receipt in distinct files.
Keep the same operation ID with each file. An application can exit after a
request was sent and before the final file was saved. An earlier checkpoint
cannot establish the original response in that case. Use private storage
owned by your application. Publish complete files separately so a late or
partial write cannot replace a finished receipt.

For Local Sync, configure `OperationOptions::save_local_sync_receipt` when
you want the application to store the run as soon as VerySync's reply binds
its identity. If the reply was lost, the SDK may have no exact run to store.
If storage fails after the reply, keep the in-memory receipt and verified
effects from the report. Saving it separately does not submit another Run.

## Check a running device

Run the [reopen_receipt example](../../examples/reopen_receipt.rs) from the
matching checkout, or copy the version from your selected package to
`examples/reopen_receipt.rs` in your application. Use the
[first project dependencies](first-success.md#set-up-an-empty-project)
and add `serde_json = "1"` under `[dependencies]` before selecting a version.
Every mode needs it to compile. Let the first run update the lock file, or
follow the exact version instructions before adding `--locked` to `cargo run`.
Set `VERYSYNC_EXAMPLE_API_KEY` locally for management reads.
Set `RECEIPT` to the saved file, `TRUSTED_URL` to the chosen management
address and `EXPECTED_DEVICE` to its confirmed ID. Run just the line for
your receipt type.

```sh
cargo run --example reopen_receipt -- listener "$RECEIPT" "$TRUSTED_URL" "$EXPECTED_DEVICE"
cargo run --example reopen_receipt -- device "$RECEIPT" "$TRUSTED_URL" "$EXPECTED_DEVICE"
cargo run --example reopen_receipt -- local-sync "$RECEIPT" "$TRUSTED_URL" "$EXPECTED_DEVICE"
```

If a removed device appears again, check whether it registered again.
If Local Sync history has moved on, keep the rows already verified for
the original run. Never substitute the newest run for the saved one.

## Compare a stopped program after an upgrade

After a fixed upgrade, choose your own trusted program and stopped state from
the original configuration. The loopback URL is the one in that trusted
configuration. This form uses the local state and file and sends no request.
Use the stage of the saved file. A before-upload record leaves the request and
reply uncertain even when the current file matches a recorded digest.

```sh
cargo run --example reopen_receipt -- current-program before-upload "$RECEIPT" "$PROGRAM" "$PRIVATE_STATE" "$ORIGINAL_LOOPBACK_URL"
```

A matching file establishes current program bytes. Start or check readiness
only if your application explicitly needs that different operation. A receipt
cannot restore the original process ownership.
Use `request-finished` in the command when opening the saved final record.

See the [operation index](sdk-operations.md) for other checks you can make
on the selected device.
