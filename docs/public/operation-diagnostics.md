# Keep the first failure when an operation loses its reply

Attach `OperationDiagnostics` to one call when you need to know where it
stopped. The capture stays in memory. It does not add requests, start a
program or write a log file.

```rust
use std::time::Duration;
use verysync_sidecar::{OperationDiagnostics, OperationOptions};

let trace = OperationDiagnostics::new();
let options = OperationOptions::new(Duration::from_secs(15))
    .with_diagnostics(trace.clone());
// Pass options to the operation that needs diagnosis.
let snapshot = trace.snapshot();
let json = snapshot.encode()?;
# Ok::<(), verysync_sidecar::Error>(())
```

Allocate one capture per call. Each event has an elapsed time and the
remaining time on the original deadline. The capture keeps the first
observed failure and the latest verified read when it has to drop older
events. It retains at most 32 events and emits at most 16 KiB of JSON. Check
`omitted_events` before assuming the events show every phase. Named write
counts include dispatches whose individual events were dropped.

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

The exported failure data contains typed causes and status codes. It omits
passwords, keys, cookies, paths and diagnostic bodies. If you choose to
store the export, handle it with your application's private storage. Keep
hosted job status separate from an SDK result. A cancelled job can contain
finished test logs without having completed all job steps.
