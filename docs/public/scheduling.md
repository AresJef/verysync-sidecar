
## File scheduling and explicit bandwidth settings

Choose pull order to decide which waiting files VerySync should handle first.
A readback shows the configured order or speed limit. Observe a transfer under
the relevant conditions to check the actual rate or file order.

`folders().scheduling_configuration` reads the actual file pull order.
`folders().set_pull_order` changes only that field and reports actual readback.
`FolderPullOrder` covers random, alphabetic, smallest/largest first and
oldest/newest first. Unfamiliar readback values remain `Unknown`; typed writes
reject them. Configuration does not preempt an active file or change block
order and other advanced puller settings.

`folders().prioritize_file` submits one exact relative target filename and returns the
engine's actual need page. Paths follow the same target-syntax validation as
subpath scans, and each filename/page query is encoded once. An absent,
already active or nonqueued file does not become a completed transfer receipt.
Paused folders are refused with `FolderPaused`, and missing/changed targets
remain errors. No method resumes a folder, retries a write or cancels an active
file implicitly. Coordinate independent writers and inspect actual queue state.

Native priority evidence uses an explicitly configured legacy puller fixture.
It promotes a nonfirst file while other work remains queued, then checks all
512 received file contents after removing the fixture limit. The default
ants/session mode has not shown this queue effect in the bounded investigation;
its behavior remains separately unverified. The test's raw advanced-mode setup
does not establish typed control or acceptance of those advanced fields.

`network().bandwidth_configuration` and `admin().change_preferences` expose global
upload/download limits and whether they include engine-classified local peers.
`DeviceConfig`, `DeviceDefaults` and `DevicePatch` also expose independent
per-device upload/download limits. Units are KiB/s: one unit is 1024 bytes per
second, despite the engine's historical JSON field names `maxSendKbps` and
`maxRecvKbps`. Zero removes the selected limiter; other configured limits and
network/storage bottlenecks remain independent. Invalid signed-32-bit ranges
and empty patches are rejected before I/O. Unknown settings are preserved and
hidden from Debug.

```no_run
# async fn example(client: &verysync_sidecar::Client, folder: &verysync_sidecar::FolderId, peer: &verysync_sidecar::DeviceId) -> verysync_sidecar::Result<()> {
use verysync_sidecar::{folders::BandwidthPatch, devices::DevicePatch, folders::FolderPullOrder};
client.folders().set_pull_order(folder, &FolderPullOrder::Alphabetic).await?;
let bandwidth = client.admin().change_preferences(verysync_sidecar::admin::PreferenceChange::Bandwidth(&BandwidthPatch::default()
    .max_send_kib_per_second(verysync_sidecar::network::RateLimitKibPerSecond::Limited(
        std::num::NonZeroU32::new(256).unwrap(),
    )).limit_in_lan(true)), verysync_sidecar::OperationOptions::new(verysync_sidecar::NonZeroTimeout::from_secs(30)?)).await?;
println!("Bandwidth readback: {:?}", bandwidth.completion());
client.devices().update(peer, &DevicePatch::default()
    .max_receive_kib_per_second(verysync_sidecar::network::RateLimitKibPerSecond::Limited(
        std::num::NonZeroU32::new(128).unwrap(),
    ))).await?;
# Ok(()) }
```

For global bandwidth, inspect `PreferenceReport::original` and `current`.
An acknowledged PATCH with failed readback leaves `completion()` unconfirmed
and records `observation_error`. Stored limits do not prove enforcement or
transfer completion. Shared Client clones serialize mutations and recheck identity;
other writers still need coordination. Failed modifying readback or malformed
post-priority responses have explicit unknown outcomes, without automatic retry.

Rate tests use separate fresh-process preparation and acceptance trials, four
global/device upload/download cases and a distinct incompressible 2 MiB file
per case. They retain complete monotonic counter windows, allow token bursts,
check positive bounded received bytes while work is still needed, and verify
exact full bytes after explicit limit removal. All I/O and scheduling delays
remain in the measured interval. These are absolute functional observations,
not an optimization speedup, throughput promise or universal burst guarantee.
The fixed engine labels these private loopback peers `isLocal=false`; no local
classification is inferred from an address. Actual exemption/enforcement for
peers classified as LAN remains a separate final-network acceptance gate.

### Private functional measurement conditions

The current v3 bandwidth functional fixture explicitly verifies a five-second
native redial interval on its two owned cores. The sender alone actively dials
the receiver's loopback TCP listener; the receiver retains the authenticated peer
with dynamic addressing while discovery/relay/NAT paths remain disabled. This is
an explicit test condition and does not change SDK or production defaults.

The same four global/device upload/download cases retain distinct 2 MiB payloads,
64 KiB/s settings, complete 3–6 second counter windows, positive monotonic byte
checks, the original byte bound, exact completed files/zero need after explicit
limit removal, and normal owned cleanup. Changed reported connection epochs or
counter decreases invalidate the whole trial. Earlier failed preparation and v2
results are retained with their original identities; they are not combined with
v3 acceptance data. These are absolute functional observations, with no promised
throughput, SLA, speedup, CPU filtering or time deduction.


Use `folders().prioritize_file_and_verify` with the first need page to check one waiting
file. The report shows the selected file's position before submission, in the
original reply, and in a later verified page. A file already first or in progress
needs no write. If the original reply shows that the file reached the front
or became active and a later read cannot confirm that position, the report
marks the goal partially completed. If the file leaves the page, check its
contents at the receiving device.
