# Explicit official tracker validation

This live check requires explicit access to the official tracker. An offline
test cannot confirm registration, and a past connection says nothing about
current availability. To interpret tracker status in SDK 0.3.0, see [Transport
settings](transports.md).

This test observes whether a selected VerySync instance met the tracker
connection conditions. A tracker connection is an intermediate step. Check
for the intended peer address and then verify an authenticated peer connection
and file receipt when you need evidence about a transfer.

`client.network().transport_status()` returns the official program's tracker observations.
`TrackerStatus::connection_state` preserves the actual `connectStatus` label;
an unfamiliar label remains unfamiliar. Version-specific `state`, `host` and
`connectError` fields remain in `extra`. Tracker and peer connectivity are
separate observations. Registration does not establish NAT traversal, relay,
file transfer or cross-WAN reachability.

The fixed v2.33.2 isolated macOS preparation observed `connected` together with
`state:synchronized`, a nonempty tracker host and an empty native error. A
nonce-controlled cut of the fixture's own proxy connections was followed by an
unconnected observation and a nonempty native error. The strict Rust case passed
in 14.11s, restored tracker-disabled configuration and observed normal exit.
This is local preparation; native CI results must be associated with their own
source. No provider outage is inferred from a test-controlled disconnect.

The specialist test starts one empty instance with independent state, identity,
keys and management endpoint. Only tracker is enabled; global and LAN discovery,
NAT, UDP, relays and TCP punching remain disabled. Its child HTTP proxy forwards
only HTTPS CONNECTs to `control.verysync.cn:443`, `control-v4.verysync.cn:443` and
`control-v6.verysync.cn:443`, preserving end-to-end native TLS. Other HTTP proxy
requests are denied. This is a scoped HTTP proxy observation, not an OS-wide
no-egress guarantee or a complete enumeration of native network destinations.

Tier 1 leaves official registration disabled. For a manual Tier 2 run in
`upstream-live-probes.yml`, select both `probe_official_tracker` and
`allow_official_tracker_metadata` after obtaining permission.

Running this test sends native registration metadata, potentially including the
synthetic device ID, public key, version, IP and ports, to official services.
It requires explicit authorization and `--allow-official-tracker`. The ordinary
network command selects all seven existing `actual_` cases and does not enable
the tracker test. Invoking the specialist Rust case without its explicit opt-in
fails before creating state or starting a program; it never reports a skipped
registration as a pass.

The Rust case allows up to 30 seconds to observe actual native registration
(`state:synchronized`). It then writes the private fixture nonce. The proxy
denies further official CONNECTs, cuts only its own live connections and
writes the matching nonce to a private `.ack` file after a successful cut.
The case must verify that acknowledgement and observe the resulting native
error within 15 seconds of starting the cut, with a 45-second total cap.
It checks full configuration before, while enabled and after restoration,
preserves key/certificate bytes and device identity, keeps the folder list empty
and verifies a synthetic sentinel. Finally it requires code zero, no force, a
stopped owned process tree and released state. Public receipts contain flags
and timings; raw host, error and identity values are omitted.

With an explicitly prepared fixed private core and its verified SHA-256 in the
usual `VERYSYNC_TEST_BINARY` and `VERYSYNC_TEST_BINARY_SHA256` environment:

```sh
python .github/scripts/run-official-tracker-test.py --allow-official-tracker \
  --toolchain 1.89.0 --evidence-dir /absolute/private/new-tracker-evidence
```

The six native CI profiles have separate specialist commands and exact owned
executable cleanup. The full final integrated candidate and all other network
capabilities remain independent acceptance requirements. No user account,
trial subscription, purchase, vendor contact or real synchronization folder is
part of this fixture.


## Six native results

The actual merge source `1ddf7e90d19130e261c3ab22e834047c16d9d8fb`
(tree `25818f0698056eba43d025ac5b89ece2bc070e9f`) passed the six specialist
cases in [PR #230](https://github.com/AresJef/verysync-sidecar/pull/230),
[Engine run 44224241988](https://github.com/AresJef/verysync-sidecar/actions/runs/44224241988).
Both Quality jobs in run 44224241975 also passed.

| Native profile | Passed / failed / ignored | Case seconds |
| --- | --- | ---: |
| macOS AMD64 | 1 / 0 / 0 | 23.40 |
| macOS ARM64 | 1 / 0 / 0 | 19.54 |
| Linux AMD64 | 1 / 0 / 0 | 16.19 |
| Linux ARM64 | 1 / 0 / 0 | 24.55 |
| Windows AMD64 | 1 / 0 / 0 | 26.92 |
| Windows ARM64 | 1 / 0 / 0 | 23.44 |

Each original log was checked against its actual fixed archive/executable
SHA-256, native toolchain and merge source. All six observed the required
registration and native error within the observation bound, restored the full
original configuration and protected state, and passed exact owned-executable
cleanup. These results establish the scoped registration/error controls on
those runners; complete final-candidate and WAN acceptance remain required.
