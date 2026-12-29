# Native core preference validation

Check each preference below for the effect the test actually observed. Reading
back crash settings cannot establish that a crash report reached a server. For
SDK 0.3.0, see how to [configure diagnostic
preferences](configuration.md#diagnostic-preferences).

Use these recorded results to check which preferences produced an observable
effect. The tested source changed process priority, retained temporary files
by age after restart, produced an event audit, used a private proxy and read
selected configuration. The crash case checked settings and reported usage
fields.

The recorded six-platform job ran the same six cases on the exact source below. Every command uses a fresh private evidence directory
and the unchanged ordinary isolation wrapper. Every original command result is retained. Independent commands continue after
a failure, and any failed command fails the aggregate job. No skip or readback
is substituted for required native effects.

The cases cover owned process priority and preserved general options, explicit
crash configuration and fixed legacy usage fields, actual native event-audit
JSON, age-based temporary-file retention and normal restart, authenticated
SOCKS5 peer traffic with explicit disable, and narrow configuration reads.
Their original assertions, samples, deadlines and normal-exit requirements are
unchanged. They run independently with fresh owned state, identities and keys.
Crash settings do not establish actual crash upload; native proxy tests forward
only to another owned loopback core. No account, real directory or existing user
instance is used.

The six dedicated command rows follow the unchanged original 242 catalog rows.
All ready/manual/fork and final integrated acceptance requirements remain.
This validation slice changed no SDK, Cargo, native case or resource-protocol
input. Earlier proofs retain their own sources. To reuse this result, check the
recorded source and the conditions for the operation you need.


## Exact native outcomes

The actual merge source `593e657347f61fd1b05cae838a2612510fc41b74`
(tree `b56c56a289a21644440de3f80f9d7024af3c7698`) passed all six cases on all
six profiles: 36 passed, zero failed and zero ignored. Original case receipts,
fixed archive/executable SHA-256, native toolchain, source and exact owned-core
cleanup were checked for [PR #232](https://github.com/AresJef/verysync-sidecar/pull/232),
[run 44227800060](https://github.com/AresJef/verysync-sidecar/actions/runs/44227800060).
Both Quality jobs in run 44227799887 passed.

| Native profile | General / crash / audit / retention / SOCKS5 / reads (seconds) |
| --- | --- |
| macos-amd64-standard | 13.37 / 12.82 / 21.31 / 14.17 / 41.78 / 7.06 |
| macos-arm64-standard | 11.18 / 11.16 / 16.61 / 11.17 / 34.61 / 5.91 |
| linux-amd64-standard | 12.09 / 12.11 / 18.04 / 12.09 / 36.03 / 6.06 |
| linux-arm64-standard | 15.01 / 14.99 / 22.42 / 15.01 / 44.48 / 7.53 |
| windows-amd64-standard | 18.63 / 15.86 / 23.18 / 16.15 / 46.52 / 8.49 |
| windows-arm64-standard | 93.08 / 14.34 / 21.39 / 14.36 / 43.56 / 7.31 |


These times describe individual native cases and are not added to project elapsed
budget or presented as performance scores. No crash report was requested or
uploaded. The event audit and proxy cases retain their scoped actual effects;
thumbnail artifacts have their own separate proof. Complete configuration
acceptance also requires the other scheduling, packet-class and template
controls. In particular, the existing IPv4/IPv6 packet-header proof covers the
four macOS/Linux profiles in this recorded slice. For later Windows packet
observations, see [transport settings and evidence](transports.md).
The parent configuration group and final integrated candidate are not declared
complete by these 36 cases.
