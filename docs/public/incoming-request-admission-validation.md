# Incoming request admission validation

The controlled loopback test compares admitted work and file delivery under
two request budgets without live tracker registration or a Tier 2 probe.
Neither budget sets a ceiling on total process memory. To choose a value in
SDK 0.3.0, see [Signed incoming-request budgets](configuration.md#signed-incoming-request-budgets).

`GeneralOptionsPatch::max_concurrent_incoming_request_kib` selects the native
incoming request byte budget. The typed options update and full configuration
replacement APIs preserve the signed native setting. A successful write or
readback alone does not demonstrate its runtime effect.

The native regression case uses three authenticated receivers and one owned
sender. It selects 32 MiB and 64 MiB in separate sender processes, first through
the typed patch and then through a retained complete configuration replacement.
Every receiver uses one explicit loopback TCP connection, no compression, and a
128 MiB per-device request setting. Tracker, relay, NAT, UDP and discovery remain
disabled. No existing instance is discovered or contacted.

Each phase indexes a new 96 MiB synthetic file containing 768 distinct 128 KiB
blocks. Blocks also differ between phases, preventing an earlier transfer from
satisfying the next workload by local reuse. All three receivers must be actively
syncing. A 512 KiB/s bootstrap limit lets new metadata propagate; the caller
independently confirms the new file size, block count and local/global counts on
all three receivers. Only then does it select the 1 KiB/s LAN send limit used to
hold back response completion during the snapshots.

Two calls to `client.admin().collect_core_support_bundle()` per phase obtain the
official core's goroutine snapshots. Collecting this bundle has native profiling
effects, including a four-second CPU profile; it is an explicit test operation.
The test requires the native configuration inside each bundle to match the
selected budget, LAN limiter and disabled external transports.

In the fixed v2.33.2 implementation, `newLimitedRequestResponse` takes request
credits before creating its response-completion callback. That callback waits
for completion before returning the credits. The inspector counts callbacks
actually waiting for completion and separately requires request constructors
blocked waiting for admission. With the homogeneous 128 KiB requests, the
32 MiB setting must show 256 admitted callbacks and the 64 MiB setting must show
512, in both snapshots. Received request headers, allocation stack origins,
retained buffer-pool objects and total process RSS are not admission counters.

After observation, the caller explicitly saves the unlimited send setting,
normally restarts the same owned sender and authenticates a fresh connection
epoch to all three peers. The persisted identity and selected cap must remain
unchanged, with new owned PIDs and no forced stop. Every file must complete with
exact source and receiver bytes. Each saturation phase has six stages.

1. `resume_and_index` allows 30 seconds.
2. `hold_and_snapshot` runs twice, each with 10 seconds for the request and
   10 seconds for inspection.
3. `release_limit` allows 10 seconds for the request.
4. `restart_sender` allows 30 seconds for restart and 10 seconds for the request.
5. `reconnect_three_peers` runs concurrently with 20 seconds per peer.
6. `transfer_and_verify_288mib` allows 60 seconds including final byte verification.

This fixture does not claim that changing a rate setting cancels already waiting
native writes on an existing connection. Identities, keys,
certificates, unrelated configuration and a caller sentinel must remain intact.
The fixture issues four independent `shutdown` requests concurrently, each
with a 30-second deadline. It awaits all four results and retains the first
error. Every actor must exit normally with code zero, without force, with its
process tree stopped and state released. A late exit observed through
`wait_for_exit` cannot reconcile a timeout in this fixture.

Private support archives are inspected in place and deleted; CI logs
contain only bounded counts, archive hashes and validation flags.

The initial isolated macOS ARM64 pilot passed these four saturated observation
windows with counts 256/256 and 512/512 and with blocking admission demand in all
four. This is a bounded runtime effect, not an all-time bound on total memory or
a throughput measurement. The reusable case has independent native CI entries
for the six standard macOS, Linux and Windows AMD64/ARM64 profiles; its final
source and each profile's results must be checked separately. This does not
accept the remaining general-options effects or the final integrated release.

Run the focused case through the existing isolated native wrapper after
explicitly preparing the fixed private executable and its SHA-256:

```sh
python .github/scripts/run-isolated-engine-tests.py --toolchain 1.89.0 \
  --test-target configuration_engine \
  --test-filter incoming_admission_cases::native_incoming_request_cap_bounds_saturated_admission_and_preserves_files \
  --evidence-dir /absolute/private/evidence-directory
```

The separate signed-domain case remains necessary for negative, zero and
positive setting preservation. This saturation case uses positive settings
at or above the native implementation's lower bound; it does not infer a portable
zero or negative admission policy from a readback or a small successful copy.

The first complete final-source CI attempt (PR #223, native run 44206659171,
source `8b502998548003ebb6d3dfcea0dca227f848cbac`) passed on Linux AMD64 and
ARM64. macOS ARM64 and both Windows profiles completed the 32 MiB phase but
expired in the 64 MiB phase before producing a snapshot; macOS AMD64 instead
failed while reading management status. Those original failures remain open.
The bounded follow-up records the exact stage and native receiver state on only
the four failed profiles. It preserves the original 30-second phase deadline,
payload geometry, admission predicates and required normal exits. All 236
ready/manual/fork catalog commands and their original runners remain present;
the temporary draft labels only scope this information-producing diagnosis.

The bounded stage diagnosis at PR #224 (source
`91e34452e9a53014807352598e23e2429adf1d15`, run 44208612148) showed the second
phase waiting for all receivers to become active: one or two still had only the
old file's index. Windows ARM64 completed both phases; both macOS profiles and
Windows AMD64 retained that exact preparation failure. The next local producer
confirmed that preparing all three new indexes first permits both 256/512
admission observations; its separate completion failure after changing to
unlimited is also retained. The explicit normal-restart epoch makes completion
independent of outstanding rate-limited writes. The six-profile regression of
this revised fixture remains required; the earlier transport and preparation
failures are preserved, and no deadline, payload or admission predicate is
relaxed.

## Historical timing and shutdown results for PRs #225–#229

The six stages and four concurrent 30-second shutdowns above supersede the
two 30-second stages and the 10-second shutdown plus 20-second
`wait_for_exit` flow described below. These records retain the original
deadlines and outcomes for each source revision.

### Functional fixture timing

The prepared-index and fresh-epoch producer at PR #225 (source
`e634f8684f565836a3bfe41a64cf3c741a81a714`, run 44211326062) passed on Linux
AMD64. The other five profiles confirmed the new indexes, the two 32 MiB
admission snapshots, and the normal restart and authenticated connections, but
expired at full-file completion. For example, Windows AMD64 recorded its second
snapshot at 00:56:11.408 UTC and the fresh epoch at 00:56:28.295; the aggregate
deadline expired at 00:56:29.040. Almost no time remained to finish three 96 MiB
files after the native profiling and restart operations.

The revised functional test therefore composes two explicitly bounded stages:
30 seconds for receiver preparation and the saturated observations, then
30 seconds for recovery and exact-byte completion. A failure reports which
stage expired and the current receiver state. This changes the fixture's prior
aggregate bound; it does not preserve or relabel that old timing result. There
is no throughput or total-memory performance claim in this admission test.
The 32/64 MiB selections, 96 MiB unique payloads, four strict admitted-request
snapshots, blocking demand, unrelated configuration, identities and required
normal exits remain necessary. The separate frozen resource/performance
protocol and its original negative results are unchanged. Each final-source
native profile remains independently required.

### Independent owned-instance shutdown

The staged fixture at PR #226 (source
`3c43ae1de7d242c9e5c140b2e26c9db20e9a46ff`, run 44213760582) passed completely
on both macOS profiles, Linux ARM64 and both Windows profiles. Linux AMD64
completed both admission phases, exact file bytes and identity/configuration
checks, then reached the ten-second deadline while gracefully stopping an owned
instance. That original failure remains preserved; it is not a cap failure or a
complete test pass.

The follow-up sends the four independent normal-stop requests concurrently and
records each actor's result. Each still has its own original ten-second deadline
and must return code zero, no force, a stopped process tree and released state.
All four results are awaited, including when one fails. This is a test cleanup
ordering change; the focused Linux native run must verify its effect. A local
pass alone does not establish the cause of the original timeout. The local preparation passed in 95.69s with
four explicit successful actor receipts. The owned draft scopes only the
original Linux AMD64 failure; all 236 ready/manual/fork commands and their
original runners remain present. The final integrated candidate still requires
its complete platform and feature gates.

The focused Linux parallel-stop producer at PR #227 (source
`b8296c39fda219ccfa0397c5c1e1a499c798382c`, run 44217471580) again completed
both admission phases and the full data/state checks. Three actors exited
normally; `receiver-1` reached its original ten-second stop deadline. The
96.69-second failed result is retained. Parallel requests therefore do not
establish a fix or a root cause.

The next bounded diagnosis follows the existing public API contract: after a
stop timeout the owner remains intact, and `wait_for_exit()` observes actual
exit without sending another request. It waits at most twenty additional
seconds only for a failed actor, records code/force/tree/state if available,
and still returns the original test failure. This observation is neither a
second shutdown attempt nor acceptance of a late exit as meeting the original
ten-second condition. The Linux-only run determines whether normal exit arrives
late, remains unobserved or fails containment/state cleanup.


### Normal exit after a shutdown deadline

The read-only diagnosis at PR #228 (source
`a111352f7d68450f61e1a9f79c3ac75fb55f9256`, run 44219933965) preserved the
105.58-second failed test. Two actors met the ten-second shutdown deadline.
The other two returned the original timeout; subsequent `wait_for_exit()` calls
observed normal code-zero, non-forced exits with stopped trees and released
state after 14ms and 2ms respectively. These observations do not identify the
underlying scheduling cause or make those shutdown calls successful.

The next focused fixture exercises that documented caller flow as a whole.
It starts four independent ten-second shutdown calls concurrently and retains
each result. Only the exact typed timeout for `gracefully stop owned program`
may be followed by a read-only `wait_for_exit()` bounded to twenty seconds for
that actor. Every actor must actually exit with code zero, no force, a stopped
process tree and released state. Other shutdown errors, observation errors,
abnormal exits or another expired observation deadline still fail the test.
No second shutdown request or force is issued. Receipts report the original
timeouts and explicitly make no claim that every stop met the first deadline.

This uses the existing public API; it changes neither the SDK shutdown contract
nor the separate owned-process stop gates. The required admission, exact-byte,
identity, key, configuration and normal-exit checks all remain. Earlier strict
ten-second failures retain their original results. The new Linux result must
be recorded against its own source, and the final integrated candidate still
requires the complete native matrix.


The focused caller-flow producer at PR #229 (source
`08cbd5089b394d2a73cc83c1dffac3c89e0fe420`, run 44222289144) passed on Linux
AMD64 in 93.54s. All four shutdown calls met their original ten-second deadline
in this run, so its reconciliation count is zero. Both saturated phases and all
four support snapshots, exact file bytes, identities, keys, configuration and
normal exits passed. This run does not itself exercise the timeout branch; the
separate failed PR #228 producer retains the actual read-only late-exit evidence.
Neither set is relabelled as a complete current-source six-platform matrix.
