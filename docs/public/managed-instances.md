# Start and stop a dedicated VerySync instance

| Who controls the process? | Start here |
| --- | --- |
| Another application or operator | Use `Client::connect`. Dropping the client leaves the process running. |
| Your application for its own lifetime | Start a `ManagedInstance` and [confirm exit](#explicit-shutdown-and-termination) before reusing state. |
| Your service across controller runs | Choose [explicit persistence](#explicit-persistence-and-reconnection) and keep an external monitor. |

For the default lifetime, pass a verified local v2.33.2 executable, private
state and a bind target to the function below. Keep the returned owner.
See the [service example](host-integration.md#h3-owned-service) for recovery.

```rust
use std::path::PathBuf;
use verysync_sidecar::{managed::ManagedBindTarget, LocalProgram, ManagedInstance, ManagedOptions};

async fn open_dedicated(
    executable: PathBuf,
    new_or_owned_state: PathBuf,
    explicit_address: ManagedBindTarget,
) -> verysync_sidecar::Result<ManagedInstance> {
    let program = LocalProgram::new(verysync_sidecar::LocalAbsolutePath::new(executable)?);
    // Use program.expected_sha256(digest) when a trusted executable digest is available.
    let options = ManagedOptions::new(
        program,
        verysync_sidecar::LocalAbsolutePath::new(new_or_owned_state)?,
        explicit_address,
    )?;
    ManagedInstance::start(options)
        .await
        .map_err(verysync_sidecar::Error::from)
}
```

Both startup examples convert `ManagedStartError` to the underlying SDK error.
If you need to know whether launch was attempted, inspect `dispatch()` before
conversion as in [owned_service](../../examples/owned_service.rs).

## Choose paths and a management address

Fresh instances use a separate loopback tunnel address. Existing marked state
keeps its auxiliary address. Configure network isolation separately.

The caller supplies a Tokio runtime with I/O/timers, an absolute executable path,
an absolute state path whose parent already exists, and an explicit endpoint.
On Unix, `ManagedBindTarget::UnixSocket` selects `state.join("gui.sock")`; the portable socket path limit is checked.
HTTP(S) uses a literal loopback IP and an explicit nondefault port, without a path
prefix. HTTPS requires the `tls` feature and trusted server certificates. Startup does not discover a running instance or choose a default
management address. State must be representable losslessly by the program's
UTF-8 configuration protocol; local filesystem operations retain native paths.

Startup acquires an exclusive library lease and checks an existing official
`verysync.lock` before writing configuration. An ordinary existing application
directory, symlink/reparse control resource, unprotected state or busy lease is
rejected. The new directory uses owner-only access on Unix. On macOS the SDK
also checks extended permissions on the opened directory or file, including
entries inherited from a parent. If an entry grants access to another identity,
choose a private parent before starting or creating a backup.

On Windows, the protected access list grants access to the caller and SYSTEM.
Under LocalSystem there is one entry because the caller is SYSTEM. The SDK reads
the actual owner of each opened private object. It accepts the caller, SYSTEM
and the built-in Administrators group as owners. An object with a different
owner needs a new private directory or an administrator-reviewed migration.

The program's identity, GUI/API credential, folders and unrelated settings
persist across subsequent starts. Fresh state
disables discovery, trackers, relays, NAT, TCP punching, automatic upgrades and tray/browser
startup; explicitly configured later networking settings are retained.
The creating process explicitly unlocks its library lease when ownership ends.
An incidental duplicate file descriptor does not extend that lifetime; an
inherited owner value in another process must not unlock the creating process's
lease. Process-tree exit remains a separate shutdown requirement.
Unix child processes also receive state-local HOME and XDG profile/cache paths;
the caller's environment is not changed. Windows retains its dedicated
APPDATA/LOCALAPPDATA/USERPROFILE and temporary paths.

The executable's actual SHA-256 is recorded, an optional expected checksum is
checked before execution. The default version policy requires exactly v2.33.2;
`ManagedOptions::version_policy(VersionPolicy::AllowUnverified)` explicitly permits
other versions while retaining identity, schema and authentication checks.
The authenticated management version must equal the actual CLI version. See
[program upgrades](program-upgrades.md) for separate snapshot/transition gates.
Keep a caller-provided executable stable while starting it: an external writer
can replace its bytes after inspection. CLI credentials travel through private
stdin/configuration, never command-line arguments or ordinary Debug output.
Configuration changes use a private synchronized temporary file and atomic
replacement; malformed or partial identity/configuration is not silently reset.

The private owner thread retains the native child/containment and state lease.
Unix uses a separate session and private PTY whose master/slave descriptors are
close-on-exec at allocation, without an open-then-fcntl inheritance interval.
Windows creates a suspended child inside its private Job. Creation inherits
only the three selected standard I/O handles, and the SDK then resumes the
initial thread. Helpers and caller-owned cores use a Job that closes remaining
processes when its last handle closes. The explicit persistent policy keeps its
separate behavior. The Windows program receives native UTF-16 arguments and
environment values. Direct
inner-process mode on Linux/Windows is specific to the fixed program baseline.
There is no production supervisor executable, installed service, caller-global logger,
signal handler or exit hook. Dedicated startup helpers are temporary invocations
of the explicitly selected official program.

Startup returns only after authenticated management readiness and comparison
with the persisted device identity. Spawn, HTTP acknowledgement, configuration
readback and process-tree exit are separate observations. Use
`ManagedInstance::start` when your application must distinguish a
startup failure before the launch from a core that started without reaching
authenticated readiness. Its error preserves the ordinary startup error in
`cause()`, and an in-progress native launch can still be uncertain. Check the
owned state before an explicit new startup after such a failure.
`wait_for_exit()` sends
no shutdown request; it waits for actual exit/empty native containment and release
of the state lease. `ManagedExit` reports `tree_stopped` and `state_released`
separately. After containment exit, the owner observes the exact upstream state
lock becoming available while still holding its separate library lease. Both
conditions share the existing final five-second cleanup window; no second startup
is attempted and no startup request is retried. If resource release cannot be
confirmed, the exit wait reports cleanup failure. Lock availability is a point in
time observation, not exclusion against unrelated launchers after lease release.
A timeout while waiting leaves the owner intact. A shutdown request that is
already in flight holds the lease until the request finishes or reaches its
deadline. If an owner exits
while its shutdown request is still waiting to be sent, that call returns the
original owner's exit result. Await that result before starting the next owner
on the same state.

Do not independently launch or modify the same state while its library owner is
active. The library lease coordinates SDK owners; handing the official lock back
immediately before the core acquires it is not an atomic protocol with unrelated
launchers. Intentional persistence and further platform UI/lifetime
acceptance continue in the same development plan. Modern native runner evidence
does not establish other architectures, minimum systems or cross-network scope.

The capability catalog reports this initial runtime subset as `Typed/Pending`
while the remaining lifecycle and platform gates are under development.

Management requests default to a separate 10-second deadline, configurable with
`management_request_timeout`; the total startup deadline remains independent.
On macOS, a `CallerOwned` process writes core output to a separate raw PTY
so a broken pipe cannot interrupt monitor shutdown. Only stdin uses the
controlling PTY. Other platforms use a pipe for output. The supervisor
drains the stream into private capture and keeps a bounded tail. `ManagedInstance::log_health()`
reports successful tail replacements, failed writes or replacements and the
latest system failure. The 64 KiB check threshold is independent of disk quota.
Inspect `ManagedExit::diagnostic` and `diagnostic_error` separately. An inherited
writer can leave the final stream length unknown. The SDK never forwards
private output to a global logger.

## Startup cancellation and partial state

Dropping the actual `ManagedInstance::start` future, or allowing its configured
startup deadline to expire, closes the startup ownership channel. The private
native owner thread terminates and reaps only its retained processes, then
releases the state lease. This cleanup does not require the Tokio runtime to
continue running: shutting down a runtime drops its pending startup tasks too.
Dropping a task's `JoinHandle` alone detaches the task and does **not** cancel its
startup. Abort the task or retain and cancel the actual future when that is the
intended action.

Cancellation requests cleanup asynchronously; it is not a synchronous process
exit acknowledgement. An immediate explicit retry can encounter `ManagedStateInUse`
while cleanup completes. Do not remove the lease/state or assume that a free
lease alone proves all processes exited. The native tests first observe the
actual private core PID before cancellation, then independently enumerate that
exact executable until no process remains, separately check lease release and
authenticate an explicit retry using the original identity.

The directory, identity, private key/certificate, configuration and caller files
remain available after cancellation. A missing half of the key/certificate pair
or existing configuration without a complete identity is rejected without
silently generating a replacement identity or resetting configuration. Persisted
key, certificate and configuration resources must remain private regular files;
links/reparse resources, including dangling links and the persisted identity and
completion markers, are rejected before any metadata helper or identity generation.
A dangling link, including the official state lock, is never treated as an absent file. A missing configuration with
retained keys, or malformed configuration, is also rejected. Preserve the original files and repair or
restore them explicitly before retrying. The tests restore only their own
synthetic fixture's original files and verify identity and sample hashes.

## Unix caller lifetime

The default Unix ownership policy retains the private PTY master in the caller.
Ordinary owner drop requests exact termination; exiting the caller closes its
owned descriptors, including when the caller skips destructors or is killed.
The core receives its own default HUP disposition and unblocked signal mask in
the new child only. The caller's ignored/blocked HUP settings are preserved.

Dedicated test hosts invoke the public API, authenticate their real core and
then return, exit without destructors or undergo actual SIGKILL. A separate
test keeps an unrelated exec child alive after the caller dies: the core must
exit while that child is still independently observed, before the test stops
the unrelated process. Exact-program inventory confirms absence before any
fallback; identity/sample hashes and another isolated instance are checked,
then an explicit retry must authenticate the retained identity. The test host
is a test executable, not a production supervisor.

These cases cover ordinary exec inheritance on the tested Unix systems. Code
that deliberately retains or duplicates the private ownership descriptors
outside the normal exec boundary can retain the terminal connection. Intentional
persistence requires the explicit policy described below. Stopping an in-flight transfer
can interrupt work; use explicit normal shutdown when the caller can cooperate.

## Windows caller lifetime

The caller owns an unnamed, noninheritable Job handle. Windows places the
suspended core in that Job during creation. When the last Job handle closes,
the operating system terminates its remaining processes. Dedicated test hosts exercise
ordinary return, exit without destructors and actual forced termination inside
an existing caller Job. The observer retains that outer Job while confirming
the SDK's core has exited, so observer cleanup cannot supply the passing result.

An unrelated child launched after startup must remain alive while the core
exits. The test then stops and independently observes that child, checks the
outer Job is empty and retries the retained identity explicitly. These cases
cover the tested nested Job configuration on the recorded Windows runners;
arbitrary restrictive ancestor Jobs can reject assignment, which is a startup
error. They do not establish compatibility with every host Job policy. The
forced-exit case also records native window/console observations separately.

## Explicit persistence and reconnection

`ManagedLifetime::CallerOwned` remains the default. Select
`ManagedLifetime::Persistent` in the startup options when the core should remain
running after its owner or caller exits. The policy is chosen before startup;
there is no in-place conversion of an existing owner. Unix persistent cores have
their own session without the caller-owned controlling terminal. Windows retains
a private, noninheritable Job without last-handle-close termination. External
ancestor Jobs or other OS process-manager policies can still terminate a core;
the SDK does not promise independence from them. See the official
[Windows nested Job rules](https://learn.microsoft.com/en-us/windows/win32/procthread/nested-jobs).

```rust
use verysync_sidecar::{managed::ManagedLifetime, ManagedInstance, ManagedOptions, Result};

async fn explicitly_persistent(settings: ManagedOptions) -> Result<()> {
    let settings = settings.lifetime(ManagedLifetime::Persistent);
    let instance = ManagedInstance::start(settings.clone())
        .await
        .map_err(verysync_sidecar::Error::from)?;
    drop(instance); // The explicitly persistent core keeps running.
    let client = settings.connect_existing().await?;
    let _status = client.system_status().await?;
    client.admin().request_shutdown().await?; // Acknowledgement, not observed OS exit.
    Ok(())
}
```

Dropping a ready persistent owner retires shutdown admission, releases the
SDK state lease and detaches the process. On Unix a shared reaper tracks
detached children. Startup reserves one of 256 slots before launch.
The engine can still hold its own locks. Persistent mode discards core
stdout and stderr. Metadata-helper diagnostics remain bounded.

Failed/cancelled startup requests exact cleanup until authenticated readiness is
committed, including when a Tokio runtime drops the startup task. Abrupt caller
death after persistent core creation can leave the core running before the
startup handshake returns; the policy already permitted that process to outlive
the caller. Use the saved private state and explicit endpoint to reconnect.

`ManagedOptions::connect_existing` is a read-only operation. It requires completed,
protected SDK state, reads its identity/credential, checks the selected endpoint
against saved configuration and authenticates the expected device ID. It creates
no state or lease, changes no configuration and never executes or inspects the
selected program. It returns a borrowed `Client`, whose drop does not stop the
core. It does not adopt OS process ownership. A second owned startup against a
still-running state is rejected instead of creating another owner.

`client.admin().request_shutdown` sends one guarded normal shutdown request. Success
means the management response acknowledged it. `ManagedInstance::shutdown` also
observes its retained process tree and lease release; `force_stop` is an explicit
owned termination action. A borrowed Client cannot safely force a PID it does
not own. Saved identity/configuration and local samples remain after shutdown.

`client.admin().request_restart` is the distinct native `POST /rest/system/restart`
action. It checks identity, sends one request and validates the fixed engine's
`ok: restarting` acknowledgement. It does not wait, retry, launch a replacement
program or certify another management generation. A missing/malformed or
unrecognized success body is `MutationOutcomeUnknown`; reconcile explicitly.

An external native monitor may relaunch its program. The library deliberately
runs its owned inner program with monitoring owned by the caller's Rust handle;
the native restart request makes that inner program exit normally with code 3.
Observe that exact tree/lease exit, then explicitly use `ManagedInstance::restart`
when a new owned generation is wanted. For ordinary owned restarts, use that
method directly. The native test separately verifies the request receipt,
unforced exit code 3, subsequent explicit relaunch with the same device ID and a
changed start time, retained folder settings/data, and final normal zero-code exit.
A borrowed client cannot observe OS-tree exit by itself. For an externally
monitored instance, compare authenticated identity/start-time observations
separately; successful command acknowledgement alone is insufficient.

```rust,no_run
async fn request(client: &verysync_sidecar::Client) -> verysync_sidecar::Result<()> {
    client.admin().request_restart().await?;
    // Observe the caller's external monitor or owned lifecycle explicitly.
    Ok(())
}
```

The compiled `manage_owned` example accepts:

```text
manage_owned <owned|persistent|connect|shutdown|observe-shutdown> PROGRAM STATE <http|socket> ADDRESS
```

`owned` starts, queries and normally stops an owned instance with actual exit
observation. `persistent` starts and leaves it running. Run `connect` with the
same private state/address to authenticate it again, then `shutdown` to request
normal stop. The program argument remains the profile's startup selection in
all modes; read-only reconnection does not inspect or run it. Optionally set
`VERYSYNC_EXAMPLE_PROGRAM_SHA256` to require a trusted 64-character digest for
startup. Supply a private absolute socket path or an explicit available literal
loopback HTTP port. Nothing is discovered or downloaded implicitly.

The official core can issue maintenance/NAT HTTP requests even with discovery
and relays disabled. Runtime tests use a temporary nonforwarding loopback HTTP
proxy to reject those requests. Proxy observations do not establish an OS-wide
egress restriction, and the library does not install a global proxy or firewall.

## Explicit shutdown and termination

Use `shutdown(OperationOptions::new(total_timeout))` to request
normal shutdown and confirm the original owned process has stopped. The first
wait uses at most ten seconds or half of the total timeout. If that wait ends
without a confirmed exit, the remaining time can observe the same generation.
The report retains the original error, the HTTP status and response
completeness when available, and any later exit. Use `confirmed_exit()` to
inspect the actual exit code, process tree and release of private state.

Use `restart(None, options)` for the selected program or
`restart(Some(program), options)` to choose another trusted local executable.
The restart report keeps the original shutdown outcome and reports startup
separately. Startup checks the stopped generation and device under the state
lease. A startup refusal leaves the previous shutdown evidence available.
Cancellation or deadline expiry after an admitted exit but before startup
reports `PartiallyCompleted`, preserves `startup_error` and recommends
`ReadCurrentState` instead of `Done`.

When a shutdown call times out, use the remaining part of your application
deadline to observe the same owned process. Save its `control_generation()`
before calling `shutdown` once. If the result is uncertain and time remains,
pass that generation to `observe_control_exit`. Report the original error
together with the time and result of the later observation. A later confirmed
normal exit lets you continue. If the time runs out, check whether the
original instance is still running before requesting any action.

The `manage_owned observe-shutdown` example starts an explicitly persistent
instance and follows this sequence. The core retains that lifetime if the
example returns without confirming exit. Keep the private state and endpoint
for a later check. The observation sends no shutdown request.


`shutdown(options)` first rechecks the selected identity, sends one typed
normal-shutdown request, then waits for the exact process tree and state lease to
finish. A successful HTTP response is only acknowledgement. Inspect the confirmed
`ManagedExit` code/signal, `tree_stopped` and `forced`; an already observed exit is
returned without a second request.

```rust
use verysync_sidecar::{managed::ManagedShutdownReport, ManagedInstance};

async fn close_dedicated(instance: &mut ManagedInstance) -> verysync_sidecar::Result<ManagedShutdownReport> {
    instance
        .shutdown(verysync_sidecar::OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::from_secs(10)?,
        ))
        .await
}
```

Keep `original` and `later` together. Use `report.confirmed_exit()` to include
a later confirmed exit even if the original wait failed. If it returns `None`,
keep observing the same generation before touching its files.

The deadline covers the identity check, API request and exit wait together.
Authentication/business failures retain the normal typed errors; a possible
write without a conclusive response remains an unknown outcome. No request is
retried automatically. Timing out or cancelling the wait leaves the owner intact
and does not revoke a request the core may already have applied. Reconcile with
`wait_for_exit()` before choosing another explicit action.

`force_stop(total_timeout)` is a separate choice that signals the existing private
owner thread to terminate only its retained group/Job and confirm actual exit.
It bypasses management authentication, can interrupt work and cannot be undone
by cancelling the wait. It is never selected implicitly by `shutdown`. Invalid
zero deadlines are rejected before sending either action. Dropping the owner
still follows its documented cleanup policy. Borrowed `Client` objects gain no
implicit lifecycle responsibility from these methods.

On macOS, exit observation queries native private-group membership and process
state. Exited zombies are not treated as running members; an incomplete or denied
inspection remains a failure to confirm exit. The retained direct child is reaped.


## Restart the owned generation

An owned restart requires an unforced tree exit and state release. A shutdown
sent by this call must exit with code 0. If the owner already observed a native
restart or upgrade exit (3 or 4), it can relaunch without sending shutdown.
The state lease still protects generation, program digest and device identity
checks. These nonzero exits do not qualify for a clean backup or CLI upgrade.
A refused launch reports `GoalNotMet`. A failed startup after an admitted exit
reports `PartiallyCompleted` and preserves the startup error.

`restart(None, options)` normally shuts down the current generation and starts
with its retained local program, state, endpoint and startup settings. Its transition is present only after the new generation authenticates as the persisted identity and
accepts management queries. The total deadline covers both phases; the configured
startup timeout still bounds the new start. Restart rechecks the selected program
and any expected SHA-256 before execution.

```rust
use verysync_sidecar::ManagedInstance;

// Check report.transition before using the new client. If absent, inspect
// report.shutdown and report.startup_error before taking another action.
async fn restart_dedicated(
    instance: &mut ManagedInstance,
) -> verysync_sidecar::Result<verysync_sidecar::managed::ManagedRestartReport> {
    let timeout = verysync_sidecar::NonZeroTimeout::from_secs(30)?;
    instance.restart(None, verysync_sidecar::OperationOptions::new(timeout)).await
}
```

Successful restart replaces the owner's Client, PID, program information and exit
observation. Identity, API credential, private key/certificate, folders, unrelated
settings and local files are retained. Existing borrowed Client clones keep their
previous connection metadata; reconnect when a fresh snapshot matters.

If normal shutdown fails or times out, restart retains that owner and does not
start another process or select force. If the old generation stopped but the new
start fails, the object retains the old exit observation and options for an
explicit retry. Its `wait_for_exit()` then describes the **old generation**. The
failed startup requests its own exact cleanup; an immediate retry can find its
lease still busy while that cleanup completes. There is no automatic retry,
credential replacement, data reset or rollback. Zero total deadlines do nothing.

The owned restart manages the replacement process. On a borrowed instance,
`client.admin().request_restart()` sends `POST /rest/system/restart` and
leaves process supervision and readiness checks to the owner.

Native tests record startup/restart UI observations separately from authenticated
readiness: macOS queries the owned process group's CGWindow/AppKit registration;
Windows queries owned descendants' top-level windows and console association from
a separate probe process; Linux runs without DISPLAY/Wayland. Desktop runs compare
visible windows of named common browsers with their baseline, without collecting
window titles or contents. These observations are scoped to the runner's current
session, do not visually inspect every menu/tray icon, and do not establish a
minimum OS or every possible browser. Further host-exit and platform UI/lifetime
gates remain in the same full-delivery plan.


Windows console association is recorded separately from an **additional** console.
The official core can share its caller's existing console. Native mutual process
membership verifies that sharing; it is not classified as a new console/window.
The independent test probe calibrates absent and newly allocated console cases
inside its own temporary process, then frees its calibration console. Acceptance
rejects an additional/unverified owned console or a newly visible console window,
while preserving the raw association/member observations. It does not detach or
hide the caller's existing console.

`Error::ManagedStateInUse { lock, .. }` distinguishes `ManagedStateLock::LibraryLease`
from `ManagedStateLock::EngineLock`. These report which admission lock was busy,
without exposing private paths or authorizing deletion, takeover or termination.
The error does not imply that the native engine lock has a library owner.

## Explicit owned HTTPS and endpoint adoption

`ManagedBindTarget::LoopbackHttp` uses a `LoopbackEndpoint` with a literal loopback
IP, a nondefault port and no prefix. HTTPS requires the `tls` feature. Supply
client trust and an explicit proxy through `management_transport()`; normal
certificate and hostname verification stays enabled. The fixed native GUI TLS
flag is selected from the managed endpoint on each explicit startup.

Server certificate/key provisioning is separate. The native automatically
generated GUI certificate names its host and may not match a loopback-IP URL.
Prepare matching native certificate/key material with private permissions in
the controlled owned state while its core is stopped, and supply the appropriate
client trust. This API does not install certificates, change system trust or
silently bypass a mismatch. A default HTTP/Unix startup can establish owned
state before that explicit provisioning. The synchronization identity key pair
is separate from the GUI TLS pair.

`ManagedInstance::reconnect_management(ConnectOptions)` performs read-only
authentication and requires the original owned device identity and program
version. A conflicting expected ID, remote/prefixed endpoint or socket outside
the selected private state is rejected. The exact native process owner and
mutation lock shared with existing clients remain in place. Failure retains
the prior client and startup selections. An exited owner cannot adopt another
connection. This method does not update native GUI configuration, issue a
shutdown or transfer ownership to an arbitrary running process.

After successful explicit adoption, future owned starts retain the selected
local endpoint and management trust/proxy policy. Active connection limits
come from the supplied ConnectOptions; managed-start deadlines keep their
independent configuration. `connect_existing()` also checks the stored native
TLS selection and uses the selected transport. A plaintext selection does not
match persisted HTTPS state. Native normal start, stop, same-state restart and
read-only existing connection are tested separately from the earlier listener
write. The release checks describe the native platforms and exceptions.
