//! Supervise one private engine with a pinned executable and loopback URL.
//! Wait for `Ready.` before sending `stop` or closing stdin. The service allows
//! one verified restart. Check for `Stopped.` before reusing the private state.
#[path = "common/host_connection.rs"]
pub mod host_connection;

use host_connection::{loopback_endpoint, status, stop_listener, HostResult, INPUT_FAILED};
use std::process::ExitCode;
use std::time::Duration;

use verysync_sidecar::{
    managed::{ManagedExit, ManagedStateLock},
    operation::OperationDispatch,
    DeviceId, Error, LocalProgram, ManagedInstance, ManagedOptions, OperationOptions,
};

const UNEXPECTED: &str = "Unexpected engine exit.";
const STOP_FAILED: &str = "Shutdown could not be confirmed.";
const MISMATCH: &str = "Device mismatch.";
const ENGINE_LOCK: &str = "Engine lock held.";
const DISPATCHED: &str = "Engine startup failed after dispatch.";
const UNCERTAIN: &str = "Engine startup dispatch uncertain.";

fn options(args: &[std::ffi::OsString]) -> Option<ManagedOptions> {
    let [program, hash, state, address] = args else {
        return None;
    };
    let hash = hash.to_str()?;
    if hash.len() != 64 || !hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let mut digest = [0; 32];
    for (index, byte) in digest.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hash[index * 2..index * 2 + 2], 16).ok()?;
    }
    let endpoint = loopback_endpoint(address.to_str()?)?;
    let program = LocalProgram::new(verysync_sidecar::LocalAbsolutePath::parse(program).ok()?)
        .expected_sha256(digest);
    // Defaults require the validated engine version and caller ownership.
    ManagedOptions::new(
        program,
        verysync_sidecar::LocalAbsolutePath::parse(state).ok()?,
        verysync_sidecar::managed::ManagedBindTarget::LoopbackHttp {
            endpoint: verysync_sidecar::managed::LoopbackEndpoint::new(endpoint).ok()?,
            local_api: verysync_sidecar::managed::HttpLocalApiPolicy::Preserve,
        },
    )
    .ok()
}

fn clean_exit(exit: &ManagedExit, code: i32) -> bool {
    exit.code == Some(code) && !exit.forced && exit.tree_stopped && exit.state_released
}

// Local failures do not authorize an HTTP shutdown. Terminate only this
// caller-owned generation and keep cleanup uncertainty separate from the cause.
async fn abort_owned(instance: &mut ManagedInstance, cause: &'static str) -> HostResult {
    let cleanup = instance
        .force_stop(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(15))
                .map_err(|_| STOP_FAILED)?,
        )
        .await;
    if !cleanup.is_ok_and(|exit| exit.tree_stopped && exit.state_released) {
        eprintln!("Owned process cleanup could not be confirmed.");
    }
    Err(cause)
}

async fn ready(instance: &ManagedInstance, expected: &DeviceId, restarted: bool) -> HostResult {
    let status_read = instance
        .client()
        .system_status()
        .await
        .map_err(|error| match error {
            Error::IdentityMismatch { .. } => MISMATCH,
            _ if restarted => UNEXPECTED,
            _ => "Readiness check failed.",
        })?;
    if &status_read.device_id != expected {
        return Err(MISMATCH);
    }
    status(if restarted { "Restarted." } else { "Ready." })
}

async fn serve(options: ManagedOptions) -> HostResult {
    let mut instance = ManagedInstance::start(options).await.map_err(|failure| {
        match (failure.dispatch(), failure.cause()) {
            (
                OperationDispatch::NotDispatched,
                Error::InvalidArtifact {
                    reason: "executable SHA-256 differs",
                    source: None,
                    kind: verysync_sidecar::operation::ArtifactKind::Executable,
                    ..
                },
            ) => "Program digest mismatch.",
            (OperationDispatch::NotDispatched, Error::IdentityMismatch { .. }) => MISMATCH,
            (
                OperationDispatch::NotDispatched,
                Error::ManagedStateInUse {
                    lock: ManagedStateLock::LibraryLease,
                    ..
                },
            ) => "State busy.",
            (
                OperationDispatch::NotDispatched,
                Error::ManagedStateInUse {
                    lock: ManagedStateLock::EngineLock,
                    ..
                },
            ) => ENGINE_LOCK,
            (OperationDispatch::NotDispatched, _) => "Engine startup failed.",
            (OperationDispatch::Dispatched, _) => DISPATCHED,
            (OperationDispatch::PossiblyDispatched, _) => UNCERTAIN,
            _ => UNCERTAIN,
        }
    })?;
    let identity = instance.client().instance().device_id.clone();
    let Ok(mut stop) = stop_listener() else {
        return abort_owned(&mut instance, INPUT_FAILED).await;
    };

    let mut restarted = false;
    loop {
        if let Err(error) = ready(&instance, &identity, restarted).await {
            return abort_owned(&mut instance, error).await;
        }
        let exit = tokio::select! {
            biased;
            request = &mut stop => {
                if !matches!(request, Ok(Ok(()))) {
                    return abort_owned(&mut instance, INPUT_FAILED).await;
                }
                let report = instance
                    .shutdown(OperationOptions::new(verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(15)).map_err(|_| STOP_FAILED)?))
                    .await
                    .map_err(|_| STOP_FAILED)?;
                let exit = report.confirmed_exit().ok_or(STOP_FAILED)?;
                if clean_exit(exit, 0) {
                    return status("Stopped.");
                }
                return Err(if report.request.dispatched { STOP_FAILED } else { UNEXPECTED });
            }
            exit = instance.wait_for_exit() => exit.map_err(|_| UNEXPECTED)?,
        };
        if restarted || !clean_exit(&exit, 3) {
            return Err(UNEXPECTED);
        }
        restarted = true;
        let options = OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(30))
                .map_err(|_| STOP_FAILED)?,
        );
        let report = instance
            .restart(None, options)
            .await
            .map_err(|_| UNEXPECTED)?;
        if matches!(report.startup_error, Some(Error::IdentityMismatch { .. })) {
            return Err(MISMATCH);
        }
        if report.transition.is_none() {
            return Err(UNEXPECTED);
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let result = if args.len() == 1 && args[0] == "--help" {
        status("Usage: owned_service <PROGRAM> <PROGRAM_SHA256> <PRIVATE_STATE> <LOOPBACK_URL>\nSend stop or close stdin to shut down.")
    } else if let Some(options) = options(&args) {
        serve(options).await
    } else {
        eprintln!("Invalid input.");
        return ExitCode::from(2);
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}
