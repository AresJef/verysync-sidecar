//! Own one private engine and allow one verified restart before shutdown.
use std::io::{self, BufRead, Read, Write};
use std::process::ExitCode;
use std::time::Duration;
use tokio::sync::oneshot;
use verysync_sidecar::{
    managed::ManagedExit, DeviceId, Error, LocalProgram, ManagedInstance, ManagedOptions,
    ManagementEndpoint, OperationOptions,
};

type HostResult<T = ()> = Result<T, &'static str>;
const UNEXPECTED: &str = "Unexpected engine exit.";
const STOP_FAILED: &str = "Shutdown could not be confirmed.";
const MISMATCH: &str = "Device mismatch.";
const INPUT_FAILED: &str = "Stop input failed.";

fn status(line: &'static str) -> HostResult {
    let mut output = io::stdout().lock();
    writeln!(output, "{line}")
        .and_then(|()| output.flush())
        .map_err(|_| "Output failed.")
}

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
    let address = address.to_str()?;
    let (scheme, authority) = address.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("http") {
        return None;
    }
    // Require a literal IP and port before URL parsing can normalize the input.
    let socket = authority
        .strip_suffix('/')
        .unwrap_or(authority)
        .parse::<std::net::SocketAddr>()
        .ok()?;
    if !socket.ip().is_loopback() {
        return None;
    }
    let endpoint = ManagementEndpoint::http(address).ok()?;
    let program = LocalProgram::new(program).ok()?.expected_sha256(digest);
    // Defaults require the validated engine version and caller ownership.
    ManagedOptions::new(program, state, endpoint).ok()
}

fn read_stop() -> io::Result<()> {
    let mut input = io::stdin().lock();
    let mut line = String::new();
    loop {
        line.clear();
        let count = input.by_ref().take(4097).read_line(&mut line)?;
        if count > 4096 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        if count == 0 || line.trim() == "stop" {
            return Ok(());
        }
    }
}

fn clean_exit(exit: &ManagedExit, code: i32) -> bool {
    exit.code == Some(code) && !exit.forced && exit.tree_stopped && exit.state_released
}

// Local failures do not authorize an HTTP shutdown. Terminate only this
// caller-owned generation and keep cleanup uncertainty separate from the cause.
async fn abort_owned(instance: &mut ManagedInstance, cause: &'static str) -> HostResult {
    let cleanup = instance.force_stop(Duration::from_secs(15)).await;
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
    let mut instance =
        ManagedInstance::start(options)
            .await
            .map_err(|failure| match failure.cause() {
                Error::ProgramRejected {
                    reason: "executable SHA-256 differs",
                } => "Program digest mismatch.",
                Error::IdentityMismatch { .. } => MISMATCH,
                Error::ManagedStateInUse { .. } => "State busy.",
                _ => "Engine startup failed.",
            })?;
    let identity = instance.client().instance().device_id.clone();
    let (sender, mut stop) = oneshot::channel();
    // A blocked stdin reader must never hold the engine or delay runtime exit.
    if std::thread::Builder::new()
        .spawn(move || {
            let _ = sender.send(read_stop());
        })
        .is_err()
    {
        return abort_owned(&mut instance, INPUT_FAILED).await;
    }

    let mut restarted = false;
    let mut stop_requested = false;
    loop {
        if let Err(error) = ready(&instance, &identity, restarted).await {
            return abort_owned(&mut instance, error).await;
        }
        // A stop consumed before dispatch still applies to the next generation.
        let observed = if stop_requested {
            None
        } else {
            tokio::select! {
                biased;
                exit = instance.wait_for_exit() => Some(exit.map_err(|_| UNEXPECTED)?),
                request = &mut stop => {
                    if !matches!(request, Ok(Ok(()))) {
                        return abort_owned(&mut instance, INPUT_FAILED).await;
                    }
                    stop_requested = true;
                    None
                }
            }
        };
        let exit = if let Some(exit) = observed {
            exit
        } else {
            let report = instance
                .shutdown(OperationOptions::new(Duration::from_secs(15)))
                .await
                .map_err(|_| STOP_FAILED)?;
            let exit = report.confirmed_exit().ok_or(STOP_FAILED)?;
            if clean_exit(exit, 0) {
                return status("Stopped.");
            }
            // Never recover or replay a dispatched write. Before dispatch,
            // classify the confirmed exit exactly as for wait_for_exit.
            if report.request.dispatched {
                return Err(STOP_FAILED);
            }
            exit.clone()
        };
        if restarted || !clean_exit(&exit, 3) {
            return Err(UNEXPECTED);
        }
        restarted = true;
        let options = OperationOptions::new(Duration::from_secs(30));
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
