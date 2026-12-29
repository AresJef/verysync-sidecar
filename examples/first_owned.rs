//! Start a verified local program with private state and a loopback URL.
//! Read the exit report before reusing the directory. Success confirms normal
//! exit and state release and leaves the private state on disk.

use std::{path::PathBuf, process::ExitCode, time::Duration};
use verysync_sidecar::{
    LocalProgram, ManagedInstance, ManagedOptions, ManagementEndpoint, OperationOptions,
};

const USAGE: &str = "Usage: first_owned PROGRAM PRIVATE_STATE LOOPBACK_URL";

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    if let Err(error) = run().await {
        eprintln!("{error}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args_os().skip(1);
    let program = args.next().ok_or(USAGE)?;
    if program == "--help" && args.next().is_none() {
        println!("{USAGE}");
        return Ok(());
    }
    let state = PathBuf::from(args.next().ok_or(USAGE)?);
    let url = args.next().ok_or(USAGE)?;
    if args.next().is_some() {
        return Err(USAGE.into());
    }
    let endpoint = ManagementEndpoint::http(url.to_str().ok_or("Use a UTF-8 loopback URL.")?)?;
    let options = ManagedOptions::new(
        LocalProgram::new(verysync_sidecar::LocalAbsolutePath::parse(program)?),
        verysync_sidecar::LocalAbsolutePath::parse(state)?,
        verysync_sidecar::managed::ManagedBindTarget::LoopbackHttp {
            endpoint: verysync_sidecar::managed::LoopbackEndpoint::new(endpoint)?,
            local_api: verysync_sidecar::managed::HttpLocalApiPolicy::Preserve,
        },
    )?;
    let mut instance = ManagedInstance::start(options)
        .await
        .map_err(verysync_sidecar::Error::from)?;
    println!(
        "The owned VerySync instance is ready. Process ID: {}.",
        instance.process_id()
    );
    let report = instance
        .shutdown(OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(30))?,
        ))
        .await?;
    println!("{report}");
    let Some(exit) = report.confirmed_exit() else {
        return Err(
            "Check the original instance before starting another one on this state.".into(),
        );
    };
    if exit.forced || exit.code != Some(0) || !exit.tree_stopped || !exit.state_released {
        return Err("The instance did not confirm a normal exit and state release.".into());
    }
    println!("Normal exit and state release confirmed. The private state was kept.");
    Ok(())
}
