//! Hold the exact synthetic engine while a separate application borrows it.

use std::{fs, path::PathBuf};
use verysync_sidecar::{
    managed::{HttpLocalApiPolicy, LoopbackEndpoint, ManagedBindTarget},
    LocalAbsolutePath, LocalProgram, ManagedInstance, ManagedOptions, ManagementEndpoint,
    NonZeroTimeout,
};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args_os().skip(1);
    let program = args.next().ok_or("missing private program")?;
    let state = PathBuf::from(args.next().ok_or("missing private state")?);
    let url = args.next().ok_or("missing private listener")?;
    let ready = PathBuf::from(args.next().ok_or("missing private rendezvous file")?);
    let options = ManagedOptions::new(
        LocalProgram::new(verysync_sidecar::LocalAbsolutePath::parse(program)?),
        LocalAbsolutePath::parse(&state)?,
        ManagedBindTarget::LoopbackHttp {
            endpoint: LoopbackEndpoint::new(ManagementEndpoint::http(
                url.to_str().ok_or("invalid loopback URL")?,
            )?)?,
            local_api: HttpLocalApiPolicy::Preserve,
        },
    )?;
    let mut core = ManagedInstance::start(options).await?;
    let owned: Result<(), Box<dyn std::error::Error>> = async {
        use std::io::Read;
        let mut bytes = Vec::new();
        fs::File::open(state.join("setting.dat"))?
            .take(1_048_577)
            .read_to_end(&mut bytes)?;
        if bytes.len() > 1_048_576 {
            return Err("fixture configuration exceeds observation bound".into());
        }
        let settings = rmpv::decode::read_value(&mut bytes.as_slice())?;
        let key = settings["4"]["6"].as_str().ok_or("fixture key missing")?;
        let pending = ready.with_extension("pending");
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        serde_json::to_writer(
            options.open(&pending)?,
            &serde_json::json!({
                "pid": core.process_id(),
                "device_id": core.client().instance().device_id.as_str(),
                "version": core.client().instance().version.version,
                "key": key,
            }),
        )?;
        fs::rename(pending, &ready)?;
        tokio::task::spawn_blocking(|| std::io::stdin().read_line(&mut String::new())).await??;
        Ok(())
    }
    .await;
    let report = core
        .shutdown(verysync_sidecar::OperationOptions::new(
            NonZeroTimeout::from_secs(20)?,
        ))
        .await?;
    let exit = match report.confirmed_exit() {
        Some(exit) => exit.clone(),
        None => report.original?,
    };
    if exit.forced || exit.code != Some(0) || !exit.tree_stopped || !exit.state_released {
        return Err("The synthetic engine did not confirm a normal exit.".into());
    }
    println!("The exact fixture engine exited normally and released its state.");
    owned
}
