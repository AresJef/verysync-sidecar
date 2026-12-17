//! Upgrade an isolated, host-owned installation from a trusted local archive.
//! Supply a dedicated loopback port, private state and a small host sentinel.
//! Keep the backup outside the state tree. Never reuse a running service.
use std::{
    ffi::OsStr,
    io::Read,
    path::{Path, PathBuf},
    time::Duration,
};
use verysync_sidecar::{
    managed::StateBackupOptions,
    releases::{official_programs, PinnedProgramSpec},
    DownloadOptions, LocalProgram, ManagedInstance, ManagedOptions, ManagementEndpoint,
    OfficialProgram, OperationOptions, VersionPolicy,
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const USAGE: &str = "self_hosted_upgrade [--apply] TARGET VERSION BYTES ARCHIVE_SHA256 BINARY_SHA256 ARCHIVE NEXT CURRENT STATE BACKUP SENTINEL LOOPBACK_URL
Use absolute paths and an isolated test installation. No arguments prints a synthetic plan.
Only --apply prepares a binary or starts a process. Versions beyond v2.33.2 are unverified.";

fn text(value: &OsStr) -> Result<&str> {
    value
        .to_str()
        .ok_or_else(|| "Expected UTF-8 manifest text".into())
}

fn read_sentinel(path: &Path) -> Result<Vec<u8>> {
    if !path.symlink_metadata()?.is_file() {
        return Err("Use a regular sentinel in a trusted private directory.".into());
    }
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(4097)
        .read_to_end(&mut bytes)?;
    if !(1..=4096).contains(&bytes.len()) {
        return Err("Supply a nonempty sentinel up to 4096 bytes.".into());
    }
    Ok(bytes)
}

async fn stop(owner: &mut ManagedInstance) -> Result<()> {
    let exit = owner
        .shutdown(OperationOptions::new(Duration::from_secs(30)))
        .await?
        .original?;
    if exit.code != Some(0) || exit.forced || !exit.tree_stopped || !exit.state_released {
        return Err("Normal shutdown was not established. Inspect the owned generation.".into());
    }
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let mut args: Vec<_> = std::env::args_os().skip(1).collect();
    if args == ["--help"] {
        println!("{USAGE}");
        return Ok(());
    }
    let apply = args.first().is_some_and(|arg| arg == "--apply");
    if apply {
        args.remove(0);
    } else if args.is_empty() {
        let root = std::env::current_dir()?.join("synthetic");
        args = vec![
            "linux-amd64-standard".into(),
            "v2.33.2".into(),
            "4096".into(),
            "a".repeat(64).into(),
            "b".repeat(64).into(),
        ];
        args.extend(
            [
                "archive.tar.gz",
                "next",
                "current",
                "state",
                "backup",
                "sentinel",
            ]
            .map(|name| root.join(name).into_os_string()),
        );
        args.push("http://127.0.0.1:36129/".into());
    }
    let [target, version, size, archive_hash, binary_hash, archive, next, current, state, backup, sentinel, endpoint] =
        args.as_slice()
    else {
        return Err(USAGE.into());
    };
    let target = text(target)?;
    let template = official_programs()?
        .into_iter()
        .find(|item| item.target().id() == target)
        .ok_or("Unknown catalog target")?;
    let asset = OfficialProgram::from_pinned_manifest(PinnedProgramSpec {
        version: text(version)?.into(),
        target: template.target(),
        url: format!("https://mirror.invalid/{}", template.archive_filename()).parse()?,
        archive_bytes: text(size)?.parse()?,
        archive_sha256: text(archive_hash)?.into(),
        binary_sha256: Some(text(binary_hash)?.into()),
        format: template.archive_format(),
        executable_name: template.executable_name().into(),
    })?;
    let digest = asset.binary_sha256().ok_or("Missing executable pin")?;
    let download = DownloadOptions::from_local_archive(asset, archive, next)?;
    let backup = StateBackupOptions::new(backup)?;
    let sentinel = PathBuf::from(sentinel);
    if !sentinel.is_absolute() || next == current {
        return Err("Use an absolute sentinel path and a separate new executable.".into());
    }
    let settings = ManagedOptions::new(
        LocalProgram::new(current)?,
        state,
        ManagementEndpoint::http(text(endpoint)?)?,
    )?
    .version_policy(VersionPolicy::AllowUnverified);
    println!("Plan for {target} {}. Verify local archive and executable pins, stop the owned process normally, back up state, restart and check identity and sentinel.",text(version)?);
    if !apply {
        println!("Dry run complete. No files changed and no engine contacted.");
        return Ok(());
    }
    let before = read_sentinel(&sentinel)?;
    let prepared = download.prepare().await?;
    if prepared.executable_sha256() != digest {
        return Err("Prepared executable differs from its pin.".into());
    }
    let mut owner = ManagedInstance::start(settings).await?;
    let device = owner.client().instance().device_id.clone();
    stop(&mut owner).await?;
    let snapshot = owner.backup_state(backup).await?;
    if snapshot.info().device_id != device {
        return Err("Backup identity changed. Inspect the stopped state.".into());
    }
    let report = owner
        .restart(
            Some(prepared.program().clone()),
            OperationOptions::new(Duration::from_secs(60)),
        )
        .await?;
    if let Some(error) = report.startup_error {
        return Err(error.into());
    }
    let transition = report
        .transition
        .ok_or("New generation readiness is unconfirmed")?;
    let after = read_sentinel(&sentinel);
    let verified = transition.current_program.version == text(version)?
        && transition.current_program.sha256 == digest
        && owner.client().instance().device_id == device;
    stop(&mut owner).await?;
    if !verified || after? != before {
        return Err("Upgrade verification failed. Retain the backup for inspection.".into());
    }
    println!(
        "Verified the new program, device identity and sentinel. The test instance is stopped."
    );
    Ok(())
}
