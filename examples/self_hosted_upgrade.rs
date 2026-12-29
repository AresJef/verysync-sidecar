//! Run without arguments for a synthetic plan that leaves files unchanged.
//! For an actual upgrade, supply a dedicated installation, trusted archive and
//! executable pins, a private backup outside state and a sentinel to check after
//! restart. Never point this example at a running service.
use sha2::{Digest, Sha256};
use std::{
    ffi::OsStr,
    fs::{File, Metadata, OpenOptions},
    io::Read,
    path::{Path, PathBuf},
    time::Duration,
};
use verysync_sidecar::{
    managed::LocalArchiveOptions,
    managed::StateBackupOptions,
    releases::{official_programs, PinnedProgramSpec},
    LocalProgram, ManagedInstance, ManagedOptions, ManagementEndpoint, OfficialProgram,
    OperationOptions, PinnedVersion, VersionPolicy,
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const USAGE: &str = "self_hosted_upgrade [--apply] TARGET VERSION BYTES ARCHIVE_SHA256 BINARY_SHA256 ARCHIVE NEXT CURRENT STATE BACKUP SENTINEL LOOPBACK_URL
Use absolute, link-free paths in an isolated test installation. NEXT must be new. No arguments prints a synthetic plan.
Only --apply prepares a binary or starts a process. Versions beyond v2.33.2 are unverified.";

fn text(value: &OsStr) -> Result<&str> {
    value
        .to_str()
        .ok_or_else(|| "Expected UTF-8 manifest text".into())
}

fn reject_link(metadata: &Metadata) -> Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err("Use private paths without reparse points.".into());
        }
    }
    if metadata.is_symlink() {
        return Err("Use private paths without symbolic links.".into());
    }
    Ok(())
}

// Keep these private directories under exclusive host control throughout the upgrade.
// Canonicalize the existing prefix even when planning with missing output paths.
fn checked_path(path: &Path) -> Result<PathBuf> {
    if !path.is_absolute()
        || path
            .components()
            .any(|part| part == std::path::Component::ParentDir)
    {
        return Err("Supply an absolute path without parent traversal.".into());
    }
    for prefix in path.ancestors().collect::<Vec<_>>().into_iter().rev() {
        if !prefix.is_absolute() {
            continue; // A Windows drive prefix alone is relative to the drive working directory.
        }
        match prefix.symlink_metadata() {
            Ok(metadata) => reject_link(&metadata)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let parent = prefix.parent().ok_or("Missing filesystem root")?;
                return Ok(parent.canonicalize()?.join(path.strip_prefix(parent)?));
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(path.canonicalize()?)
}

fn open_regular(path: &Path) -> Result<File> {
    checked_path(path)?;
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(target_os = "macos")]
        let no_follow = libc::O_NOFOLLOW_ANY;
        #[cfg(not(target_os = "macos"))]
        let no_follow = libc::O_NOFOLLOW;
        options.custom_flags(no_follow | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    reject_link(&metadata)?;
    if !metadata.is_file() {
        return Err("Supply an ordinary regular file.".into());
    }
    Ok(file)
}

fn read_sentinel(path: &Path) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    open_regular(path)?.take(4097).read_to_end(&mut bytes)?;
    if !(1..=4096).contains(&bytes.len()) {
        return Err("Supply a nonempty sentinel up to 4096 bytes.".into());
    }
    Ok(bytes)
}

async fn stop(owner: &mut ManagedInstance) -> Result<()> {
    let exit = owner
        .shutdown(OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(30))?,
        ))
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
    let version = PinnedVersion::new(text(version)?)?;
    let baseline = template.version().as_str();
    let name = template.archive_filename();
    if name.matches(baseline).count() != 1 {
        return Err("Expected one catalog version in the archive filename.".into());
    }
    // The manifest constructor checks the filename and format-specific suffix.
    let filename = name.replace(baseline, version.as_str());
    let asset = OfficialProgram::from_pinned_manifest(
        PinnedProgramSpec::new(
            version.clone(),
            template.target(),
            verysync_sidecar::releases::DownloadSourceUrl::parse(&format!(
                "https://mirror.invalid/{filename}"
            ))?,
            text(size)?.parse()?,
            text(archive_hash)?.into(),
            template.archive_format(),
            template.executable_name().into(),
        )
        .with_binary_sha256(text(binary_hash)?.into()),
    )?;
    let digest = asset.binary_sha256().ok_or("Missing executable pin")?;
    let download = LocalArchiveOptions::new(
        asset,
        verysync_sidecar::LocalAbsolutePath::parse(archive)?,
        verysync_sidecar::LocalAbsolutePath::parse(next)?,
    )?;
    let backup = StateBackupOptions::new(verysync_sidecar::LocalAbsolutePath::parse(backup)?)?;
    let sentinel = PathBuf::from(sentinel);
    let next = Path::new(next);
    let current = Path::new(current);
    let destination = checked_path(next)?;
    let source = checked_path(current)?;
    if current.starts_with(next)
        || next.starts_with(current)
        || !sentinel.is_absolute()
        || source.starts_with(&destination)
        || destination.starts_with(&source)
        || next.try_exists()?
    {
        return Err("Use an absolute sentinel path and a separate new executable.".into());
    }
    let mut program = LocalProgram::new(verysync_sidecar::LocalAbsolutePath::parse(current)?);
    if apply {
        let mut hasher = Sha256::new();
        const MAX_PROGRAM_BYTES: u64 = 256 * 1024 * 1024;
        let mut file = open_regular(current)?.take(MAX_PROGRAM_BYTES + 1);
        if std::io::copy(&mut file, &mut hasher)? > MAX_PROGRAM_BYTES {
            return Err("The current executable exceeds the 256 MiB upgrade limit.".into());
        }
        program = program.expected_sha256(hasher.finalize().into());
    }
    let settings = ManagedOptions::new(
        program,
        verysync_sidecar::LocalAbsolutePath::parse(state)?,
        verysync_sidecar::managed::ManagedBindTarget::LoopbackHttp {
            endpoint: verysync_sidecar::managed::LoopbackEndpoint::new(ManagementEndpoint::http(
                text(endpoint)?,
            )?)?,
            local_api: verysync_sidecar::managed::HttpLocalApiPolicy::Preserve,
        },
    )?
    .version_policy(VersionPolicy::AllowUnverified);
    println!("Plan for {target} {}. Verify local archive and executable pins, stop the owned process normally, back up state, restart and check identity and sentinel.",version.as_str());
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
            OperationOptions::new(verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(
                60,
            ))?),
        )
        .await?;
    if let Some(error) = report.startup_error {
        return Err(error.into());
    }
    let transition = report
        .transition
        .ok_or("New generation readiness is unconfirmed")?;
    let after = read_sentinel(&sentinel);
    let verified = transition.current_program.version == version.as_str()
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
