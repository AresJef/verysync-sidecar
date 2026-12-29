//! Prepare a pinned test executable without launching it.
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    env,
    fs::{File, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
};
use verysync_sidecar::{
    operation::{ArtifactKind, ErrorStage},
    releases::{official_programs, PinnedProgramSpec},
    DownloadOptions, Error, OfficialProgram,
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Deserialize)]
struct UpgradeCatalog {
    version: String,
    packages: Vec<Upgrade>,
}

#[derive(Deserialize)]
struct Upgrade {
    id: String,
    alpha_target: bool,
    url: String,
    bytes: u64,
    sha256: String,
    executable_name: String,
}

fn select(id: &str, older: bool) -> Result<OfficialProgram> {
    let current = official_programs()?
        .into_iter()
        .find(|p| p.target().id() == id)
        .ok_or("unknown official package")?;
    if !older {
        return Ok(current);
    }
    let catalog: UpgradeCatalog = serde_json::from_str(include_str!(
        "../../releases/verysync-upgrade-test-source-v2.33.1.json"
    ))?;
    if catalog.version != "v2.33.1" {
        return Err("unexpected upgrade source version".into());
    }
    let old = catalog
        .packages
        .into_iter()
        .find(|p| p.id == id && p.alpha_target)
        .ok_or("unknown upgrade source package")?;
    Ok(OfficialProgram::from_pinned_manifest(
        PinnedProgramSpec::new(
            verysync_sidecar::releases::PinnedVersion::new(&catalog.version)?,
            current.target(),
            verysync_sidecar::releases::DownloadSourceUrl::parse(&old.url)?,
            old.bytes,
            old.sha256,
            current.archive_format(),
            old.executable_name,
        ),
    )?)
}

fn hex(bytes: [u8; 32]) -> String {
    format!("{:x}", sha2::digest::Output::<Sha256>::from(bytes))
}

fn text(path: &Path) -> Result<&str> {
    Ok(path
        .to_str()
        .filter(|s| !s.contains(['\r', '\n']))
        .ok_or("invalid environment path")?)
}

async fn prepare(
    asset: OfficialProgram,
    directory: &Path,
    archive: Option<PathBuf>,
    github: Option<PathBuf>,
) -> Result<String> {
    let binary = directory.join(asset.executable_name());
    let retained = directory.join(asset.archive_filename());
    let binary = text(&binary)?;
    let retained = text(&retained)?;
    let directory_path = verysync_sidecar::LocalAbsolutePath::parse(directory)?;
    let prepared = match archive {
        Some(source) => {
            verysync_sidecar::managed::LocalArchiveOptions::new(
                asset,
                verysync_sidecar::LocalAbsolutePath::new(std::path::absolute(source)?)?,
                directory_path.clone(),
            )?
            .retain_archive_in(directory_path)?
            .prepare()
            .await
        }
        None => {
            DownloadOptions::new(asset, directory_path.clone())?
                .retain_archive_in(directory_path)?
                .prepare()
                .await
        }
    }
    .inspect_err(|error| {
        if matches!(
            error,
            Error::InvalidArtifact {
                kind: ArtifactKind::Archive,
                ..
            }
        ) && error.stage() == ErrorStage::Verify
        {
            eprintln!("ARCHIVE_VERIFICATION_FAILED");
        } else if let Error::LocalIo {
            operation, source, ..
        } = error
        {
            eprintln!(
                "Engine preparation failed during {operation} (kind {:?}, OS code {:?}).",
                source.kind(),
                source.raw_os_error()
            );
        }
    })?;
    let asset = prepared.asset();
    let mut digest = Sha256::new();
    io::copy(&mut File::open(binary)?, &mut digest)?;
    if <[u8; 32]>::from(digest.finalize()) != prepared.executable_sha256() {
        return Err("executable changed after extraction".into());
    }
    let hash = hex(prepared.executable_sha256());
    let archive_hash = hex(asset.archive_sha256());
    if asset.version().as_str() == "v2.33.2" {
        let pins: serde_json::Value = serde_json::from_str(include_str!(
            "../../releases/verysync-v2.33.2-standard-binaries.json"
        ))?;
        let packages = pins["packages"]
            .as_array()
            .ok_or("missing executable pins")?;
        if let Some(pin) = packages
            .iter()
            .find(|p| p["archive_sha256"] == archive_hash)
        {
            if pin["binary_sha256"] != hash {
                return Err("executable differs from the independent catalog pin".into());
            }
        }
    }
    let receipt = json!({
        "package": asset.target().id(), "version": asset.version().as_str(),
        "url": asset.download_url().as_str(), "archive_sha256": archive_hash,
        "binary": binary, "binary_sha256": hash
    })
    .to_string();
    writeln!(
        File::create_new(directory.join("receipt.json"))?,
        "{receipt}"
    )?;
    if let Some(path) = github {
        let lines = if asset.version().as_str() == "v2.33.1" {
            format!("VERYSYNC_TEST_UPGRADE_SOURCE_BINARY={binary}\nVERYSYNC_TEST_UPGRADE_SOURCE_SHA256={hash}\n")
        } else {
            format!("VERYSYNC_TEST_BINARY={binary}\nVERYSYNC_TEST_BINARY_SHA256={hash}\nVERYSYNC_TEST_ARCHIVE={retained}\n")
        };
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)?
            .write_all(lines.as_bytes())?;
    }
    Ok(receipt)
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let mut args = env::args_os().skip(1);
    let (mut package, mut parent, mut archive, mut github) = (None, None, None, None);
    let mut older = false;
    while let Some(flag) = args.next() {
        match flag.to_str() {
            Some("--help") => {
                println!("prepare_engine --package ID --parent DIR [--upgrade-source] [--archive PATH] [--github-env PATH]");
                return Ok(());
            }
            Some("--upgrade-source") if !older => older = true,
            Some("--package") if package.is_none() => {
                package = Some(
                    args.next()
                        .ok_or("missing package")?
                        .into_string()
                        .map_err(|_| "invalid package")?,
                )
            }
            Some("--parent") if parent.is_none() => {
                parent = Some(PathBuf::from(args.next().ok_or("missing parent")?))
            }
            Some("--archive") if archive.is_none() => {
                archive = Some(PathBuf::from(args.next().ok_or("missing archive")?))
            }
            Some("--github-env") if github.is_none() => {
                github = Some(PathBuf::from(
                    args.next().ok_or("missing environment file")?,
                ))
            }
            _ => return Err("unknown or duplicate flag".into()),
        }
    }
    let asset = select(&package.ok_or("--package is required")?, older)?;
    let parent = parent.ok_or("--parent is required")?;
    #[cfg(windows)]
    let parent = dunce::canonicalize(parent)?;
    #[cfg(not(windows))]
    let parent = parent.canonicalize()?;
    let mut builder = tempfile::Builder::new();
    builder.prefix("verysync-test-engine-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(std::fs::Permissions::from_mode(0o700));
    }
    let root = builder.tempdir_in(parent)?;
    let receipt = prepare(asset, &root.path().join("program"), archive, github).await?;
    writeln!(io::stdout().lock(), "{receipt}")?;
    let _ = root.keep();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use verysync_sidecar::{
        managed::LocalArchiveOptions,
        releases::{ArchiveFormat, DownloadSourceUrl},
        LocalAbsolutePath,
    };

    #[test]
    fn both_catalogs_are_selectable() -> Result<()> {
        let programs = official_programs()?;
        assert_eq!(programs.len(), 21);
        let mut older = 0;
        for program in programs {
            let id = program.target().id();
            assert_eq!(
                select(&id, false)?.archive_filename(),
                program.archive_filename()
            );
            if let Ok(previous) = select(&id, true) {
                assert_eq!(previous.version().as_str(), "v2.33.1");
                older += 1;
            }
        }
        assert_eq!(older, 6);
        Ok(())
    }

    #[tokio::test]
    async fn offline_receipts_and_no_clobber() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let root = temporary.path().canonicalize()?;
        let input = root.join("source");
        let mut binary = [0; 64];
        binary[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        binary[16] = 2;
        binary[18] = 62;
        let mut zip = rawzip::ZipArchiveWriter::new(File::create(&input)?);
        {
            let (mut entry, config) = zip
                .new_file("root/verysync")
                .unix_permissions(0o100700)
                .start()?;
            let mut content = config.wrap(&mut entry);
            content.write_all(&binary)?;
            let (_, descriptor) = content.finish()?;
            entry.finish(descriptor)?;
        }
        zip.finish()?;
        let bytes = std::fs::read(&input)?;
        let hash = format!("{:x}", Sha256::digest(binary));
        for older in [false, true] {
            let official = select("linux-amd64-standard", older)?;
            let version = official.version().as_str();
            let asset = OfficialProgram::from_pinned_manifest(
                PinnedProgramSpec::new(
                    official.version().clone(),
                    official.target(),
                    DownloadSourceUrl::parse("https://example.invalid/root.zip")?,
                    bytes.len() as u64,
                    format!("{:x}", Sha256::digest(&bytes)),
                    ArchiveFormat::Zip,
                    "verysync".into(),
                )
                .with_binary_sha256(hash.clone()),
            )?;
            let directory = root.join(version);
            let mut corrupt = bytes.clone();
            corrupt[0] ^= 1;
            std::fs::write(&input, corrupt)?;
            let err = prepare(asset.clone(), &directory, Some(input.clone()), None)
                .await
                .expect_err("same-length corrupt archive must fail verification")
                .downcast::<Error>()?;
            assert!(matches!(
                *err,
                Error::InvalidArtifact {
                    kind: ArtifactKind::Archive,
                    ..
                }
            ));
            assert_eq!(err.stage(), ErrorStage::Verify);
            std::fs::write(&input, &bytes)?;
            let github = root.join(format!("{version}.txt"));
            let receipt = prepare(
                asset.clone(),
                &directory,
                Some(input.clone()),
                Some(github.clone()),
            )
            .await?;
            let row: serde_json::Value = serde_json::from_str(&receipt)?;
            assert_eq!(row["version"], version);
            assert_eq!(row["binary_sha256"], hash);
            let retained = directory.join("root.zip");
            assert_eq!(std::fs::read(&retained)?, bytes);
            assert!(!directory.join("archive.part").exists());
            let path = directory.join("verysync");
            let expected = if older {
                format!("VERYSYNC_TEST_UPGRADE_SOURCE_BINARY={}\nVERYSYNC_TEST_UPGRADE_SOURCE_SHA256={hash}\n",path.display())
            } else {
                format!("VERYSYNC_TEST_BINARY={}\nVERYSYNC_TEST_BINARY_SHA256={hash}\nVERYSYNC_TEST_ARCHIVE={}\n",path.display(),retained.display())
            };
            assert_eq!(std::fs::read_to_string(github)?, expected);
            std::fs::write(&retained, b"existing")?;
            assert!(LocalArchiveOptions::new(
                asset,
                LocalAbsolutePath::parse(&input)?,
                LocalAbsolutePath::new(directory.join("next"))?,
            )?
            .retain_archive_in(LocalAbsolutePath::parse(&directory)?)?
            .prepare()
            .await
            .is_err());
            assert_eq!(std::fs::read(retained)?, b"existing");
        }
        Ok(())
    }
}
