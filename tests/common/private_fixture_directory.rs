//! Permissions for empty, case-owned integration fixture directories.

use std::fs;
use std::path::Path;
use std::process::Command;

#[cfg(windows)]
use std::{path::PathBuf, process::Stdio};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

#[allow(dead_code)] // Only the engine fixture exercises this helper on Unix.
pub(crate) fn command(program: &Path) -> Command {
    let command = Command::new(program);
    #[cfg(windows)]
    let command = {
        use std::os::windows::process::CommandExt;
        let mut command = command;
        command.creation_flags(0x0800_0000); // CREATE_NO_WINDOW for test helpers.
        command
    };
    command
}

pub(crate) fn protect_directory(path: &Path) -> TestResult {
    let metadata = fs::symlink_metadata(path)?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err("fixture directory is a Windows reparse point".into());
        }
    }
    if !metadata.is_dir() || fs::read_dir(path)?.next().is_some() {
        return Err("fixture privacy must be applied to a new empty directory".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(windows)]
    {
        let sid = windows_sid()?;
        // The new, empty directory may contain explicit permissions inherited
        // from its creation policy. Reset first; /inheritance:r alone removes
        // only inherited ACEs. No credentials exist in this directory yet.
        let reset = command(&windows_tool("icacls.exe")?)
            .arg(path)
            .arg("/reset")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        if !reset.success() {
            return Err("could not reset the new empty fixture DACL".into());
        }
        let status = command(&windows_tool("icacls.exe")?)
            .arg(path)
            .args(["/inheritance:r", "/grant:r"])
            .arg(format!("*{sid}:(OI)(CI)F"))
            .args(["/grant:r", "*S-1-5-18:(OI)(CI)F"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        if !status.success() {
            return Err("could not protect the private fixture DACL".into());
        }
    }
    verify_private_directory(path)
}

#[cfg(any(windows, test))]
#[allow(dead_code)] // Only the engine fixture exercises this helper on Unix.
pub(crate) fn sid_from_csv(text: &str) -> Option<&str> {
    text.split(|c: char| c == '"' || c == ',' || c.is_whitespace())
        .find(|field| {
            field.strip_prefix("S-1-").is_some_and(|tail| {
                !tail.is_empty()
                    && tail
                        .split('-')
                        .all(|part| !part.is_empty() && part.bytes().all(|c| c.is_ascii_digit()))
            })
        })
}

#[cfg(windows)]
pub(crate) fn windows_tool(name: &str) -> TestResult<PathBuf> {
    let root = std::env::var_os("SystemRoot").ok_or("Windows SystemRoot missing")?;
    Ok(PathBuf::from(root).join("System32").join(name))
}

#[cfg(windows)]
pub(crate) fn windows_sid() -> TestResult<String> {
    let output = command(&windows_tool("whoami.exe")?)
        .args(["/user", "/fo", "csv", "/nh"])
        .output()?;
    if !output.status.success() {
        return Err("native Windows identity tool failed".into());
    }
    let text = String::from_utf8(output.stdout)?;
    sid_from_csv(&text)
        .map(str::to_owned)
        .ok_or_else(|| "could not determine the fixture owner's SID".into())
}

#[cfg(windows)]
#[allow(dead_code, clippy::duplicate_mod)] // The engine fixture also imports its own private Job implementation.
#[path = "windows_fixture.rs"]
pub(crate) mod windows_fixture;

fn verify(path: &Path, directory: bool) -> TestResult {
    let meta = fs::symlink_metadata(path)?;
    if (directory && !meta.is_dir()) || (!directory && !meta.is_file()) {
        return Err("expected an ordinary private fixture entry".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err("fixture is accessible to other users".into());
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0
            || !windows_fixture::private_acl(path, directory, &windows_sid()?)?
        {
            return Err("fixture reparse point or unexpected DACL".into());
        }
    }
    Ok(())
}
pub(crate) fn verify_private_directory(path: &Path) -> TestResult {
    verify(path, true)
}
#[allow(dead_code)] // Directory-only targets never create keys.
pub(crate) fn verify_private_file(path: &Path) -> TestResult {
    verify(path, false)
}
#[allow(dead_code)] // Only case owners remove roots.
pub(crate) fn remove_owned_private_directory(
    path: &Path,
    parent: &Path,
    prefix: &str,
) -> TestResult {
    verify_private_directory(path)?;
    if prefix.is_empty()
        || path.parent() != Some(parent)
        || !path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with(prefix))
    {
        return Err("unowned fixture path".into());
    }
    fs::remove_dir_all(path)?;
    if path.try_exists()? {
        return Err("fixture cleanup incomplete".into());
    }
    Ok(())
}
