//! Exact private engine/state observation, including workers outside the root group.
#![allow(dead_code)]
use std::fs;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

fn matches(pid: u32, binary: &Path, state: &Path) -> io::Result<bool> {
    let root = PathBuf::from("/proc").join(pid.to_string());
    // Read the public command-line selector first. Some unrelated same-user
    // runner processes prohibit exe/ptrace access; they are not this fixture.
    let args = match fs::read(root.join("cmdline")) {
        Ok(bytes) => bytes,
        Err(e) if matches!(e.raw_os_error(), Some(2 | 3)) => return Ok(false),
        Err(e) => return Err(e),
    };
    let args: Vec<_> = args.split(|b| *b == 0).collect();
    let home_matches = args
        .windows(2)
        .any(|pair| pair[0] == b"--home" && pair[1] == state.as_os_str().as_bytes());
    let race_matches = args.get(2).copied() == Some(state.as_os_str().as_bytes())
        && args.get(3).copied() == Some(b"race");
    if !home_matches && !race_matches {
        return Ok(false);
    }
    let executable = match fs::read_link(root.join("exe")) {
        Ok(path) => path,
        Err(e) if matches!(e.raw_os_error(), Some(2 | 3)) => return Ok(false),
        Err(e) => return Err(e),
    };
    Ok(executable == binary)
}

pub fn owned_pids(binary: &Path, state: &Path) -> io::Result<Vec<u32>> {
    let binary = fs::canonicalize(binary)?;
    let mut result = Vec::new();
    for entry in fs::read_dir("/proc")? {
        let entry = entry?;
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        // Other users' processes cannot belong to this nonprivileged private
        // fixture. Same-user observation errors remain errors, never "gone".
        let metadata = match entry.metadata() {
            Ok(value) => value,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        // SAFETY: geteuid takes no arguments and only reads the effective UID.
        if metadata.uid() != unsafe { libc::geteuid() } {
            continue;
        }
        if matches(pid, &binary, state)? {
            result.push(pid);
            if result.len() > 256 {
                return Err(io::Error::other("private instance process bound exceeded"));
            }
        }
    }
    result.sort_unstable();
    Ok(result)
}

fn remaining_ms(deadline: Instant) -> io::Result<i32> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok(remaining
        .as_nanos()
        .div_ceil(1_000_000)
        .min(i32::MAX as u128) as i32)
}

fn open_pidfd(pid: u32, deadline: Instant) -> io::Result<Option<OwnedFd>> {
    loop {
        remaining_ms(deadline)?;
        // SAFETY: pidfd_open takes a numeric PID and zero flags, no pointers.
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0_u32) };
        if fd >= 0 {
            let fd = i32::try_from(fd).map_err(|_| io::Error::other("invalid pidfd"))?;
            // SAFETY: a successful pidfd_open returns a fresh, exclusively owned fd.
            return Ok(Some(unsafe { OwnedFd::from_raw_fd(fd) }));
        }
        let error = io::Error::last_os_error();
        match error.raw_os_error() {
            Some(libc::EINTR) => continue,
            Some(libc::ESRCH) => return Ok(None),
            _ => return Err(error),
        }
    }
}

fn wait_for_exit(handle: &OwnedFd, deadline: Instant) -> io::Result<()> {
    let mut event = libc::pollfd {
        fd: handle.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    loop {
        let timeout = remaining_ms(deadline)?;
        // SAFETY: poll borrows one writable pollfd backed by a live OwnedFd.
        match unsafe { libc::poll(&mut event, 1, timeout) } {
            -1 => {
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::Interrupted {
                    return Err(error);
                }
            }
            0 => return Err(io::ErrorKind::TimedOut.into()),
            1 if event.revents & libc::POLLIN != 0
                && event.revents & (libc::POLLERR | libc::POLLNVAL) == 0 =>
            {
                return Ok(())
            }
            _ => return Err(io::Error::other("unexpected pidfd poll event")),
        }
    }
}

/// Only the exclusive owner of this synthetic state may invoke fallback.
pub fn terminate_owned(binary: &Path, state: &Path) -> io::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(3);
    let binary = fs::canonicalize(binary)?;
    let mut handles = Vec::new();
    // One snapshot, one dispatch per target. A later inventory is observation only.
    for pid in owned_pids(&binary, state)? {
        let Some(handle) = open_pidfd(pid, deadline)? else {
            continue;
        };
        let root = PathBuf::from("/proc").join(pid.to_string());
        let metadata = match fs::metadata(root) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                handles.push(handle);
                continue;
            }
            Err(error) => return Err(error),
        };
        // SAFETY: geteuid has no arguments or memory preconditions.
        if metadata.uid() != unsafe { libc::geteuid() } {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        if matches(pid, &binary, state)? {
            remaining_ms(deadline)?;
            // SAFETY: the verified target is pinned by this live pidfd. A null
            // siginfo pointer and zero flags request ordinary SIGKILL delivery.
            let result = unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    handle.as_raw_fd(),
                    libc::SIGKILL,
                    std::ptr::null::<libc::siginfo_t>(),
                    0_u32,
                )
            };
            if result == -1 {
                let error = io::Error::last_os_error();
                // Never replay an uncertain signal, even on EINTR.
                if error.raw_os_error() != Some(libc::ESRCH) {
                    return Err(error);
                }
            } else if result != 0 {
                return Err(io::Error::other("unexpected pidfd signal result"));
            }
        }
        handles.push(handle);
    }
    // cmdline can disappear before exit_files releases the state locks.
    for handle in handles {
        wait_for_exit(&handle, deadline)?;
    }
    if !owned_pids(&binary, state)?.is_empty() {
        return Err(io::Error::other("private instance still occupied"));
    }
    remaining_ms(deadline)?;
    Ok(())
}

/// Synthetic control run by the explicit forced-base probe.
pub fn verify_pidfd_exit_notification() -> io::Result<()> {
    use std::process::{Command, Stdio};
    let mut child = Command::new("/bin/cat")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()?;
    let deadline = Instant::now() + Duration::from_secs(3);
    let opened = open_pidfd(child.id(), deadline);
    let handle = match opened {
        Ok(Some(handle)) => handle,
        other => {
            drop(child.stdin.take());
            child.wait()?;
            return Err(other
                .err()
                .unwrap_or_else(|| io::ErrorKind::NotFound.into()));
        }
    };
    let blocked = wait_for_exit(&handle, Instant::now() + Duration::from_millis(1));
    drop(child.stdin.take());
    let exited = wait_for_exit(&handle, deadline);
    assert!(child.wait()?.success());
    assert_eq!(blocked.unwrap_err().kind(), io::ErrorKind::TimedOut);
    exited
}
