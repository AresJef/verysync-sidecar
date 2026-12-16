//! Exact libtest children with bounded diagnostics and owned process trees.
use std::{
    io::{self, Read, Write},
    path::Path,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
type TestResult<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;
#[cfg(windows)]
use super::private_fixture_directory::windows_fixture;

#[cfg(unix)]
#[allow(unsafe_code)]
fn configure_private_fixture_group(command: &mut Command) {
    use std::os::unix::process::CommandExt;
    // SAFETY: force the fork/pre-exec path so user-mode emulation cannot lose
    // the posix_spawn group attribute. Only the new child calls the
    // async-signal-safe setpgid; no allocation, locks or caller state changes.
    unsafe {
        command.pre_exec(|| {
            if libc::setpgid(0, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn terminate_unreaped_fixture_group(child: &mut Child) -> io::Result<()> {
    if child.try_wait()?.is_some() {
        // A reaped root no longer reserves its PID. Do not signal a group that
        // might have reused that numeric identity; exact cleanup remains a gate.
        return Ok(());
    }
    let pid = i32::try_from(child.id()).map_err(io::Error::other)?;
    // SAFETY: this uniquely retained, unreaped child reserves its PID even if it
    // exits now. We created its private group before exec and verify ownership.
    if unsafe { libc::getpgid(pid) } != pid {
        return Err(io::Error::other(
            "fixture no longer owns its private process group",
        ));
    }
    // SAFETY: the unreaped group leader still reserves this private group ID.
    // No caller, unrelated group or name-based process selection is involved.
    if unsafe { libc::kill(-pid, libc::SIGKILL) } != 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::ESRCH) {
            return Err(error);
        }
    }
    Ok(())
}
struct Owner {
    child: Child,
    #[cfg(windows)]
    job: windows_fixture::Job,
    done: bool,
}
impl Owner {
    fn stop(&mut self) -> io::Result<()> {
        #[cfg(unix)]
        terminate_unreaped_fixture_group(&mut self.child)?;
        #[cfg(windows)]
        self.job.terminate_and_wait()?;
        self.child.wait()?;
        self.done = true;
        Ok(())
    }
}
impl Drop for Owner {
    fn drop(&mut self) {
        if !self.done {
            if let Err(error) = self.stop() {
                eprintln!("case tree cleanup failed: {error}");
            }
        }
    }
}
const LIMIT: u64 = 1024 * 1024;
fn capture(pipe: impl Read + Send + 'static) -> std::thread::JoinHandle<io::Result<Vec<u8>>> {
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        pipe.take(LIMIT + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > LIMIT {
            return Err(io::Error::other("case output exceeded limit"));
        }
        Ok(bytes)
    })
}
pub(super) fn run(command: &mut Command, timeout: Duration) -> TestResult<(String, Vec<u8>)> {
    #[cfg(unix)]
    configure_private_fixture_group(command);
    #[cfg(windows)]
    let job = {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x0800_0004);
        windows_fixture::Job::new()?
    };
    let mut owner = Owner {
        child: command
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?,
        done: false,
        #[cfg(windows)]
        job,
    };
    #[cfg(windows)]
    if let Err(error) = owner.job.assign_and_resume(&owner.child) {
        owner.child.kill()?;
        return Err(error.into());
    }
    let out = capture(owner.child.stdout.take().ok_or("missing stdout")?);
    let err = capture(owner.child.stderr.take().ok_or("missing stderr")?);
    let start = Instant::now();
    loop {
        if out.is_finished() && err.is_finished() {
            if let Some(status) = owner.child.try_wait()? {
                owner.done = true;
                let stdout = out.join().map_err(|_| "stdout reader failed")??;
                let stderr = err.join().map_err(|_| "stderr reader failed")??;
                if !status.success() {
                    return Err(format!("case child exited {status}").into());
                }
                return Ok((String::from_utf8(stdout)?, stderr));
            }
        }
        if start.elapsed() >= timeout {
            owner.stop()?;
            return Err("case child watchdog timed out".into());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}
#[allow(dead_code)] // Synthetic controller tests use run directly.
pub(super) fn exact(
    test: &str,
    marker: &str,
    root: &Path,
    policy: &[(&str, &Path)],
    prefix: &str,
) -> TestResult<serde_json::Value> {
    let mut command = Command::new(std::env::current_exe()?);
    command
        .args(["--exact", test, "--nocapture", "--test-threads=1"])
        .env(marker, root);
    for (key, value) in policy {
        command.env(key, value);
    }
    let (stdout, stderr) = run(&mut command, Duration::from_secs(210))?;
    io::stdout().write_all(stdout.as_bytes())?;
    io::stderr().write_all(&stderr)?;
    let mut lines = stdout
        .lines()
        .filter_map(|line| line.split_once(prefix).map(|(_, v)| v));
    let receipt = serde_json::from_str(lines.next().ok_or("missing case receipt")?)?;
    if lines.next().is_some() {
        return Err("duplicate case receipt".into());
    }
    Ok(receipt)
}

#[allow(dead_code)] // Only native cases exchange peer credentials.
pub(super) fn handoff(root: &Path, data: &serde_json::Value) -> TestResult<()> {
    use std::fs::OpenOptions;
    let path = root.join("handoff.json");
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.write(true).create_new(true).open(&path)?;
    super::private_fixture_directory::verify_private_file(&path)?;
    serde_json::to_writer(file, data)?;
    Ok(())
}
#[allow(dead_code)] // Controller tests run synthetic children without credentials.
pub(super) fn read_handoff(root: &Path, policy: &str, ca: &Path) -> TestResult<serde_json::Value> {
    use super::private_fixture_directory as privacy;
    privacy::verify_private_directory(root)?;
    let path = root.join("handoff.json");
    privacy::verify_private_file(&path)?;
    if !root.is_absolute()
        || std::path::PathBuf::from(std::env::var_os(policy).ok_or("missing trust setting")?)
            .canonicalize()?
            != ca.canonicalize()?
    {
        return Err("unexpected child trust selection".into());
    }
    Ok(serde_json::from_reader(
        std::fs::File::open(path)?.take(16384),
    )?)
}
