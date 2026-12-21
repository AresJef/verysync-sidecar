//! Exact libtest children with bounded diagnostics and owned process trees.
use std::{
    io::{self, Read, Write},
    path::Path,
    process::{Child, Command, ExitStatus, Stdio},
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
            if libc::setpgid(0, 0) < 0 || libc::getpgid(0) != libc::getpid() {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn peek_exited_without_reaping(pid: u32) -> io::Result<bool> {
    // SAFETY: waitid writes a valid siginfo_t. Zero initialization distinguishes
    // WNOHANG with no reported event. WNOWAIT retains the exact child's PID.
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    let flags = libc::WEXITED | libc::WNOHANG | libc::WNOWAIT;
    // SAFETY: only inspect this owned child, with a writable local result.
    if unsafe { libc::waitid(libc::P_PID, pid as libc::id_t, &mut info, flags) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(info.si_signo != 0)
}

#[cfg(unix)]
fn group_state(group: i32) -> io::Result<(bool, bool)> {
    let output = Command::new("/bin/ps")
        .args(["-axo", "pid=,pgid=,stat="])
        .output()?;
    if !output.status.success() {
        return Err(io::Error::other("cannot inspect owned group"));
    }
    let mut zombie_leader = false;
    let mut live_descendant = false;
    for row in std::str::from_utf8(&output.stdout)
        .map_err(io::Error::other)?
        .lines()
    {
        let mut fields = row.split_whitespace();
        let mut next = || {
            fields
                .next()
                .ok_or_else(|| io::Error::other("invalid process inventory"))
        };
        let pid = next()?.parse::<i32>().map_err(io::Error::other)?;
        let pgid = next()?.parse::<i32>().map_err(io::Error::other)?;
        let zombie = next()?.starts_with('Z');
        if pgid == group {
            zombie_leader |= pid == group && zombie;
            live_descendant |= pid != group && !zombie;
        }
    }
    Ok((zombie_leader, live_descendant))
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn terminate_unreaped_fixture_group(pid: i32) -> io::Result<()> {
    // SAFETY: the Owner has not waited on this exact child yet.
    let pgid = unsafe { libc::getpgid(pid) };
    if pgid != pid {
        // Darwin hides zombies from getpgid. Require both a waitable child
        // and an exact zombie PID/PGID row while WNOWAIT reserves the PID.
        let darwin_zombie = cfg!(target_os = "macos")
            && pgid == -1
            && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
            && peek_exited_without_reaping(pid as u32)?;
        if !darwin_zombie {
            return Err(io::Error::other("fixture lost private group ownership"));
        }
        let (zombie_leader, live_descendant) = group_state(pid)?;
        if !zombie_leader {
            return Err(io::Error::other("missing unreaped private group leader"));
        }
        // Darwin rejects killpg on an all-zombie group with EPERM. No live
        // member can fork or hold a descriptor after this verified snapshot.
        if !live_descendant {
            return Ok(());
        }
    }
    // SAFETY: the unreaped group leader still reserves this private group ID.
    // No caller, unrelated group or name-based process selection is involved.
    if unsafe { libc::kill(-pid, libc::SIGKILL) } != 0 {
        let error = io::Error::last_os_error();
        // The last live descendant may have exited since the ownership check.
        if cfg!(target_os = "macos")
            && error.raw_os_error() == Some(libc::EPERM)
            && peek_exited_without_reaping(pid as u32)?
            && group_state(pid)? == (true, false)
        {
            return Ok(());
        }
        if error.raw_os_error() != Some(libc::ESRCH) {
            return Err(error);
        }
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    while group_state(pid)?.1 {
        if Instant::now() >= deadline {
            return Err(io::Error::other("live descendant after group termination"));
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    Ok(())
}

pub(super) struct Owner {
    child: Child,
    #[cfg(windows)]
    job: windows_fixture::Job,
    reaped: bool,
}

impl Owner {
    pub(super) fn spawn(command: &mut Command) -> io::Result<Self> {
        #[cfg(unix)]
        configure_private_fixture_group(command);
        #[cfg(windows)]
        let job = {
            use std::os::windows::process::CommandExt;
            command.creation_flags(0x0800_0004);
            windows_fixture::Job::new()?
        };
        let owner = Owner {
            child: command
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()?,
            reaped: false,
            #[cfg(windows)]
            job,
        };
        #[cfg(windows)]
        if let Err(error) = owner.job.assign_and_resume(&owner.child) {
            let mut owner = owner;
            owner.child.kill()?;
            return Err(error);
        }
        Ok(owner)
    }
    fn exited(&mut self) -> io::Result<bool> {
        #[cfg(unix)]
        return peek_exited_without_reaping(self.child.id());
        #[cfg(windows)]
        Ok(self.child.try_wait()?.is_some())
    }
    fn stop(&mut self) -> io::Result<ExitStatus> {
        #[cfg(unix)]
        terminate_unreaped_fixture_group(
            i32::try_from(self.child.id()).map_err(io::Error::other)?,
        )?;
        #[cfg(windows)]
        self.job.terminate_and_wait()?;
        let status = self.child.wait()?;
        self.reaped = true;
        Ok(status)
    }
}
impl Drop for Owner {
    fn drop(&mut self) {
        if !self.reaped {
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
pub(super) fn checked_cleanup(
    result: io::Result<ExitStatus>,
    reason: Option<&str>,
) -> io::Result<ExitStatus> {
    result.map_err(|e| {
        io::Error::other(format!(
            "{}: tree cleanup failed: {e}",
            reason.unwrap_or("case exit")
        ))
    })
}

pub(super) fn run(command: &mut Command, timeout: Duration) -> TestResult<(String, Vec<u8>)> {
    run_after_ready(command, None, timeout)
}

pub(super) fn run_after_ready(
    command: &mut Command,
    readiness: Option<(&Path, Duration)>,
    timeout: Duration,
) -> TestResult<(String, Vec<u8>)> {
    let mut owner = Owner::spawn(command)?;
    let out = capture(owner.child.stdout.take().ok_or("missing stdout")?);
    let err = capture(owner.child.stderr.take().ok_or("missing stderr")?);
    let start = Instant::now();
    let mut phase_started = readiness.is_none().then_some(start);
    let mut exited_at = None;
    let reason = loop {
        if let Some((marker, limit)) = readiness.filter(|_| phase_started.is_none()) {
            let exited = owner.exited()?;
            if marker.try_exists()? {
                phase_started = Some(Instant::now());
            } else if start.elapsed() >= limit || exited {
                break Some("case child readiness missing");
            } else {
                // Do not process an exit as a successful run before the marker.
                std::thread::sleep(Duration::from_millis(15));
                continue;
            }
        }
        if phase_started.is_some_and(|ready| ready.elapsed() >= timeout) {
            break Some("case child watchdog timed out");
        }
        if exited_at.is_none() && owner.exited()? {
            let exit = Instant::now();
            exited_at = Some(exit);
            // Nested fixtures budget the post-exit drain independently. Other
            // callers retain their original end-to-end watchdog.
            if readiness.is_some() {
                phase_started = Some(exit);
            }
        }
        if let Some(exit) = exited_at {
            if out.is_finished() && err.is_finished() {
                break None;
            }
            // Allow scheduled readers to consume buffered output before declaring a leak.
            if exit.elapsed() >= Duration::from_millis(1500) {
                #[cfg(unix)]
                let live_descendant = group_state(owner.child.id() as i32)?.1;
                #[cfg(windows)]
                let live_descendant = owner.job.active_processes()? > 0;
                if !live_descendant {
                    // No live group member holds the writer. Give a delayed reader
                    // the remaining watchdog budget, retaining the hard limit.
                    std::thread::sleep(Duration::from_millis(15));
                    continue;
                }
                break Some("descendant held case pipe open");
            }
        }
        std::thread::sleep(Duration::from_millis(15));
    };
    let status = checked_cleanup(owner.stop(), reason)?;
    let stdout = out.join();
    let stderr = err.join();
    if exited_at.is_some() && !status.success() {
        return Err(format!("case child exited {status}").into());
    }
    if let Some(message) = reason {
        return Err(message.into());
    }
    Ok((
        String::from_utf8(stdout.map_err(|_| "stdout reader failed")??)?,
        stderr.map_err(|_| "stderr reader failed")??,
    ))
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
    let selected =
        std::path::PathBuf::from(std::env::var_os(policy).ok_or("missing trust setting")?);
    if selected.canonicalize()? != ca.canonicalize()? {
        return Err("unexpected child trust selection".into());
    }
    read_private_handoff(root)
}

#[allow(dead_code)] // The synthetic controller tests have no credentials.
pub(super) fn read_private_handoff(root: &Path) -> TestResult<serde_json::Value> {
    if !root.is_absolute() {
        return Err("unexpected child trust selection".into());
    }
    super::private_fixture_directory::verify_private_directory(root)?;
    let path = root.join("handoff.json");
    super::private_fixture_directory::verify_private_file(&path)?;
    Ok(serde_json::from_reader(
        std::fs::File::open(path)?.take(16384),
    )?)
}
