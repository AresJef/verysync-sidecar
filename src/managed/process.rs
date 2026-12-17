//! Exact-child ownership. All blocking work runs on the private owner thread.

#[cfg(windows)]
use super::native::Child;
use std::fs::File;
use std::io;
#[cfg(unix)]
use std::process::Child;
use std::process::{Command, ExitStatus};
use std::time::{Duration, Instant};

use super::native;

pub(in crate::managed) struct ProcessIo {
    pub(in crate::managed) stdin_pipe: bool,
    pub(in crate::managed) stdout: Option<File>,
    pub(in crate::managed) stderr: Option<File>,
}

pub(super) struct OwnedProcess {
    child: Child,
    guard: native::ProcessGuard,
}

impl OwnedProcess {
    pub(super) fn spawn(
        mut command: Command,
        helper: bool,
        lifetime: super::ManagedLifetime,
        io: ProcessIo,
    ) -> io::Result<Self> {
        apply_monitored_env(&mut command, helper);
        let (child, guard) = native::spawn(command, helper, lifetime, io)?;
        Ok(Self { child, guard })
    }

    pub(super) fn child_mut(&mut self) -> &mut Child {
        &mut self.child
    }
    pub(super) fn id(&self) -> u32 {
        self.child.id()
    }
    pub(super) fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        self.child.try_wait()
    }
    pub(super) fn tree_stopped(&self) -> io::Result<bool> {
        self.guard.tree_stopped()
    }

    pub(super) fn finish(&mut self) -> io::Result<()> {
        self.finish_before(Instant::now() + Duration::from_secs(5))
    }

    pub(super) fn finish_before(&mut self, deadline: Instant) -> io::Result<()> {
        while !self.guard.tree_stopped()? {
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "owned process tree did not finish",
                ));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        Ok(())
    }

    pub(super) fn abort(&mut self) -> io::Result<()> {
        let stop = self.guard.stop(&mut self.child);
        #[cfg(unix)]
        if let Err(error) = stop {
            return self.confirm_racing_exit(error, Instant::now() + Duration::from_secs(5));
        }
        #[cfg(windows)]
        stop?;
        let _status = self.child.wait()?;
        self.finish()
    }

    // Closing the controlling PTY can deliver SIGHUP before the explicit
    // signal reaches the child. Neither a signal error nor a vacant process
    // group proves the child exited. Reap it and verify containment separately.
    #[cfg(unix)]
    fn confirm_racing_exit(&mut self, error: io::Error, deadline: Instant) -> io::Result<()> {
        if !matches!(error.raw_os_error(), Some(libc::EPERM | libc::ESRCH)) {
            return Err(error);
        }
        while self.child.try_wait()?.is_none() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(error);
            }
            std::thread::sleep(remaining.min(Duration::from_millis(10)));
        }
        self.finish_before(deadline)
    }
}

impl Drop for OwnedProcess {
    fn drop(&mut self) {
        // This guard is owned by a dedicated thread, never an async executor
        // thread. It retains the exact child and native containment until reaped.
        let _ = self.abort();
    }
}

// Re-audit direct-core and helper monitor behavior on every baseline change.
pub(super) fn apply_monitored_env(command: &mut Command, helper: bool) {
    const {
        assert!(matches!(
            crate::BASELINE_ENGINE_VERSION.as_bytes(),
            b"v2.33.2"
        ))
    }
    command.env_remove("VSMONITORED");
    if cfg!(target_os = "linux") || (cfg!(windows) && !helper) {
        command.env("VSMONITORED", "yes");
    }
}

#[test]
fn monitor_policy_replaces_ambient_values() {
    for helper in [false, true] {
        let mut command = Command::new("synthetic");
        command.env("VSMONITORED", "ambient");
        apply_monitored_env(&mut command, helper);
        let value = command
            .get_envs()
            .find(|(key, _)| *key == "VSMONITORED")
            .unwrap()
            .1;
        #[cfg(target_os = "linux")]
        assert_eq!(value, Some("yes".as_ref()));
        #[cfg(windows)]
        assert_eq!(value, (!helper).then_some("yes".as_ref()));
        #[cfg(all(unix, not(target_os = "linux")))]
        assert_eq!(value, None);
    }
}

#[cfg(unix)]
#[test]
fn signal_race_requires_exact_reap_and_containment() -> io::Result<()> {
    let spawn = |mut command: Command| {
        command.current_dir("/");
        OwnedProcess::spawn(
            command,
            true,
            super::ManagedLifetime::CallerOwned,
            ProcessIo {
                stdin_pipe: false,
                stdout: None,
                stderr: None,
            },
        )
    };
    let mut sleep = Command::new("/bin/sleep");
    sleep.arg("15");
    let mut live = spawn(sleep)?;
    let denied = || io::Error::from_raw_os_error(libc::EPERM);
    let error = live
        .confirm_racing_exit(denied(), Instant::now())
        .unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::EPERM));
    assert!(live.try_wait()?.is_none());
    live.abort()?;

    let mut exiting = spawn(Command::new("/usr/bin/true"))?;
    exiting.confirm_racing_exit(denied(), Instant::now() + Duration::from_secs(2))?;
    assert!(exiting.try_wait()?.unwrap().success());
    assert!(exiting.tree_stopped()?);
    Ok(())
}
