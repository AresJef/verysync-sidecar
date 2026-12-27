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
    child: Option<Child>,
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
        Ok(Self {
            child: Some(child),
            guard,
        })
    }

    // Called only after committed Persistent ownership disconnects. Windows
    // closes the process and non-killing Job handles as this object drops.
    pub(super) fn detach(mut self, #[cfg(unix)] slot: reaper::Slot) {
        let child = self.child.take().expect("detach consumes ownership");
        #[cfg(unix)]
        reaper::SHARED.detach(child, slot);
        #[cfg(windows)]
        drop(child);
    }

    pub(super) fn child_mut(&mut self) -> &mut Child {
        self.child.as_mut().expect("detach consumes ownership")
    }
    pub(super) fn id(&self) -> u32 {
        self.child.as_ref().expect("detach consumes ownership").id()
    }
    pub(super) fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        self.child_mut().try_wait()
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
        let stop = self
            .guard
            .stop(self.child.as_mut().expect("detach consumes ownership"));
        #[cfg(unix)]
        if let Err(error) = stop {
            return self.confirm_racing_exit(error, Instant::now() + Duration::from_secs(5));
        }
        #[cfg(windows)]
        stop?;
        let _status = self.child_mut().wait()?;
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
        while self.child_mut().try_wait()?.is_none() {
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
        if self.child.is_some() {
            let _ = self.abort();
        }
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

#[cfg(unix)]
pub(super) mod reaper {
    use super::*;
    use crate::internal::limits::MAX_DETACHED_REAPER_SLOTS;
    use std::sync::Mutex;
    use tokio::sync::{Semaphore, SemaphorePermit};

    pub(in crate::managed) type Slot = SemaphorePermit<'static>;
    pub(in crate::managed) static SHARED: Reaper = Reaper::new();

    pub(in crate::managed) struct Reaper {
        slots: Semaphore,
        children: Mutex<Vec<(Child, Slot)>>,
    }

    impl Reaper {
        const fn new() -> Self {
            Self {
                slots: Semaphore::const_new(MAX_DETACHED_REAPER_SLOTS),
                children: Mutex::new(Vec::new()),
            }
        }

        pub(in crate::managed) fn reserve(&'static self) -> crate::Result<Slot> {
            // Wave 4 maps this refusal to LimitExceeded(DetachedReaperSlots).
            self.slots
                .try_acquire()
                .map_err(|_| crate::Error::LimitExceeded {
                    resource: crate::LimitResource::DetachedReaperSlots,
                    limit: MAX_DETACHED_REAPER_SLOTS,
                    context: crate::error::context!("ManagedInstance::start", Preflight),
                })
        }

        pub(super) fn detach(&'static self, child: Child, slot: Slot) {
            let mut children = self.children.lock().unwrap_or_else(|e| e.into_inner());
            children.push((child, slot));
            // The transition from empty elects exactly one drain loop. Its
            // final empty check and the next handoff use this same lock.
            if children.len() == 1 {
                drop(children);
                if std::thread::Builder::new()
                    .name("verysync-sidecar-reaper".into())
                    .spawn(|| self.reap())
                    .is_err()
                {
                    // Under thread exhaustion the retiring owner takes over,
                    // after releasing its lease. Never abandon an exact child.
                    self.reap();
                }
            }
        }

        fn reap(&self) {
            loop {
                let mut children = self.children.lock().unwrap_or_else(|e| e.into_inner());
                children.retain_mut(|(child, _)| match child.try_wait() {
                    Ok(Some(_)) => false,
                    Ok(None) => true,
                    // ECHILD means the host has already reaped this child.
                    Err(error) => error.raw_os_error() != Some(libc::ECHILD),
                });
                if children.is_empty() {
                    return;
                }
                drop(children);
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }

    #[test]
    fn bounded_reservations_cancel_reap_retire_and_restart() -> io::Result<()> {
        static TEST: Reaper = Reaper::new();
        let mut slots: Vec<_> = (0..256).map(|_| TEST.reserve().unwrap()).collect();
        assert!(TEST.reserve().is_err());
        slots.pop();
        drop(TEST.reserve().unwrap());
        drop(slots);
        for _ in 0..2 {
            for _ in 0..3 {
                let slot = TEST.reserve().unwrap();
                let child = Command::new("/usr/bin/true").spawn()?;
                TEST.detach(child, slot);
            }
            let deadline = Instant::now() + Duration::from_secs(5);
            while TEST.slots.available_permits() != MAX_DETACHED_REAPER_SLOTS {
                assert!(Instant::now() < deadline);
                std::thread::sleep(Duration::from_millis(10));
            }
            assert!(TEST.children.lock().unwrap().is_empty());
        }
        Ok(())
    }
}
