//! Fixed-size diagnostics for caller-owned native output truncation.

use std::{
    fs::File,
    io::{self, Seek, SeekFrom},
    sync::Mutex,
};

pub(super) const CHECK_THRESHOLD: u64 = 64 * 1024;

/// The system error from the most recent failed output truncation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct ManagedLogError {
    /// Portable system error category.
    pub kind: io::ErrorKind,
    /// Native system error number when available.
    pub native_code: Option<i32>,
}

/// Bounded diagnostic counters for one's caller-owned engine generation.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[non_exhaustive]
pub struct ManagedLogHealth {
    /// Successful truncation and capture position resets. Saturates at the integer limit.
    pub successful_truncations: u64,
    /// Unsuccessful truncation or position resets. Saturates at the integer limit.
    pub failed_truncations: u64,
    /// Last failure, including after a later successful truncation.
    pub last_failure: Option<ManagedLogError>,
    /// Whether the last attempt succeeded. Absent before the first attempt.
    pub last_attempt_succeeded: Option<bool>,
}

impl ManagedLogHealth {
    /// Capture size that triggers the next periodic truncation check.
    /// This value is not a hard disk quota.
    pub const CHECK_THRESHOLD_BYTES: u64 = CHECK_THRESHOLD;

    fn record(&mut self, outcome: io::Result<()>) {
        self.last_attempt_succeeded = Some(outcome.is_ok());
        match outcome {
            Ok(()) => self.successful_truncations = self.successful_truncations.saturating_add(1),
            Err(error) => {
                self.failed_truncations = self.failed_truncations.saturating_add(1);
                self.last_failure = Some(ManagedLogError {
                    kind: error.kind(),
                    native_code: error.raw_os_error(),
                });
            }
        }
    }
}

pub(super) fn check_capture(capture: &mut File, health: Option<&Mutex<ManagedLogHealth>>) {
    if capture
        .metadata()
        .is_ok_and(|metadata| metadata.len() > CHECK_THRESHOLD)
    {
        let truncate = capture.set_len(0);
        let reset_position = capture.seek(SeekFrom::Start(0)).map(|_| ());
        if let Some(health) = health {
            health
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .record(truncate.and(reset_position));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scoped_capture_records_three_system_failures_then_recovery() -> io::Result<()> {
        let fixture = tempfile::tempdir()?;
        let path = fixture.path().join("test-capture");
        let mut writable = File::create(&path)?;
        writable.set_len(CHECK_THRESHOLD)?;
        let health = Mutex::new(ManagedLogHealth::default());
        check_capture(&mut writable, Some(&health));
        assert_eq!(health.lock().unwrap().last_attempt_succeeded, None);

        writable.set_len(CHECK_THRESHOLD + 1)?;
        let mut read_only = File::open(&path)?;
        for _ in 0..3 {
            check_capture(&mut read_only, Some(&health));
        }
        assert_eq!(writable.metadata()?.len(), CHECK_THRESHOLD + 1);
        let failed = *health.lock().unwrap();
        assert_eq!(failed.failed_truncations, 3);
        assert_eq!(failed.last_attempt_succeeded, Some(false));
        assert!(failed.last_failure.is_some());
        drop(read_only);

        check_capture(&mut writable, Some(&health));
        assert_eq!(writable.metadata()?.len(), 0);
        let recovered = *health.lock().unwrap();
        assert_eq!(recovered.successful_truncations, 1);
        assert_eq!(recovered.failed_truncations, 3);
        assert_eq!(recovered.last_failure, failed.last_failure);
        assert_eq!(recovered.last_attempt_succeeded, Some(true));
        assert!(!format!("{recovered:?}").contains("test-capture"));
        Ok(())
    }

    #[test]
    fn counters_saturate_without_preserving_a_failure_log() {
        let mut health = ManagedLogHealth {
            failed_truncations: u64::MAX,
            successful_truncations: u64::MAX,
            ..Default::default()
        };
        health.record(Err(io::Error::other(
            "synthetic log details never retained",
        )));
        health.record(Ok(()));
        assert_eq!(health.failed_truncations, u64::MAX);
        assert_eq!(health.successful_truncations, u64::MAX);
        assert!(!format!("{health:?}").contains("synthetic log details"));
    }
}
