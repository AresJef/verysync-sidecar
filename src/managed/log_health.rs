//! Fixed-size diagnostics for caller-owned native output truncation.

use super::{native, process::ProcessIo};
use crate::internal::{fs_safe, limits::MAX_PROCESS_DIAGNOSTIC_BYTES as CAPACITY};
use std::{
    collections::VecDeque,
    fs::File,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{mpsc, Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

const CHECK_THRESHOLD: u64 = CAPACITY as u64;
const LOG_NAME: &str = ".verysync-sidecar-core.log";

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
    /// Successful atomic tail replacements. Saturates at the integer limit.
    pub successful_truncations: u64,
    /// Failed capture writes or tail replacements. Saturates at the integer limit.
    pub failed_truncations: u64,
    /// Last failure, including after a later successful truncation.
    pub last_failure: Option<ManagedLogError>,
    /// Whether the last attempt succeeded. Absent before the first attempt.
    pub last_attempt_succeeded: Option<bool>,
    // Count this stream independently of disk rotation. An open inherited
    // writer or read error leaves the original stream length unknown.
    observed_bytes: u64,
    original_len: Option<u64>,
    truncated: bool,
}

impl ManagedLogHealth {
    /// Capture size that triggers the next periodic truncation check.
    /// This value is not a hard disk quota.
    pub const CHECK_THRESHOLD_BYTES: u64 = CHECK_THRESHOLD;

    pub(super) fn diagnostic(&self, bytes: &[u8]) -> crate::ProcessDiagnostic {
        let original = if self.successful_truncations > 0 {
            None
        } else {
            self.original_len
        };
        let state = if self.original_len.is_none() {
            crate::PayloadState::Incomplete
        } else if self.truncated || self.successful_truncations > 0 {
            crate::PayloadState::Truncated
        } else {
            crate::PayloadState::Complete
        };
        crate::ProcessDiagnostic::tail(bytes, self.observed_bytes, original, state)
    }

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

#[derive(Default)]
struct Tail {
    bytes: VecDeque<u8>,
    observed: u64,
}

impl Tail {
    fn push(&mut self, chunk: &[u8]) {
        let excess = (self.bytes.len() + chunk.len()).saturating_sub(CAPACITY);
        self.bytes.drain(..excess);
        self.bytes.extend(chunk);
        self.observed = self.observed.saturating_add(chunk.len() as u64);
    }
}

struct DiskLog {
    path: PathBuf,
    identity: native::FileIdentity,
    written: u64,
}

impl DiskLog {
    fn open(state: &Path, health: &mut ManagedLogHealth) -> io::Result<Self> {
        let path = state.join(LOG_NAME);
        let file = native::open_private(&path, false)?;
        let stamp = native::observed_file_stamp(&file)?;
        if stamp.links != 1 {
            return Err(io::Error::other("core log has multiple links"));
        }
        drop(file);
        let mut log = Self {
            path,
            identity: stamp.identity,
            written: 0,
        };
        if stamp.bytes != 0 {
            log.replace(&[])?;
            health.record(Ok(()));
        }
        Ok(log)
    }

    fn checked_file(&self) -> io::Result<File> {
        let file = native::open_existing_private_writable(&self.path)?;
        let stamp = native::observed_file_stamp(&file)?;
        if stamp.links != 1 || stamp.identity != self.identity {
            return Err(io::Error::other("core log changed"));
        }
        Ok(file)
    }

    fn replace(&mut self, bytes: &[u8]) -> io::Result<()> {
        let (stage, mut file) = fs_safe::PrivateStage::create(
            self.path
                .parent()
                .ok_or_else(|| io::Error::other("missing log directory"))?,
        )?;
        file.write_all(bytes)?;
        let identity = native::observed_file_stamp(&file)?.identity;
        drop(file);
        drop(self.checked_file()?);
        stage.replace(&self.path)?;
        self.identity = identity;
        Ok(())
    }

    fn update(&mut self, observed: u64, bytes: &[u8]) -> io::Result<bool> {
        use std::io::{Seek, SeekFrom};
        let mut file = self.checked_file()?;
        let length = file.seek(SeekFrom::End(0))?;
        let saved = self.written.min(CHECK_THRESHOLD);
        let added = observed - self.written;
        let rotate = length != saved || added > CHECK_THRESHOLD - saved;
        if rotate {
            drop(file);
            self.replace(bytes)?;
        } else {
            file.write_all(&bytes[saved as usize..])?;
        }
        self.written = observed;
        Ok(rotate)
    }

    fn run(
        mut self,
        updates: mpsc::Receiver<()>,
        tail: Arc<Mutex<Tail>>,
        health: Arc<Mutex<ManagedLogHealth>>,
    ) {
        let mut snapshot = Vec::with_capacity(CAPACITY);
        loop {
            let closed = matches!(
                updates.recv_timeout(Duration::from_millis(100)),
                Err(mpsc::RecvTimeoutError::Disconnected)
            );
            // Never hold the ring lock during filesystem I/O. One notification
            // covers every intervening chunk, even if storage stalls.
            let observed = {
                let tail = tail.lock().unwrap_or_else(|e| e.into_inner());
                if tail.observed != self.written {
                    snapshot.clear();
                    snapshot.extend(&tail.bytes);
                }
                tail.observed
            };
            match self.update(observed, &snapshot) {
                Ok(false) => {}
                outcome => health
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .record(outcome.map(drop)),
            }
            if closed {
                return;
            }
        }
    }
}

pub(super) struct Capture {
    #[cfg(target_os = "macos")]
    reader: File,
    // Darwin discards unread PTY output on last slave close.
    #[cfg(target_os = "macos")]
    drain_guard: Option<File>,
    #[cfg(not(target_os = "macos"))]
    reader: io::PipeReader,
    tail: Arc<Mutex<Tail>>,
    health: Arc<Mutex<ManagedLogHealth>>,
    updates: mpsc::SyncSender<()>,
    writer: thread::JoinHandle<()>,
    ended: bool,
    eof: bool,
}

impl Capture {
    pub(super) fn open(state: &Path) -> io::Result<(Self, ProcessIo)> {
        #[cfg(target_os = "macos")]
        let (reader, output) = native::output_pty()?;
        #[cfg(not(target_os = "macos"))]
        let (reader, writer) = io::pipe()?;
        #[cfg(unix)]
        native::nonblocking(&reader)?;
        #[cfg(all(unix, not(target_os = "macos")))]
        let output = File::from(std::os::fd::OwnedFd::from(writer));
        #[cfg(windows)]
        let output = File::from(std::os::windows::io::OwnedHandle::from(writer));
        #[cfg(target_os = "macos")]
        let drain_guard = Some(output.try_clone()?);
        let io = ProcessIo {
            stdin_pipe: false,
            stdout: Some(output.try_clone()?),
            stderr: Some(output),
        };
        let mut health = ManagedLogHealth::default();
        let log = DiskLog::open(state, &mut health)?;
        let health = Arc::new(Mutex::new(health));
        let tail = Arc::new(Mutex::new(Tail {
            bytes: VecDeque::with_capacity(CAPACITY),
            observed: 0,
        }));
        let (updates, receiver) = mpsc::sync_channel(1);
        let shared = tail.clone();
        let counters = health.clone();
        let writer = thread::Builder::new()
            .name("verysync-sidecar-log".into())
            .spawn(move || log.run(receiver, shared, counters))?;
        Ok((
            Self {
                reader,
                #[cfg(target_os = "macos")]
                drain_guard,
                tail,
                health,
                updates,
                writer,
                ended: false,
                eof: false,
            },
            io,
        ))
    }

    pub(super) fn health(&self) -> Arc<Mutex<ManagedLogHealth>> {
        self.health.clone()
    }

    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        #[cfg(windows)]
        let buffer = {
            let available = match native::pipe_available(&self.reader) {
                Err(error) if error.kind() == io::ErrorKind::BrokenPipe => return Ok(0),
                result => result?,
            };
            if available == 0 {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            let count = available.min(buffer.len());
            &mut buffer[..count]
        };
        #[cfg(not(target_os = "macos"))]
        {
            self.reader.read(buffer)
        }

        // After the last slave closes, a drained PTY can report EIO instead of EOF.
        #[cfg(target_os = "macos")]
        match self.reader.read(buffer) {
            Err(error) if self.drain_guard.is_none() && error.raw_os_error() == Some(libc::EIO) => {
                Ok(0)
            }
            result => result,
        }
    }

    // Return to cancellation and exact-child observation after at most 64 KiB.
    pub(super) fn drain(&mut self) -> bool {
        if self.ended {
            return false;
        }
        let mut buffer = [0; 8192];
        let mut received = false;
        for _ in 0..CAPACITY / buffer.len() {
            match self.read(&mut buffer) {
                Ok(0) => {
                    self.eof = true;
                    self.ended = true;
                    break;
                }
                Ok(count) => {
                    self.tail
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push(&buffer[..count]);
                    received = true;
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => {
                    self.ended = true;
                    self.health
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .record(Err(error));
                    break;
                }
            }
        }
        if received {
            // Full means the writer already has a pending snapshot request.
            let _ = self.updates.try_send(());
        }
        received
    }

    pub(super) fn finish(mut self) -> Vec<u8> {
        let deadline = Instant::now() + Duration::from_millis(100);
        while !self.ended && Instant::now() < deadline {
            if !self.drain() && !self.ended {
                // Release our slave only after the queued tail is drained.
                // A surviving inherited writer still prevents definitive EOF.
                #[cfg(target_os = "macos")]
                if self.drain_guard.take().is_some() {
                    continue;
                }
                thread::sleep(Duration::from_millis(1));
            }
        }
        drop(self.reader);
        drop(self.updates);
        let joined = self.writer.join();
        let mut health = self.health.lock().unwrap_or_else(|e| e.into_inner());
        if joined.is_err() {
            health.record(Err(io::Error::other("core log writer failed")));
        }
        let mut tail = self.tail.lock().unwrap_or_else(|e| e.into_inner());
        health.observed_bytes = tail.observed;
        health.original_len = self.eof.then_some(tail.observed);
        health.truncated = tail.observed > tail.bytes.len() as u64;
        std::mem::take(&mut tail.bytes).into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scoped_capture_records_three_system_failures_then_recovery() -> io::Result<()> {
        let fixture = tempfile::tempdir()?;
        let root = native::private_test_directory(fixture.path());
        let mut health = ManagedLogHealth::default();
        let mut log = DiskLog::open(&root, &mut health)?;
        let moved = root.join("moved");
        std::fs::rename(&log.path, &moved)?;
        for _ in 0..3 {
            health.record(log.update(0, &[]).map(drop));
        }
        assert_eq!(health.failed_truncations, 3);
        assert_eq!(health.last_attempt_succeeded, Some(false));
        let failure = health.last_failure.unwrap();
        std::fs::rename(moved, &log.path)?;
        log.checked_file()?.set_len(CHECK_THRESHOLD + 1)?;
        assert!(log.update(0, &[])?);
        health.record(Ok(()));
        assert_eq!(health.successful_truncations, 1);
        assert_eq!(health.last_failure, Some(failure));
        assert_eq!(health.last_attempt_succeeded, Some(true));
        assert_eq!(log.checked_file()?.metadata()?.len(), 0);
        Ok(())
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn closed_output_preserves_binary_tail_even_when_disk_updates_fail() -> io::Result<()> {
        let fixture = tempfile::tempdir()?;
        let root = native::private_test_directory(fixture.path());
        let (capture, mut io) = Capture::open(&root)?;
        let health = capture.health();
        std::fs::remove_file(root.join(LOG_NAME))?;
        let bytes: Vec<u8> = (0..=255).chain(*b"\n\r\n").collect();
        io.stdout.take().unwrap().write_all(&bytes[..256])?;
        io.stderr.take().unwrap().write_all(&bytes[256..])?;
        assert_eq!(capture.finish(), bytes);
        let health = *health.lock().unwrap();
        assert_eq!(health.original_len, Some(bytes.len() as u64));
        assert!(health.failed_truncations > 0);
        assert_eq!(health.last_failure.unwrap().kind, io::ErrorKind::NotFound);
        Ok(())
    }

    #[test]
    fn capture_tail_retains_crash_line_and_counts_the_whole_stream() -> io::Result<()> {
        let fixture = tempfile::tempdir()?;
        let root = native::private_test_directory(fixture.path());
        let (mut capture, mut io) = Capture::open(&root)?;
        let health = capture.health();
        let writer = thread::spawn(move || -> io::Result<()> {
            io.stdout
                .take()
                .unwrap()
                .write_all(&vec![b'x'; CAPACITY * 3])?;
            io.stderr.take().unwrap().write_all(b"crash line\n")
        });
        let deadline = Instant::now() + Duration::from_secs(5);
        while !writer.is_finished() && Instant::now() < deadline {
            capture.drain();
            thread::yield_now();
        }
        let bytes = capture.finish();
        writer.join().unwrap()?;
        assert_eq!(bytes.len(), CAPACITY);
        assert!(bytes.ends_with(b"crash line\n"));
        assert_eq!(std::fs::read(root.join(LOG_NAME))?, bytes);
        let health = *health.lock().unwrap();
        assert!(health.successful_truncations > 0 && health.truncated);
        assert_eq!(health.failed_truncations, 0);
        assert_eq!(health.original_len, Some(CHECK_THRESHOLD * 3 + 11));
        assert_eq!(health.original_len, Some(health.observed_bytes));
        Ok(())
    }

    #[test]
    fn resetting_a_previous_generation_is_recorded_separately_from_stream_length() -> io::Result<()>
    {
        let fixture = tempfile::tempdir()?;
        let root = native::private_test_directory(fixture.path());
        native::create_private(&root.join(LOG_NAME))?.write_all(b"previous")?;
        let (capture, io) = Capture::open(&root)?;
        let health = capture.health();
        drop(io);
        assert!(capture.finish().is_empty());
        let health = *health.lock().unwrap();
        assert_eq!(health.successful_truncations, 1);
        assert_eq!(health.original_len, Some(0));
        assert!(!health.truncated);
        let diagnostic = health.diagnostic(&[]);
        assert_eq!(diagnostic.original_len(), None);
        assert!(diagnostic.is_truncated());
        Ok(())
    }

    #[test]
    fn inherited_writer_cannot_hold_exit_drain_open() -> io::Result<()> {
        let fixture = tempfile::tempdir()?;
        let root = native::private_test_directory(fixture.path());
        let (capture, mut io) = Capture::open(&root)?;
        let health = capture.health();
        io.stdout.as_mut().unwrap().write_all(b"last")?;
        #[cfg(unix)]
        let mut descendant = std::process::Command::new("/bin/sleep")
            .arg("3")
            .stdout(io.stdout.take().unwrap())
            .stderr(io.stderr.take().unwrap())
            .spawn()?;
        let started = Instant::now();
        let bytes = capture.finish();
        #[cfg(unix)]
        {
            let stopped = descendant.kill();
            descendant.wait()?;
            stopped?;
        }
        assert_eq!(bytes, b"last");
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(health.lock().unwrap().original_len, None);
        drop(io);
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
