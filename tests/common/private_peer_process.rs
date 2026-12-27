//! Owned Python peers. A borrowed LDAP handoff has no process owner.
use serde_json::Value;
use std::{
    fs::File,
    io::{BufRead, BufReader, Read, Write},
    path::Path,
    process::{Child, Command, Stdio},
    sync::mpsc,
    time::Duration,
};

/// Private service result.
pub type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;
const READY_LIMIT: u64 = 8192;
/// Upper bound for a single observation log.
pub const OBSERVATION_LIMIT: u64 = 8 * 1024 * 1024;

/// Own only the child spawned by this fixture.
pub struct PrivateServiceProcess {
    child: Option<Child>,
    reader: Option<std::thread::JoinHandle<()>>,
    exited_before_cleanup: Option<bool>,
}

impl PrivateServiceProcess {
    /// Launch with dedicated configuration and readiness pipes.
    ///
    /// # Errors
    ///
    /// Returns an error if the fixture log or child process cannot be opened.
    pub fn spawn(command: &mut Command, log: &Path) -> TestResult<Self> {
        let child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(File::create(log)?)
            .spawn()?;
        Ok(Self {
            child: Some(child),
            reader: None,
            exited_before_cleanup: None,
        })
    }

    /// Inspect the retained child for startup diagnostics.
    pub fn exited(&self) -> Option<bool> {
        self.exited_before_cleanup
    }

    /// Check readiness and reap the peer on failure.
    ///
    /// # Errors
    ///
    /// Returns an error if configuration delivery fails or the peer does not report readiness.
    pub fn ready(&mut self, configuration: &Value, protocol: &str) -> TestResult<Value> {
        let result = self.exchange(configuration, protocol);
        if let Err(error) = result {
            self.exited_before_cleanup = self
                .child
                .as_mut()
                .and_then(|child| child.try_wait().ok())
                .map(|status| status.is_some());
            if let Err(cleanup) = self.stop() {
                return Err(
                    format!("{error}. Private peer cleanup also failed with {cleanup}").into(),
                );
            }
            return Err(error);
        }
        result
    }

    fn exchange(&mut self, configuration: &Value, protocol: &str) -> TestResult<Value> {
        let child = self.child.as_mut().ok_or("private peer owner absent")?;
        let mut input = child.stdin.take().ok_or("private peer input absent")?;
        serde_json::to_writer(&mut input, configuration)?;
        input.write_all(b"\n")?;
        drop(input);
        let output = child.stdout.take().ok_or("private peer output absent")?;
        let (sender, receiver) = mpsc::sync_channel(1);
        let protocol = protocol.to_owned();
        self.reader = Some(std::thread::Builder::new().spawn(move || {
            let _ = sender.send(read_ready(output, &protocol));
        })?);
        let result = receiver.recv_timeout(Duration::from_secs(12))?;
        self.join_reader()?;
        result
    }

    fn join_reader(&mut self) -> TestResult {
        if let Some(reader) = self.reader.take() {
            reader
                .join()
                .map_err(|_| "private peer readiness reader failed")?;
        }
        Ok(())
    }

    /// Terminate and reap the owned child.
    ///
    /// # Errors
    ///
    /// Returns an error if the peer cannot be stopped or its exit cannot be confirmed.
    pub fn stop(&mut self) -> TestResult {
        if let Some(child) = self.child.as_mut() {
            if child.try_wait()?.is_none() {
                child.kill()?;
            }
            child.wait()?;
            self.child = None;
        }
        self.join_reader()
    }
}

impl Drop for PrivateServiceProcess {
    fn drop(&mut self) {
        if let Err(error) = self.stop() {
            eprintln!("Private peer cleanup failed with {error}");
        }
    }
}

/// Validate exactly one bounded readiness frame.
///
/// # Errors
///
/// Returns an error if the readiness record cannot be read or fails protocol validation.
pub fn read_ready(output: impl Read, protocol: &str) -> TestResult<Value> {
    let mut line = Vec::new();
    BufReader::new(output.take(READY_LIMIT + 1)).read_until(b'\n', &mut line)?;
    if line.len() as u64 > READY_LIMIT || !line.ends_with(b"\n") {
        return Err("private peer requires a bounded ready line".into());
    }
    let ready: Value = serde_json::from_slice(&line)?;
    if ready["protocol"] != protocol || ready["ready"] != true || ready["loopback_only"] != true {
        return Err("private peer readiness differs".into());
    }
    Ok(ready)
}

/// Read a bounded LDAP or management JSONL log.
///
/// # Errors
///
/// Returns an error if the observation log cannot be read or decoded.
pub fn observations(path: &Path) -> TestResult<Vec<Value>> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take(OBSERVATION_LIMIT + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > OBSERVATION_LIMIT {
        return Err("private peer observations exceeded the bound".into());
    }
    std::str::from_utf8(&bytes)?
        .lines()
        .map(|line| Ok(serde_json::from_str(line)?))
        .collect()
}
