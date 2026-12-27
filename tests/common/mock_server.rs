//! Scripted loopback HTTP exchanges with bounded request capture and wire observations.

pub use std::time::Duration;

pub use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[path = "http_wire.rs"]
pub mod http_wire;
use tokio::task::JoinHandle;
pub use verysync_sidecar::{
    ApiKey, Client, ConnectOptions, Error, ManagementEndpoint, VersionCompatibility, VersionPolicy,
};

// Return false only for a peer that abandoned its response.
fn wrote(result: std::io::Result<()>) -> std::io::Result<bool> {
    match result {
        Ok(()) => Ok(true),
        Err(error) if http_wire::net::is_client_disconnect(&error) => Ok(false),
        Err(error) => Err(error),
    }
}

/// Result shared by synthetic clients and server tasks.
pub type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;
/// The watcher accepted a connection beyond the scripted exchanges.
#[derive(Debug)]
pub struct UnexpectedExtraRequest;

impl std::fmt::Display for UnexpectedExtraRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("observer sent an unexpected extra request")
    }
}

impl std::error::Error for UnexpectedExtraRequest {}

fn check_pending_connections(
    listener: tokio::net::TcpListener,
) -> TestResult<std::net::TcpListener> {
    let listener = listener.into_std()?;
    listener.set_nonblocking(true)?;
    match listener.accept() {
        Ok(_) => Err(UnexpectedExtraRequest.into()),
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => Ok(listener),
        Err(error) => Err(error.into()),
    }
}

/// Synthetic management credential.
pub const KEY: &str = "synthetic-transport-key";
/// Synthetic local device ID.
pub const ID: &str = "AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA";
/// A scripted HTTP response, with status zero indicating EOF.
pub struct Reply {
    /// HTTP status or zero for a dropped connection.
    pub status: u16,
    /// Exact bytes to write.
    pub body: Vec<u8>,
    /// Additional CRLF-terminated fields.
    pub headers: String,
    /// Wait before sending headers.
    pub delay: Duration,
}
impl Reply {
    fn declared_body_length(&self) -> Option<usize> {
        if let Some((_, value)) = self
            .headers
            .lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        {
            value.trim().parse().ok()
        } else {
            Some(self.body.len())
        }
    }

    /// Encode a successful JSON response.
    pub fn json(value: serde_json::Value) -> Self {
        Self {
            status: 200,
            body: serde_json::to_vec(&value).unwrap(),
            headers: String::new(),
            delay: Duration::ZERO,
        }
    }
}

#[derive(Clone, Default)]
/// Wire observations shared with the running server.
pub struct ScriptedWire(std::sync::Arc<std::sync::Mutex<ScriptedWireRows>>);

#[derive(Clone, Default)]
/// A consistent snapshot of observed requests and body writes.
pub struct ScriptedWireRows {
    /// Total received requests.
    pub requests: usize,
    /// Raw download responses in request order.
    pub bodies: Vec<ScriptedBody>,
}

#[derive(Clone, serde::Serialize)]
/// Progress of one raw download response.
pub struct ScriptedBody {
    /// One-based index across all requests.
    pub request_no: usize,
    /// Whether the client supplied a range.
    pub range_requested: bool,
    /// Status after a successful header write.
    pub status_written: Option<u16>,
    /// Parsed response length, if valid.
    pub declared_body_bytes: Option<usize>,
    /// Size of the synthetic payload.
    pub planned_body_bytes: usize,
    /// Bytes accepted by the socket.
    pub written_body_bytes: usize,
    /// Whether all declared bytes were written successfully.
    pub response_complete: Option<bool>,
}

impl ScriptedWire {
    fn received(&self, request: &str, reply: &Reply) -> Option<usize> {
        let mut rows = self.0.lock().unwrap();
        rows.requests += 1;
        let first = request.lines().next()?;
        if !first.starts_with("GET ") || !first.contains("/rest/f/api/raw/") {
            return None;
        }
        let index = rows.bodies.len();
        let request_no = rows.requests;
        rows.bodies.push(ScriptedBody {
            request_no,
            range_requested: request.lines().skip(1).any(|line| {
                line.split_once(':')
                    .is_some_and(|(name, _)| name.eq_ignore_ascii_case("range"))
            }),
            status_written: None,
            declared_body_bytes: reply.declared_body_length(),
            planned_body_bytes: reply.body.len(),
            written_body_bytes: 0,
            response_complete: None,
        });
        Some(index)
    }

    fn record(&self, index: Option<usize>, update: impl FnOnce(&mut ScriptedBody)) {
        if let Some(index) = index {
            update(&mut self.0.lock().unwrap().bodies[index]);
        }
    }

    async fn write_body(
        &self,
        index: Option<usize>,
        stream: &mut tokio::net::TcpStream,
        mut body: &[u8],
    ) -> std::io::Result<()> {
        if index.is_none() {
            return stream.write_all(body).await;
        }
        while !body.is_empty() {
            let count = stream.write(body).await?;
            if count == 0 {
                return Err(std::io::ErrorKind::WriteZero.into());
            }
            self.record(index, |row| row.written_body_bytes += count);
            body = &body[count..];
        }
        Ok(())
    }

    /// Copy the current wire observations.
    pub fn snapshot(&self) -> ScriptedWireRows {
        self.0.lock().unwrap().clone()
    }
}

/// Identity and start time for generation checks.
pub fn generation_status() -> Reply {
    Reply::json(serde_json::json!({"myID":ID,"startTime":"synthetic-generation"}))
}

// The scoped GET is bracketed by generation checks. Only a decoded readback
// leads to the independent application and runtime observations.
/// Bracket preference readback with generation and runtime observations.
pub fn preference_observation(current: Reply, runtime_reads: usize, decoded: bool) -> Vec<Reply> {
    let mut replies = vec![generation_status(), current, generation_status()];
    if decoded {
        replies.push(generation_status());
        for _ in 0..=runtime_reads {
            replies.push(Reply::json(serde_json::json!({"configInSync":true})));
        }
        replies.push(generation_status());
    }
    replies
}

/// Loopback server that consumes a fixed response script.
pub struct ScriptedServer {
    /// Observation handle available before joining.
    pub wire: ScriptedWire,
    /// Management URL including the synthetic prefix.
    pub base: String,
    task: Option<JoinHandle<TestResult<Vec<String>>>>,
}
/// One-based request number, ready signal and release receiver.
pub type ResponseBodyGate = (
    usize,
    tokio::sync::oneshot::Sender<()>,
    tokio::sync::oneshot::Receiver<()>,
);
impl ScriptedServer {
    /// Serve one response per expected request.
    ///
    /// # Errors
    ///
    /// Returns an error if the fixture cannot bind or inspect its loopback listener.
    pub async fn start(replies: Vec<Reply>) -> TestResult<Self> {
        Self::with_signal(replies, None).await
    }
    /// Notify the caller when a selected request arrives.
    ///
    /// # Errors
    ///
    /// Returns an error if the fixture cannot bind or inspect its loopback listener.
    pub async fn with_signal(
        replies: Vec<Reply>,
        signal: Option<(usize, tokio::sync::oneshot::Sender<()>)>,
    ) -> TestResult<Self> {
        Self::with_controls(replies, signal, None).await
    }
    /// Optionally pause a response mid-body to test client serialization.
    ///
    /// # Errors
    ///
    /// Returns an error if the fixture cannot bind or inspect its loopback listener.
    pub async fn with_controls(
        replies: Vec<Reply>,
        signal: Option<(usize, tokio::sync::oneshot::Sender<()>)>,
        body_gate: Option<ResponseBodyGate>,
    ) -> TestResult<Self> {
        Self::serve(replies, signal, body_gate, None, None).await
    }
    /// Hold a reply while accepting subsequent requests.
    ///
    /// # Errors
    ///
    /// Returns an error if the fixture cannot bind or inspect its loopback listener.
    pub async fn with_deferred_reply(
        replies: Vec<Reply>,
        deferred: ResponseBodyGate,
    ) -> TestResult<Self> {
        Self::serve(replies, None, None, Some(deferred), None).await
    }
    /// Reject additional requests until the client exits.
    ///
    /// # Errors
    ///
    /// Returns an error if the fixture cannot bind or inspect its loopback listener.
    pub async fn watch_for_extra_requests(
        replies: Vec<Reply>,
        client_exited: tokio::sync::oneshot::Receiver<()>,
    ) -> TestResult<Self> {
        Self::serve(replies, None, None, None, Some(client_exited)).await
    }
    async fn serve(
        replies: Vec<Reply>,
        mut signal: Option<(usize, tokio::sync::oneshot::Sender<()>)>,
        mut body_gate: Option<ResponseBodyGate>,
        mut deferred: Option<ResponseBodyGate>,
        client_exited: Option<tokio::sync::oneshot::Receiver<()>>,
    ) -> TestResult<Self> {
        let listener = http_wire::bind().await?;
        let base = format!("http://{}/prefix", listener.local_addr()?);
        let wire = ScriptedWire::default();
        let service_wire = wire.clone();
        let task = tokio::spawn(async move {
            let mut requests = Vec::new();
            let mut deferred_tasks = tokio::task::JoinSet::new();
            for reply in replies {
                let (mut stream, _) =
                    tokio::time::timeout(Duration::from_secs(5), listener.accept()).await??;
                let mut bytes =
                    http_wire::headers(&mut stream, 16 * 1024, Duration::from_secs(5)).await?;
                let header_end = bytes
                    .windows(4)
                    .position(|part| part == b"\r\n\r\n")
                    .ok_or("missing bounded header")?
                    + 4;
                let header = std::str::from_utf8(&bytes[..header_end])?;
                let length = header
                    .lines()
                    .filter_map(|line| line.split_once(':'))
                    .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                    .map(|(_, value)| value.trim().parse::<usize>())
                    .transpose()?
                    .unwrap_or(0);
                if length > 16 * 1024 - header_end {
                    return Err("synthetic request body too large".into());
                }
                while bytes.len() < header_end + length {
                    let mut buffer = [0; 1024];
                    let count =
                        tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buffer))
                            .await??;
                    if count == 0 {
                        return Err("synthetic body ended early".into());
                    }
                    bytes.extend_from_slice(&buffer[..count]);
                }
                let request = String::from_utf8(bytes)?;
                let body_index = service_wire.received(&request, &reply);
                requests.push(request);
                if signal
                    .as_ref()
                    .is_some_and(|(index, _)| *index == requests.len())
                {
                    if let Some((_, sender)) = signal.take() {
                        let _ = sender.send(());
                    }
                }
                tokio::time::sleep(reply.delay).await;
                if reply.status == 0 {
                    // Close the connection after reading the request without a reply.
                    service_wire.record(body_index, |row| row.response_complete = Some(false));
                    continue;
                }
                let default_length = if reply.headers.lines().any(|line| {
                    line.split_once(':')
                        .is_some_and(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                }) {
                    String::new()
                } else {
                    format!("Content-Length: {}\r\n", reply.body.len())
                };
                let head = format!(
                    "HTTP/1.1 {} Test\r\n{default_length}Connection: close\r\n{}\r\n",
                    reply.status, reply.headers
                );
                // A deliberate timeout may close the client before this write.
                if deferred
                    .as_ref()
                    .is_some_and(|(index, _, _)| *index == requests.len())
                {
                    let (_, ready, release) = deferred.take().ok_or("deferred reply absent")?;
                    let _ = ready.send(());
                    let service_wire = service_wire.clone();
                    deferred_tasks.spawn(async move {
                        tokio::time::timeout(Duration::from_secs(5), release).await??;
                        if !wrote(stream.write_all(head.as_bytes()).await)? {
                            service_wire
                                .record(body_index, |row| row.response_complete = Some(false));
                            return Ok(());
                        }
                        service_wire
                            .record(body_index, |row| row.status_written = Some(reply.status));
                        let result = service_wire
                            .write_body(body_index, &mut stream, &reply.body)
                            .await;
                        service_wire.record(body_index, |row| {
                            row.response_complete = Some(
                                result.is_ok()
                                    && row.declared_body_bytes == Some(row.written_body_bytes),
                            )
                        });
                        wrote(result)?;
                        Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
                    });
                    continue;
                }
                let header_ok = wrote(stream.write_all(head.as_bytes()).await)?;
                service_wire.record(body_index, |row| {
                    row.status_written = header_ok.then_some(reply.status);
                    row.response_complete = Some(false);
                });
                if body_gate
                    .as_ref()
                    .is_some_and(|(index, _, _)| *index == requests.len())
                {
                    let (_, ready, competitor) = body_gate.take().ok_or("body gate absent")?;
                    let split = reply.body.len() / 2;
                    let prefix_ok = wrote(
                        service_wire
                            .write_body(body_index, &mut stream, &reply.body[..split])
                            .await,
                    )?;
                    let _ = ready.send(());
                    tokio::time::timeout(Duration::from_secs(5), competitor).await??;
                    // This is a bounded transport ordering assertion, not a
                    // profiler timing/performance threshold. The first body is
                    // deliberately incomplete while a clone is polled.
                    if tokio::time::timeout(Duration::from_millis(200), listener.accept())
                        .await
                        .is_ok()
                    {
                        return Err(
                            "clone sent another request before the prior profile body completed"
                                .into(),
                        );
                    }
                    let result = service_wire
                        .write_body(body_index, &mut stream, &reply.body[split..])
                        .await;
                    service_wire.record(body_index, |row| {
                        row.response_complete = Some(
                            header_ok
                                && prefix_ok
                                && result.is_ok()
                                && row.declared_body_bytes == Some(row.written_body_bytes),
                        )
                    });
                    wrote(result)?;
                } else {
                    let result = service_wire
                        .write_body(body_index, &mut stream, &reply.body)
                        .await;
                    service_wire.record(body_index, |row| {
                        row.response_complete = Some(
                            header_ok
                                && result.is_ok()
                                && row.declared_body_bytes == Some(row.written_body_bytes),
                        )
                    });
                    wrote(result)?;
                }
            }
            while let Some(observed) = deferred_tasks.join_next().await {
                observed??;
            }
            if let Some(client_exited) = client_exited {
                tokio::select! {
                    biased;
                    accepted = listener.accept() => {
                        accepted?;
                        return Err(UnexpectedExtraRequest.into());
                    }
                    exited = client_exited => exited?,
                }
                // Completion can precede Tokio readiness for an already queued connection.
                let listener = check_pending_connections(listener)?;
                // A loopback connect can also complete before the kernel enqueues it.
                // Cross the same listener with a known peer before ending observation.
                let listener = tokio::net::TcpListener::from_std(listener)?;
                let address = listener.local_addr()?;
                tokio::time::timeout(Duration::from_secs(5), async {
                    let (marker, (_, peer)) = tokio::try_join!(
                        tokio::net::TcpStream::connect(address),
                        listener.accept()
                    )?;
                    if peer != marker.local_addr()? {
                        return Err(UnexpectedExtraRequest.into());
                    }
                    TestResult::Ok(())
                })
                .await??;
                check_pending_connections(listener)?;
            }
            Ok(requests)
        });
        Ok(Self {
            base,
            task: Some(task),
            wire,
        })
    }
    /// Connect with the synthetic key and prefixed endpoint.
    ///
    /// # Errors
    ///
    /// Returns an error if the synthetic endpoint or key fails validation.
    pub fn options(&self) -> verysync_sidecar::Result<ConnectOptions> {
        Ok(ConnectOptions::new(
            ManagementEndpoint::http(&self.base)?,
            ApiKey::new(KEY)?,
        ))
    }
    /// Join the worker and return every recorded request.
    ///
    /// # Errors
    ///
    /// Returns an error if the worker is unavailable, fails to join or reports a script failure.
    pub async fn finish(mut self) -> TestResult<Vec<String>> {
        self.task
            .take()
            .ok_or("synthetic server already joined")?
            .await?
    }
}
impl Drop for ScriptedServer {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

/// Return version metadata including extension fields.
pub fn version(value: &str) -> Reply {
    Reply::json(
        serde_json::json!({"version":value,"os":"synthetic-os","arch":"synthetic-arch","vendorExtension":{"preserved":true}}),
    )
}

/// Return the fixed local device identity.
pub fn identity() -> Reply {
    Reply::json(serde_json::json!({"myID":ID}))
}

/// Return the supported Linux engine version.
pub fn linux_version() -> Reply {
    Reply::json(serde_json::json!({"version":"v2.33.2","os":"linux","arch":"amd64"}))
}

impl Reply {
    /// Return a chosen status with an empty JSON object.
    pub fn status(status: u16) -> Self {
        Self {
            status,
            ..Self::json(serde_json::json!({}))
        }
    }
}

/// Full native configuration for read-modify-write scenarios.
pub fn complete_configuration_fixture() -> serde_json::Value {
    serde_json::json!({
        "version":37,
        "options":{"keepTemporariesH":24,"progressUpdateIntervalS":5,
            "maxFolderConcurrency":0,"maxDialConcurrent":0,"maxConcurrentIncomingRequestKiB":0,
            "setLowPriority":true,"disableSystemSleepOnSync":false,"futureSecret":KEY},
        "defaults":{
            "folder":{"label":"","paused":false,"rescanIntervalS":3600,"fsWatcherEnabled":true,"secretKey":KEY},
            "device":{"name":"","addresses":["dynamic"],"compression":"metadata","paused":false,"futureSecret":KEY}
        },
        "folders":[{"id":"synthetic","label":KEY,"path":"C:\\Synthetic Data","paused":true}],
        "devices":[{"deviceID":ID,"name":"","addresses":["dynamic"],"compression":"metadata","paused":false}],
        "gui":{"apiKey":KEY},"ldap":{"address":KEY},"relayServer":{"private":KEY},
        "remoteIgnoredDevices":[],"futureRoot":{"private":KEY}
    })
}
