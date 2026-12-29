//! Share private input parsing and fixed status messages across the host examples.
//! Borrowed hosts read one JSON line and check the expected device. Keep the input
//! out of logs. The service uses the loopback and stop helpers independently.
use serde::de::{value::MapAccessDeserializer, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};
use std::future::Future;
use std::io::{self, BufRead, Read, Write};
use std::process::ExitCode;
use tokio::sync::oneshot;
use verysync_sidecar::sync::{EventCursor, EventSource, EventStreamPolicy};
use verysync_sidecar::{ApiKey, ConnectOptions, DeviceId, Error, FolderId, ManagementEndpoint};

/// Host outcomes contain only public diagnostics.
pub type HostResult<T = ()> = Result<T, &'static str>;

/// Write and flush one public status message.
///
/// # Errors
///
/// Returns an error if writing or flushing standard output fails.
pub fn status(line: &str) -> HostResult {
    let mut output = io::stdout().lock();
    writeln!(output, "{line}")
        .and_then(|()| output.flush())
        .map_err(|_| "Output failed.")
}

/// Translate private SDK errors into fixed messages.
pub fn diagnostic(error: Error) -> &'static str {
    match error {
        Error::Authentication { .. } => "Authentication failed.",
        Error::IdentityMismatch { .. } => "Device mismatch.",
        _ => "Request failed.",
    }
}

/// Require an explicit HTTP loopback address and nonzero port.
pub fn loopback_endpoint(address: &str) -> Option<ManagementEndpoint> {
    let (scheme, authority) = address.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("http") {
        return None;
    }
    // Require a literal IP and port before URL parsing can normalize the input.
    let socket = authority
        .strip_suffix('/')
        .unwrap_or(authority)
        .parse::<std::net::SocketAddr>()
        .ok()?;
    if !socket.ip().is_loopback() || socket.port() == 0 {
        return None;
    }
    ManagementEndpoint::http(address).ok()
}

/// Failure to start or read the stop listener.
pub const INPUT_FAILED: &str = "Stop input failed.";

// A blocked reader must never hold the engine or delay runtime exit.
/// Listen for stop or EOF independently of the Tokio runtime.
///
/// # Errors
///
/// Returns an error if the input thread cannot start.
pub fn stop_listener() -> HostResult<oneshot::Receiver<io::Result<()>>> {
    let (sender, receiver) = oneshot::channel();
    std::thread::Builder::new()
        .spawn(move || {
            let _ = sender.send(read_stop());
        })
        .map_err(|_| INPUT_FAILED)?;
    Ok(receiver)
}

fn read_stop() -> io::Result<()> {
    let mut input = io::stdin().lock();
    let mut line = String::new();
    loop {
        line.clear();
        let count = input.by_ref().take(4097).read_line(&mut line)?;
        if count > 4096 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        if count == 0 || line.trim() == "stop" {
            return Ok(());
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResumeAfter {
    engine_started_at: String,
    last_id: u64,
}

// Derived structs also accept positional arrays. Require JSON objects here.
struct Object<T>(std::marker::PhantomData<T>);

impl<'de, T: Deserialize<'de>> Visitor<'de> for Object<T> {
    type Value = T;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("an object")
    }

    fn visit_map<M: MapAccess<'de>>(self, map: M) -> Result<T, M::Error> {
        T::deserialize(MapAccessDeserializer::new(map))
    }
}

fn resume<'de, D: Deserializer<'de>>(input: D) -> Result<Option<ResumeAfter>, D::Error> {
    input
        .deserialize_map(Object(std::marker::PhantomData))
        .map(Some)
}

// Optional fields may be omitted, but an explicit null is invalid.
fn folder<'de, D: Deserializer<'de>>(input: D) -> Result<Option<String>, D::Error> {
    String::deserialize(input).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Connection {
    endpoint: String,
    api_key: String,
    expected_device_id: String,
    #[serde(default, deserialize_with = "folder")]
    folder_id: Option<String>,
    #[serde(default, deserialize_with = "resume")]
    resume_after: Option<ResumeAfter>,
}

fn connection(require_eof: bool) -> Option<(ConnectOptions, DeviceId, Connection)> {
    const LIMIT: u64 = 64 * 1024;
    let mut input = String::new();
    let mut reader = io::stdin().lock().take(LIMIT + 1);
    if require_eof {
        reader.read_to_string(&mut input).ok()?;
    } else {
        reader.read_line(&mut input).ok()?;
    }
    if input.len() > LIMIT as usize {
        return None;
    }
    let mut lines = input.lines();
    let mut json = serde_json::Deserializer::from_str(lines.next()?);
    let fields: Connection = json
        .deserialize_map(Object(std::marker::PhantomData))
        .ok()?;
    json.end().ok()?;
    if lines.any(|line| !line.trim().is_empty()) {
        return None;
    }
    let endpoint = loopback_endpoint(&fields.endpoint)?;
    let key = ApiKey::new(&fields.api_key).ok()?;
    let device = DeviceId::parse(&fields.expected_device_id).ok()?;
    let options = ConnectOptions::new(endpoint, key).expected_device_id(device.clone());
    Some((options, device, fields))
}

/// Read one diagnostic request through EOF.
pub fn diagnosis() -> Option<(ConnectOptions, Option<FolderId>)> {
    let (options, _, fields) = connection(true)?;
    if fields.resume_after.is_some() {
        return None;
    }
    let folder = fields
        .folder_id
        .as_deref()
        .map(FolderId::parse)
        .transpose()
        .ok()?;
    Some((options, folder))
}

/// Read one subscription request and leave stdin open for stop.
pub fn events() -> Option<(
    ConnectOptions,
    (
        verysync_sidecar::sync::ManagementEventSource,
        EventStreamPolicy,
    ),
)> {
    let (options, device_id, fields) = connection(false)?;
    if fields.folder_id.is_some() {
        return None;
    }
    let policy = EventStreamPolicy::default().reconnect_attempts(1).ok()?;
    let cursor = fields
        .resume_after
        .map(|saved| {
            EventCursor::new(
                EventSource::Standard,
                device_id,
                Some(saved.engine_started_at),
                saved.last_id,
            )
        })
        .transpose()
        .ok()?;
    let source =
        verysync_sidecar::sync::ManagementEventSource::new(EventSource::Standard, cursor).ok()?;
    Some((options, (source, policy)))
}

/// Handle command-line usage and exit codes for a borrowed connection.
pub async fn run<T, F: Future<Output = HostResult>>(
    usage: &'static str,
    read_connection: fn() -> Option<(ConnectOptions, T)>,
    host: impl FnOnce(ConnectOptions, T) -> F,
) -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let result = match args.next() {
        Some(arg) if arg == "--help" && args.next().is_none() => status(usage),
        None => match read_connection() {
            Some((options, extra)) => host(options, extra).await,
            None => return invalid_input(),
        },
        _ => return invalid_input(),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}

fn invalid_input() -> ExitCode {
    eprintln!("Invalid input.");
    ExitCode::from(2)
}
