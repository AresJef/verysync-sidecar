//! Private input and fixed diagnostics for hosts borrowing an existing instance.
use serde::de::{Error as _, MapAccess, Visitor};
use serde::Deserializer;
use std::fmt;
use std::future::Future;
use std::io::{self, Read, Write};
use std::process::ExitCode;
use verysync_sidecar::{ApiKey, ConnectOptions, DeviceId, Error, FolderId, ManagementEndpoint};

pub type HostResult<T = ()> = Result<T, &'static str>;

pub fn status(line: &'static str) -> HostResult {
    let mut output = io::stdout().lock();
    writeln!(output, "{line}")
        .and_then(|()| output.flush())
        .map_err(|_| "Output failed.")
}

pub fn diagnostic(error: Error) -> &'static str {
    match error {
        Error::Authentication { .. } => "Authentication failed.",
        Error::IdentityMismatch { .. } => "Device mismatch.",
        _ => "Request failed.",
    }
}

struct ConnectionFields {
    allow_folder: bool,
}

impl<'de> Visitor<'de> for ConnectionFields {
    type Value = (ConnectOptions, Option<FolderId>);

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a connection object")
    }

    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
        let mut endpoint = None;
        let mut key = None;
        let mut device = None;
        let mut folder = None;
        while let Some(name) = map.next_key::<String>()? {
            let slot = match name.as_str() {
                "endpoint" => &mut endpoint,
                "api_key" => &mut key,
                "expected_device_id" => &mut device,
                "folder_id" if self.allow_folder => &mut folder,
                _ => return Err(M::Error::custom("Unexpected field.")),
            };
            if slot.is_some() {
                return Err(M::Error::custom("Duplicate field."));
            }
            *slot = Some(map.next_value::<String>()?);
        }
        let endpoint = endpoint.ok_or_else(|| M::Error::missing_field("endpoint"))?;
        let key = key.ok_or_else(|| M::Error::missing_field("api_key"))?;
        let device = device.ok_or_else(|| M::Error::missing_field("expected_device_id"))?;
        let endpoint = ManagementEndpoint::http(&endpoint).map_err(M::Error::custom)?;
        let key = ApiKey::new(&key).map_err(M::Error::custom)?;
        let device = DeviceId::parse(&device).map_err(M::Error::custom)?;
        let folder = folder
            .as_deref()
            .map(FolderId::parse)
            .transpose()
            .map_err(M::Error::custom)?;
        Ok((
            ConnectOptions::new(endpoint, key).expected_device_id(device),
            folder,
        ))
    }
}

fn read_connection(allow_folder: bool) -> Option<(ConnectOptions, Option<FolderId>)> {
    const LIMIT: u64 = 64 * 1024;
    let mut input = String::new();
    // Require EOF so a second record cannot be mistaken for trailing whitespace.
    io::stdin()
        .lock()
        .take(LIMIT + 1)
        .read_to_string(&mut input)
        .ok()?;
    if input.len() > LIMIT as usize {
        return None;
    }
    let mut lines = input.lines();
    let mut json = serde_json::Deserializer::from_str(lines.next()?);
    let connection = json
        .deserialize_map(ConnectionFields { allow_folder })
        .ok()?;
    json.end().ok()?;
    lines
        .all(|line| line.trim().is_empty())
        .then_some(connection)
}

pub async fn run<F: Future<Output = HostResult>>(
    usage: &'static str,
    allow_folder: bool,
    host: impl FnOnce(ConnectOptions, Option<FolderId>) -> F,
) -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let result = match args.next() {
        Some(arg) if arg == "--help" && args.next().is_none() => status(usage),
        None => match read_connection(allow_folder) {
            Some((options, folder)) => host(options, folder).await,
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
