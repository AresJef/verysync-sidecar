//! Loopback primitives for scripted responses and stateful HTTP witnesses.
#[path = "net.rs"]
pub mod net;
use std::{io, time::Duration};
use tokio::{io::AsyncReadExt, net::TcpStream};

/// Return an already bound asynchronous listener.
pub use net::bind_loopback_excluding_default_async as bind;

async fn read_head(
    stream: &mut TcpStream,
    limit: usize,
    exact: bool,
) -> io::Result<Option<Vec<u8>>> {
    let mut bytes = Vec::new();
    let mut buffer = [0; 1024];
    loop {
        let size = if exact { 1 } else { buffer.len() };
        let n = match stream.read(&mut buffer[..size]).await {
            Ok(0) if bytes.is_empty() => return Ok(None),
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => n,
            Err(e) if bytes.is_empty() && net::is_client_disconnect(&e) => return Ok(None),
            Err(e) => return Err(e),
        };
        let start = bytes.len().saturating_sub(3);
        bytes.extend_from_slice(&buffer[..n]);
        if bytes.len() > limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "oversized HTTP frame",
            ));
        }
        if bytes[start..].windows(4).any(|w| w == b"\r\n\r\n") {
            return Ok(Some(bytes));
        }
    }
}

/// Capture headers and any coalesced body prefix.
///
/// # Errors
///
/// Returns an error if the header read fails, times out, exceeds the limit or ends early.
pub async fn headers(
    stream: &mut TcpStream,
    limit: usize,
    timeout: Duration,
) -> io::Result<Vec<u8>> {
    tokio::time::timeout(timeout, read_head(stream, limit, false))
        .await??
        .ok_or_else(|| io::ErrorKind::UnexpectedEof.into())
}

/// Leave the body unread for cancellation probes.
///
/// # Errors
///
/// Returns an error if the bounded header read fails, times out or yields incomplete or invalid UTF-8.
pub async fn exact_headers(stream: &mut TcpStream, limit: usize) -> io::Result<String> {
    let bytes = tokio::time::timeout(Duration::from_secs(5), read_head(stream, limit, true))
        .await??
        .ok_or(io::ErrorKind::UnexpectedEof)?;
    String::from_utf8(bytes).map_err(|_| io::ErrorKind::InvalidData.into())
}

/// None means the peer disconnected before starting a frame.
///
/// # Errors
///
/// Returns an error if the frame is malformed, truncated, oversized or cannot be read in time.
pub async fn request(
    stream: &mut TcpStream,
    limit: usize,
    timeout: Duration,
) -> io::Result<Option<Vec<u8>>> {
    tokio::time::timeout(timeout, read_request(stream, limit)).await?
}

async fn read_request(stream: &mut TcpStream, limit: usize) -> io::Result<Option<Vec<u8>>> {
    let Some(mut bytes) = read_head(stream, limit, false).await? else {
        return Ok(None);
    };
    let head = bytes.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    let invalid = io::ErrorKind::InvalidData;
    let mut lines = std::str::from_utf8(&bytes[..head - 4])
        .map_err(|_| invalid)?
        .split("\r\n");
    let first = lines.next().unwrap().split(' ').collect::<Vec<_>>();
    if !matches!(first.as_slice(), [method, path, "HTTP/1.1"]
        if !method.is_empty() && method.bytes().all(|byte|byte.is_ascii_uppercase())
            && path.starts_with('/') && !path.bytes().any(|byte|byte.is_ascii_control()))
    {
        return Err(invalid.into());
    }
    let mut length = None;
    for line in lines {
        let (key, value) = line.split_once(':').ok_or(invalid)?;
        if key.is_empty()
            || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || value
                .bytes()
                .any(|byte| byte.is_ascii_control() && byte != b'\t')
            || key.eq_ignore_ascii_case("transfer-encoding")
        {
            return Err(invalid.into());
        }
        if key.eq_ignore_ascii_case("content-length") {
            if length.is_some() || !value.trim().bytes().all(|b| b.is_ascii_digit()) {
                return Err(invalid.into());
            }
            length = Some(value.trim().parse::<usize>().map_err(|_| invalid)?);
        }
    }
    let total = head
        .checked_add(length.unwrap_or_default())
        .ok_or(invalid)?;
    if total > limit || bytes.len() > total {
        return Err(invalid.into());
    }
    let offset = bytes.len();
    bytes.resize(total, 0);
    stream.read_exact(&mut bytes[offset..]).await?;
    Ok(Some(bytes))
}

/// Split the validated HTTP frame at its first header boundary.
///
/// # Errors
///
/// Returns an error if the header terminator is missing or the headers contain invalid UTF-8.
pub fn parts(frame: &[u8]) -> std::io::Result<(&str, &[u8])> {
    let invalid = std::io::ErrorKind::InvalidData;
    let end = frame
        .windows(4)
        .position(|part| part == b"\r\n\r\n")
        .ok_or(invalid)?
        + 4;
    Ok((
        std::str::from_utf8(&frame[..end]).map_err(|_| invalid)?,
        &frame[end..],
    ))
}
