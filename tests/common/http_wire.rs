//! Loopback primitives for scripted responses and stateful HTTP witnesses.
use std::{io, net::Ipv4Addr, time::Duration};
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};

/// Let the OS allocate an isolated IPv4 loopback port.
pub async fn bind() -> io::Result<TcpListener> {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await
}

/// Capture headers including any body bytes received in the same read.
pub async fn headers(
    stream: &mut TcpStream,
    limit: usize,
    timeout: Duration,
) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut buffer = [0; 1024];
    while !bytes.windows(4).any(|part| part == b"\r\n\r\n") {
        let count = tokio::time::timeout(timeout, stream.read(&mut buffer)).await??;
        if count == 0 || bytes.len() + count > limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid bounded HTTP request",
            ));
        }
        bytes.extend_from_slice(&buffer[..count]);
    }
    Ok(bytes)
}

/// Stop exactly at the header boundary so cancellation probes can observe the next byte.
pub async fn exact_headers(stream: &mut TcpStream, limit: usize) -> io::Result<String> {
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        if bytes.len() == limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "oversized HTTP headers",
            ));
        }
        bytes.push(tokio::time::timeout(Duration::from_secs(5), stream.read_u8()).await??);
    }
    String::from_utf8(bytes).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}
