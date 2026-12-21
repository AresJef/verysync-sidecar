//! Isolated test sockets only.
use std::{
    io,
    net::{Ipv4Addr, TcpListener},
};

/// Bind an isolated loopback listener.
pub fn bind_loopback_excluding_default() -> io::Result<TcpListener> {
    for _ in 0..16 {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        if listener.local_addr()?.port() != 18886 {
            return Ok(listener);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AddrNotAvailable,
        "no isolated port",
    ))
}

/// Recognize expected peer closure.
pub fn is_client_disconnect(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::UnexpectedEof
            | io::ErrorKind::NotConnected
    )
}

/// Only for fixture sockets after observing peer closure.
pub fn shutdown_best_effort(result: io::Result<()>) -> io::Result<()> {
    match result {
        Err(e) if e.kind() == io::ErrorKind::NotConnected => Ok(()),
        other => other,
    }
}
