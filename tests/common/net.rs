//! Isolated test sockets only.
use std::{
    io,
    net::{Ipv4Addr, TcpListener},
};

/// Bind an isolated loopback listener.
pub fn bind_loopback_excluding_default() -> io::Result<TcpListener> {
    for _ in 0..16 {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        if !matches!(listener.local_addr()?.port(), 18886 | 21027) {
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

/// Convert the bound socket without releasing its port.
pub async fn bind_loopback_excluding_default_async() -> io::Result<tokio::net::TcpListener> {
    let socket = bind_loopback_excluding_default()?;
    socket.set_nonblocking(true)?;
    tokio::net::TcpListener::from_std(socket)
}

/// Only for child processes that cannot inherit a listener.
pub fn allocate_ephemeral_port_excluding_default() -> io::Result<u16> {
    Ok(bind_loopback_excluding_default()?.local_addr()?.port())
}

/// Only for child processes that cannot inherit a listener.
pub async fn allocate_ephemeral_port_excluding_default_async() -> io::Result<u16> {
    allocate_ephemeral_port_excluding_default()
}

/// Exclude both management and discovery defaults.
pub fn bind_udp_loopback() -> io::Result<std::net::UdpSocket> {
    for _ in 0..16 {
        let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        if !matches!(socket.local_addr()?.port(), 18886 | 21027) {
            return Ok(socket);
        }
    }
    Err(io::ErrorKind::AddrNotAvailable.into())
}
