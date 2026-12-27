//! Isolated test sockets only.
use std::{
    io,
    net::{Ipv4Addr, TcpListener},
};

/// Bind an isolated loopback listener.
///
/// # Errors
///
/// Returns an error if a suitable non-default loopback listener cannot be allocated.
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
///
/// # Errors
///
/// Returns an error if shutdown fails with any error other than `NotConnected`.
pub fn shutdown_best_effort(result: io::Result<()>) -> io::Result<()> {
    match result {
        Err(e) if e.kind() == io::ErrorKind::NotConnected => Ok(()),
        other => other,
    }
}

/// Convert the bound socket without releasing its port.
///
/// # Errors
///
/// Returns an error if the loopback listener cannot be bound or registered with Tokio.
pub async fn bind_loopback_excluding_default_async() -> io::Result<tokio::net::TcpListener> {
    let socket = bind_loopback_excluding_default()?;
    socket.set_nonblocking(true)?;
    tokio::net::TcpListener::from_std(socket)
}

/// Only for child processes that cannot inherit a listener.
///
/// # Errors
///
/// Returns an error if the temporary listener cannot be bound or its port cannot be read.
pub fn allocate_ephemeral_port_excluding_default() -> io::Result<u16> {
    Ok(bind_loopback_excluding_default()?.local_addr()?.port())
}

/// Only for child processes that cannot inherit a listener.
///
/// # Errors
///
/// Returns an error if the temporary listener cannot be bound or its port cannot be read.
pub async fn allocate_ephemeral_port_excluding_default_async() -> io::Result<u16> {
    allocate_ephemeral_port_excluding_default()
}

/// Exclude both management and discovery defaults.
///
/// # Errors
///
/// Returns an error if a suitable loopback UDP socket cannot be allocated.
pub fn bind_udp_loopback() -> io::Result<std::net::UdpSocket> {
    for _ in 0..16 {
        let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        if !matches!(socket.local_addr()?.port(), 18886 | 21027) {
            return Ok(socket);
        }
    }
    Err(io::ErrorKind::AddrNotAvailable.into())
}

use verysync_sidecar::{
    managed::{HttpLocalApiPolicy, LoopbackEndpoint, ManagedBindTarget, UnixLocalApiPolicy},
    ManagementEndpoint,
};

/// Reuse the private state socket or a validated loopback endpoint.
///
/// # Errors
///
/// Returns an error if the endpoint is neither the state socket nor a valid loopback endpoint.
pub fn managed_bind_target(
    state: &std::path::Path,
    endpoint: &ManagementEndpoint,
) -> verysync_sidecar::Result<ManagedBindTarget> {
    if endpoint.socket_path() == Some(state.join("gui.sock").as_path()) {
        return Ok(ManagedBindTarget::UnixSocket {
            local_api: UnixLocalApiPolicy::Preserve,
        });
    }
    Ok(ManagedBindTarget::LoopbackHttp {
        endpoint: LoopbackEndpoint::new(endpoint.clone())?,
        local_api: HttpLocalApiPolicy::Preserve,
    })
}
