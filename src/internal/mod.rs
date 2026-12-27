pub(crate) mod callback;
pub(crate) mod fs_safe;
pub(crate) mod hex_digest;
pub(crate) mod http;
pub(crate) mod limits;
pub(crate) mod redact;
pub(crate) mod retry;
pub(crate) mod timestamps;
pub(crate) mod validate;
pub(crate) mod worker_pool;
pub(crate) mod workflow;

#[cfg(test)]
pub(crate) mod test_net {
    use std::{
        io,
        net::{Ipv4Addr, TcpListener},
    };

    /// Keep the socket leased outside both engine defaults.
    pub(crate) fn bind_loopback_excluding_default() -> io::Result<TcpListener> {
        for _ in 0..16 {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
            if !matches!(listener.local_addr()?.port(), 18886 | 21027) {
                return Ok(listener);
            }
        }
        Err(io::ErrorKind::AddrNotAvailable.into())
    }

    /// Register the same isolated socket with the current runtime.
    pub(crate) async fn bind_loopback_excluding_default_async(
    ) -> io::Result<tokio::net::TcpListener> {
        let listener = bind_loopback_excluding_default()?;
        listener.set_nonblocking(true)?;
        tokio::net::TcpListener::from_std(listener)
    }
}
