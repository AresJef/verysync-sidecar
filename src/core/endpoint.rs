//! Explicit management endpoints. Constructing one never contacts an instance.

use std::path::{Path, PathBuf};
use url::{Host, Url};

use crate::{Error, Result};

/// The transport and address category of an explicit management endpoint.
///
/// Classification is syntactic; it does not resolve DNS, probe a port, discover
/// a running program, or establish that an address is secure or reachable.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EndpointKind {
    /// A native Unix-domain socket path, supported by Unix client transports.
    UnixSocket,
    /// HTTP or HTTPS addressed to a literal loopback IP or `localhost`.
    LoopbackTcp,
    /// An explicitly supplied HTTP(S) address, including private LAN addresses.
    RemoteHttp,
}

/// An explicit target for a management connection.
///
/// There is no default address or automatic discovery. HTTP credentials belong
/// in connection authentication, not in the URL. A URL may include a reverse
/// proxy base path. No trailing slash is added to a supplied prefix.
#[derive(Clone, Eq, PartialEq)]
pub struct ManagementEndpoint(EndpointValue);
crate::internal::redact::private_debug!(ManagementEndpoint);

#[derive(Clone, Debug, Eq, PartialEq)]
enum EndpointValue {
    Socket(PathBuf),
    Http(Url, String),
}

impl ManagementEndpoint {
    /// Select an absolute native Unix socket path without opening it.
    ///
    /// The path is retained without conversion to a string. Whether the current
    /// platform can connect to Unix sockets is checked by the client transport.
    ///
    /// # Errors
    ///
    /// Currently infallible with a validated `LocalAbsolutePath`. Construction performs no I/O.
    pub fn unix_socket(path: crate::LocalAbsolutePath) -> Result<Self> {
        Ok(Self(EndpointValue::Socket(path.into_path_buf())))
    }

    /// Select an explicit HTTP or HTTPS base URL without making a request.
    ///
    /// Private network addresses are accepted. User information, query strings,
    /// fragments, control characters, and destination port zero are rejected.
    /// Invalid input is never included in the returned error.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the HTTP(S) base URL is malformed or contains credentials, a
    /// query, a fragment or port zero. Returns `LimitExceeded` when input exceeds its size
    /// budget.
    pub fn http(value: &str) -> Result<Self> {
        let context =
            || crate::error::context!("ManagementEndpoint::http", Validate, Some("value"));
        if value.len() <= crate::internal::limits::MAX_URL_BYTES && value.contains(['?', '#']) {
            return Err(Error::InvalidInput {
                reason: "management URL must not contain a query or fragment",
                issue: crate::InputIssue::Format,
                context: context(),
            });
        }
        let url = super::validated_url(value, &["http", "https"], context())?;
        Ok(Self(EndpointValue::Http(url, value.to_owned())))
    }

    /// Classify this explicit address without resolving or contacting it.
    pub fn kind(&self) -> EndpointKind {
        match &self.0 {
            EndpointValue::Socket(_) => EndpointKind::UnixSocket,
            EndpointValue::Http(url, _) => {
                let loopback = match url.host() {
                    Some(Host::Ipv4(ip)) => ip.is_loopback(),
                    Some(Host::Ipv6(ip)) => ip.is_loopback(),
                    Some(Host::Domain(host)) => host.eq_ignore_ascii_case("localhost"),
                    None => false,
                };
                if loopback {
                    EndpointKind::LoopbackTcp
                } else {
                    EndpointKind::RemoteHttp
                }
            }
        }
    }

    /// Borrow the exact native socket path, when this is a socket endpoint.
    pub fn socket_path(&self) -> Option<&Path> {
        match &self.0 {
            EndpointValue::Socket(path) => Some(path),
            EndpointValue::Http(..) => None,
        }
    }

    /// Borrow the original HTTP(S) spelling, including an omitted root slash.
    pub fn http_address(&self) -> Option<&str> {
        match &self.0 {
            EndpointValue::Http(_, address) => Some(address),
            EndpointValue::Socket(_) => None,
        }
    }

    /// Borrow the validated HTTP(S) base URL, when this is an HTTP endpoint.
    pub fn http_url(&self) -> Option<&Url> {
        match &self.0 {
            EndpointValue::Http(url, _) => Some(url),
            EndpointValue::Socket(_) => None,
        }
    }
}

/// A fixed destination port.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NonZeroPort(u16);

impl NonZeroPort {
    /// Reject port zero, which cannot identify a fixed destination.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the port is zero.
    pub fn new(port: u16) -> Result<Self> {
        crate::internal::validate::port(port).map_err(|failure| {
            super::out_of_range(
                failure,
                crate::error::context!("NonZeroPort::new", Validate, Some("port")),
            )
        })?;
        Ok(Self(port))
    }
    /// Return the numeric port in the range 1 through 65535.
    pub fn get(self) -> u16 {
        self.0
    }
}

#[test]
fn fixed_port_excludes_ephemeral_zero() {
    assert!(NonZeroPort::new(0).is_err());
    for port in [1, u16::MAX] {
        assert_eq!(NonZeroPort::new(port).unwrap().get(), port);
    }
}
