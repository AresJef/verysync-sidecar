use crate::{
    client::mutation_error, Error, ManagementEndpoint, ManagementTransport, RawResponse, Result,
};
use std::net::IpAddr;
use std::time::Duration;
use url::{Host, Url};

pub(crate) struct EndpointClientConfig<'a> {
    pub(crate) endpoint: &'a ManagementEndpoint,
    pub(crate) timeout: Duration,
    pub(crate) transport: &'a ManagementTransport,
}
impl EndpointClientConfig<'_> {
    pub(crate) fn build(self) -> Result<(reqwest::Client, Url)> {
        let Self {
            endpoint,
            timeout,
            transport,
        } = self;
        let builder = crate::client::management_builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .connect_timeout(timeout.min(Duration::from_secs(5)))
            .timeout(timeout);
        let builder = transport.apply(builder, endpoint)?;
        let (builder, base) = if let Some(socket) = endpoint.socket_path() {
            #[cfg(unix)]
            {
                (
                    builder.unix_socket(socket),
                    Url::parse("http://localhost/").map_err(|_| Error::InvalidEndpoint {
                        reason: "internal socket base URL",
                    })?,
                )
            }
            #[cfg(not(unix))]
            {
                let _ = socket;
                return Err(Error::UnsupportedTransport {
                    transport: "Unix-domain sockets on this platform",
                });
            }
        } else {
            let url = endpoint
                .http_url()
                .ok_or(Error::InvalidEndpoint {
                    reason: "missing HTTP base URL",
                })?
                .clone();
            #[cfg(not(feature = "tls"))]
            if url.scheme() == "https" {
                return Err(Error::UnsupportedTransport {
                    transport: "HTTPS requires the tls feature",
                });
            }
            (builder, url)
        };
        let http = builder
            .build()
            .map_err(|e| transport_error("build management client", e))?;
        Ok((http, base))
    }
}
pub(crate) async fn send_bounded(
    operation: &'static str,
    request: reqwest::RequestBuilder,
    mutation: bool,
    response_limit: usize,
) -> Result<RawResponse> {
    send_bounded_with_status(operation, request, mutation, response_limit)
        .await
        .map_err(|failure| failure.error)
}

pub(crate) struct BoundedResponseFailure {
    pub(crate) status: Option<u16>,
    pub(crate) error: Error,
}

pub(crate) async fn send_bounded_with_status(
    operation: &'static str,
    request: reqwest::RequestBuilder,
    mutation: bool,
    response_limit: usize,
) -> std::result::Result<RawResponse, BoundedResponseFailure> {
    let mut status = None;
    send_bounded_reporting_headers(operation, request, mutation, response_limit, &mut status)
        .await
        .map_err(|error| BoundedResponseFailure { status, error })
}

pub(crate) async fn send_bounded_reporting_headers(
    operation: &'static str,
    request: reqwest::RequestBuilder,
    mutation: bool,
    response_limit: usize,
    response_status: &mut Option<u16>,
) -> Result<RawResponse> {
    send_bounded_observing_headers(operation, request, mutation, response_limit, |status| {
        *response_status = Some(status);
    })
    .await
}

pub(crate) async fn send_bounded_observing_headers(
    operation: &'static str,
    request: reqwest::RequestBuilder,
    mutation: bool,
    response_limit: usize,
    observe_headers: impl FnOnce(u16),
) -> Result<RawResponse> {
    let uncertain = |source| mutation_error(operation, mutation, source);
    let mut response = request
        .send()
        .await
        .map_err(|error| uncertain(transport_error(operation, error)))?;
    let status = response.status().as_u16();
    super::retry::observe_headers(status);
    observe_headers(status);
    let headers = response
        .headers()
        .iter()
        .map(|(name, value)| (name.as_str().to_owned(), value.as_bytes().to_vec()))
        .collect();
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|error| uncertain(transport_error(operation, error)))?
    {
        if chunk.len() > response_limit.saturating_sub(body.len()) {
            return Err(uncertain(Error::ResponseTooLarge {
                limit: response_limit,
            }));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(RawResponse {
        status,
        headers,
        body,
    })
}

pub(crate) fn transport_error(operation: &'static str, error: reqwest::Error) -> Error {
    if error.is_timeout() {
        Error::Timeout { operation }
    } else {
        Error::Transport {
            operation,
            source: error.without_url(),
        }
    }
}

pub(crate) fn validate_source(source: &Url) -> Result<()> {
    let loopback = match source.host() {
        Some(Host::Ipv4(ip)) => IpAddr::V4(ip).is_loopback(),
        Some(Host::Ipv6(ip)) => IpAddr::V6(ip).is_loopback(),
        _ => false,
    };
    if !(source.scheme() == "https" || source.scheme() == "http" && loopback)
        || source.host().is_none()
        || !source.username().is_empty()
        || source.password().is_some()
        || source.query().is_some()
        || source.fragment().is_some()
    {
        return Err(Error::DownloadRejected {reason:
            "source must be HTTPS or literal loopback HTTP without credentials, query or fragment",
        });
    }
    Ok(())
}

#[cfg(feature = "download")]
pub(crate) fn download_client(original: Url) -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .retry(reqwest::retry::never())
        .connect_timeout(Duration::from_secs(5))
        .read_timeout(Duration::from_secs(30))
        .no_proxy()
        .redirect(reqwest::redirect::Policy::custom(move |attempt| {
            let url = attempt.url();
            if attempt.previous().len() < 4
                && url.scheme() == original.scheme()
                && url.host_str() == original.host_str()
                && url.port_or_known_default() == original.port_or_known_default()
                && validate_source(url).is_ok()
            {
                attempt.follow()
            } else {
                attempt.stop()
            }
        }))
        .build()
        .map_err(|e| transport_error("build download client", e))
}
