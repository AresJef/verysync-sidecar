//! Transport primitives for HTTP witnesses. Each caller owns its fault policy.
use reqwest::{header::HeaderValue, Client, Method, RequestBuilder, Url};
use std::time::Duration;

/// Accept bounded requests and drain every connection on finish.
pub use crate::concurrent_http::ConcurrentHttpServer as Server;
/// Bind once and hand the same listener to the server.
pub use crate::http_wire::bind;
/// Capture only the header when the scenario must stream the body.
pub use crate::http_wire::exact_headers;

/// No automatic retries, proxy discovery or redirects on the upstream hop.
pub fn upstream(timeout: Duration) -> reqwest::ClientBuilder {
    Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .timeout(timeout)
}

/// Forward only to the caller's owned origin, preserving its authority.
pub fn forward(
    client: &Client,
    origin: &Url,
    method: Method,
    route: &Url,
    key: &HeaderValue,
) -> RequestBuilder {
    let mut url = origin.clone();
    url.set_path(route.path());
    url.set_query(route.query());
    client.request(method, url).header("X-API-Key", key.clone())
}

/// Split the validated HTTP frame at its first header boundary.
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
