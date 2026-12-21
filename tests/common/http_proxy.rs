//! Transport primitives for HTTP witnesses. Each caller owns its fault policy.
use reqwest::{header::HeaderValue, Client, Method, RequestBuilder, Url};
use std::time::Duration;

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
