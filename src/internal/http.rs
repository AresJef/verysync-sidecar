use super::{
    limits::*,
    redact::{DiagnosticKind, Payload, PayloadState},
};
use crate::{
    client::mutation_error, Error, ManagementEndpoint, ManagementTransport, RawResponse, Result,
};
use reqwest::header::HeaderMap;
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
            // Preserve wire headers and bytes even when a downstream crate
            // enables reqwest decoders through Cargo feature unification.
            .no_gzip()
            .no_brotli()
            .no_zstd()
            .no_deflate()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .connect_timeout(timeout.min(Duration::from_secs(5)))
            .timeout(timeout);
        let builder = transport.apply(
            builder,
            endpoint,
            crate::error::context!("Client::connect", Validate),
        )?;
        let (builder, base) = if let Some(socket) = endpoint.socket_path() {
            #[cfg(unix)]
            {
                (
                    builder.unix_socket(socket),
                    Url::parse("http://localhost/").map_err(|_| Error::InvalidInput {
                        reason: "internal socket base URL",
                        issue: crate::InputIssue::Format,
                        context: crate::error::context!("Client::connect", Validate),
                    })?,
                )
            }
            #[cfg(not(unix))]
            {
                let _ = socket;
                return Err(Error::UnsupportedTransport {
                    kind: crate::UnsupportedTransportKind::UnixSocketOnPlatform,
                    context: crate::error::context!("Client::connect", Validate),
                });
            }
        } else {
            let url = endpoint
                .http_url()
                .ok_or(Error::InvalidInput {
                    reason: "missing HTTP base URL",
                    issue: crate::InputIssue::Missing,
                    context: crate::error::context!("Client::connect", Validate),
                })?
                .clone();
            #[cfg(not(feature = "tls"))]
            if url.scheme() == "https" {
                return Err(Error::UnsupportedTransport {
                    kind: crate::UnsupportedTransportKind::TlsFeatureDisabled,
                    context: crate::error::context!("Client::connect", Validate),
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
    send_with_headers(
        operation,
        request,
        mutation,
        response_limit,
        ResponseMode::Checked(HeaderSelection::None),
        observe_headers,
    )
    .await
}

#[derive(Clone, Copy)]
pub(crate) enum HeaderSelection {
    None,
    All,
    ContentType,
    SetCookie,
}

#[derive(Clone, Copy)]
pub(crate) enum ResponseMode {
    Raw,
    Checked(HeaderSelection),
}

pub(crate) async fn send_with_headers(
    operation: &'static str,
    request: reqwest::RequestBuilder,
    mutation: bool,
    response_limit: usize,
    mode: ResponseMode,
    observe_headers: impl FnOnce(u16),
) -> Result<RawResponse> {
    let uncertain = |source| mutation_error(operation, mutation, source);
    begin_request();
    let mut response = request
        .send()
        .await
        .map_err(|error| uncertain(transport_error(operation, error)))?;
    let status = response.status().as_u16();
    let checked = validate_headers(response.headers());
    // Even a refused header block is evidence of an upstream reply.
    note_headers(status);
    let uncertain = |source: Error| {
        mutation_error(operation, mutation, source.observed(Some(status), false))
            .observed(Some(status), false)
    };
    observe_headers(status);
    checked.map_err(|failure| uncertain(failure.error(operation, status)))?;
    let selection = match mode {
        ResponseMode::Raw => HeaderSelection::All,
        ResponseMode::Checked(selection) if response.status().is_success() => selection,
        ResponseMode::Checked(_) => {
            // Complete refusals still go through the caller's status classifier
            // and completion observer. Never present a prefix as a full reply.
            let (payload, failure) = error_payload(operation, response, None, response_limit)
                .await
                .map_err(uncertain)?;
            if let Some(error) = failure {
                return Err(uncertain(error));
            }
            if !payload.is_body_complete() {
                let error = refusal(operation, status, payload);
                return Err(mutation_error(
                    operation,
                    mutation && !error.is_access_refused(),
                    error,
                ));
            }
            return Ok(RawResponse {
                status,
                headers: Vec::new(),
                body: payload.body_bytes.into_vec(),
            });
        }
    };
    let headers = selected_headers(selection, response.headers());
    // Hyper's exact body hint accounts for HEAD and bodyless statuses. A raw
    // Content-Length on those replies describes a different representation.
    let content_length =
        checked_length(operation, response.content_length(), response_limit).map_err(uncertain)?;
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|error| uncertain(body_error(operation, error, status)))?
    {
        append_chunk(operation, &mut body, &chunk, response_limit, content_length)
            .map_err(uncertain)?;
    }
    note_complete();
    Ok(RawResponse {
        status,
        headers,
        body,
    })
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum HeaderLimit {
    Count,
    Bytes,
}

impl HeaderLimit {
    pub(crate) fn error(self, operation: &'static str, status: u16) -> Error {
        let (resource, limit) = match self {
            Self::Count => (
                crate::LimitResource::ResponseHeaderCount,
                MAX_RESPONSE_HEADER_COUNT,
            ),
            Self::Bytes => (
                crate::LimitResource::ResponseHeaderBytes,
                MAX_RESPONSE_HEADER_BYTES,
            ),
        };
        Error::LimitExceeded {
            resource,
            limit,
            context: crate::ErrorContext::request(operation, crate::ErrorStage::Receive),
        }
        .observed(Some(status), false)
    }
}

// HTTP/1 retains hyper's stricter 100-slot parser. These independent limits
// apply to every parsed map, including every value of a repeated field.
pub(crate) fn validate_headers(headers: &HeaderMap) -> std::result::Result<(), HeaderLimit> {
    let mut count = 0usize;
    let mut bytes = 0usize;
    for (name, value) in headers.iter() {
        count = count
            .checked_add(1)
            .filter(|n| *n <= MAX_RESPONSE_HEADER_COUNT)
            .ok_or(HeaderLimit::Count)?;
        bytes = bytes
            .checked_add(name.as_str().len())
            .and_then(|n| n.checked_add(value.as_bytes().len()))
            .filter(|n| *n <= MAX_RESPONSE_HEADER_BYTES)
            .ok_or(HeaderLimit::Bytes)?;
    }
    Ok(())
}

// Only exchanges that parse GUI cookies select SetCookie explicitly.
fn selected_headers(selection: HeaderSelection, headers: &HeaderMap) -> Vec<(String, Vec<u8>)> {
    let only = match selection {
        HeaderSelection::All => None,
        HeaderSelection::ContentType => Some(reqwest::header::CONTENT_TYPE),
        HeaderSelection::SetCookie => Some(reqwest::header::SET_COOKIE),
        HeaderSelection::None => return Vec::new(),
    };
    headers
        .iter()
        .filter(|(name, _)| only.as_ref().is_none_or(|wanted| *name == wanted))
        .map(|(name, value)| (name.as_str().to_owned(), value.as_bytes().to_vec()))
        .collect()
}

fn checked_length(
    operation: &'static str,
    length: Option<u64>,
    limit: usize,
) -> Result<Option<usize>> {
    length
        .map(|n| {
            usize::try_from(n)
                .ok()
                .filter(|size| *size <= limit)
                .ok_or(Error::LimitExceeded {
                    limit,
                    resource: crate::LimitResource::ResponseBodyBytes,
                    context: crate::ErrorContext::request(operation, crate::ErrorStage::Receive),
                })
        })
        .transpose()
}

fn append_chunk(
    operation: &'static str,
    body: &mut Vec<u8>,
    chunk: &[u8],
    limit: usize,
    length: Option<usize>,
) -> Result<()> {
    let ceiling = length.unwrap_or(limit).min(limit);
    if body.len() > ceiling || chunk.len() > ceiling - body.len() {
        return Err(Error::LimitExceeded {
            limit: ceiling,
            resource: crate::LimitResource::ResponseBodyBytes,
            context: crate::ErrorContext::request(operation, crate::ErrorStage::Receive),
        });
    }
    let needed = body.len() + chunk.len();
    if needed > body.capacity() {
        let target = needed.max(body.capacity().saturating_mul(2)).min(ceiling);
        body.try_reserve_exact(target - body.len())
            .map_err(|source| Error::TaskFailed {
                source: Some(crate::OpaqueError::new(
                    source,
                    crate::ErrorCategory::LocalSystem,
                )),
                context: crate::ErrorContext::request(operation, crate::ErrorStage::Receive),
            })?;
    }
    body.extend_from_slice(chunk);
    Ok(())
}

async fn error_payload(
    operation: &'static str,
    mut response: reqwest::Response,
    secrets: Option<&[&str]>,
    response_limit: usize,
) -> Result<(Payload, Option<Error>)> {
    let original = response.content_length();
    if response_limit < MAX_RESPONSE_DIAGNOSTIC_BYTES {
        checked_length(operation, original, response_limit)?;
    }
    let mut prefix = Vec::new();
    let kind = DiagnosticKind::Response;
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                let observed = (prefix.len() as u64).saturating_add(chunk.len() as u64);
                let take = chunk
                    .len()
                    .min(MAX_RESPONSE_DIAGNOSTIC_BYTES - prefix.len());
                append_chunk(
                    operation,
                    &mut prefix,
                    &chunk[..take],
                    response_limit.min(MAX_RESPONSE_DIAGNOSTIC_BYTES),
                    None,
                )?;
                if take < chunk.len()
                    || prefix.len() == MAX_RESPONSE_DIAGNOSTIC_BYTES
                        && original != Some(prefix.len() as u64)
                {
                    return Ok((
                        Payload::partial(
                            kind,
                            &prefix,
                            observed,
                            original,
                            PayloadState::Truncated,
                        ),
                        None,
                    ));
                }
            }
            Ok(None) => {
                note_complete();
                return Ok((Payload::capture(kind, &prefix, secrets), None));
            }
            Err(source) => {
                return Ok((
                    Payload::partial(
                        kind,
                        &prefix,
                        prefix.len() as u64,
                        original,
                        PayloadState::Incomplete,
                    ),
                    Some(body_error(operation, source, response.status().as_u16())),
                ))
            }
        }
    }
}

pub(crate) fn pure_os_error(error: &std::io::Error) -> Option<&std::io::Error> {
    error.get_ref().is_none().then_some(error)
}

#[derive(Default)]
pub(crate) struct ObservedHeaders(std::sync::Mutex<(Option<u16>, bool)>);

impl ObservedHeaders {
    pub(crate) fn observe_headers(&self, status: u16) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = (Some(status), false);
    }

    pub(crate) fn complete(&self) {
        let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        state.1 = state.0.is_some();
    }

    pub(crate) fn snapshot(&self) -> (Option<u16>, bool) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

tokio::task_local! {
    static WAIT_HEADERS:ObservedHeaders;
}
// A preceding identity read must not supply the next request's status.
pub(crate) fn begin_request() {
    clear_wait_headers();
}
fn clear_wait_headers() {
    let _ = WAIT_HEADERS
        .try_with(|slot| *slot.0.lock().unwrap_or_else(|error| error.into_inner()) = (None, false));
}
pub(crate) fn note_headers(status: u16) {
    super::retry::observe_headers(status);
    let _ = WAIT_HEADERS.try_with(|slot| slot.observe_headers(status));
}
pub(crate) fn note_complete() {
    clear_wait_headers();
}
pub(crate) fn observed_wait<T>(
    wait: impl std::future::Future<Output = Result<T>>,
) -> impl std::future::Future<Output = Result<T>> {
    // Keep nested workflow state off the caller stack across deadline scopes.
    let wait = Box::pin(wait);
    WAIT_HEADERS.scope(ObservedHeaders::default(), async move {
        wait.await.map_err(|error| {
            let (status, complete) = WAIT_HEADERS.with(ObservedHeaders::snapshot);
            if error.http_status().is_none()
                && (error.is_timeout()
                    || error.is_cancelled()
                    || matches!(error.operation_cause(), Error::Transport { .. }))
            {
                error.observed(status, complete)
            } else {
                error
            }
        })
    })
}

pub(crate) async fn refused_download(
    operation: &'static str,
    response: reqwest::Response,
    keys: Option<&[&str]>,
) -> Result<Error> {
    let status = response.status().as_u16();
    validate_headers(response.headers()).map_err(|failure| failure.error(operation, status))?;
    let (payload, secondary) =
        error_payload(operation, response, keys, MAX_RESPONSE_DIAGNOSTIC_BYTES).await?;
    Ok(refusal(operation, status, payload).secondary(secondary))
}

fn refusal(operation: &'static str, status: u16, payload: Payload) -> Error {
    let complete = payload.is_body_complete();
    let response = crate::ResponseDiagnostic::partial(status, payload);
    let context = crate::ErrorContext::request(operation, crate::ErrorStage::Receive);
    let error = match status {
        401 => Error::Authentication { status, context },
        403 => Error::AccessDenied { response, context },
        _ => Error::Http { response, context },
    };
    error.observed(Some(status), complete)
}

pub(crate) fn body_error(operation: &'static str, error: reqwest::Error, status: u16) -> Error {
    network_error(operation, error, crate::ErrorStage::Receive).observed(Some(status), false)
}

pub(crate) fn transport_error(operation: &'static str, error: reqwest::Error) -> Error {
    network_error(operation, error, crate::ErrorStage::Dispatch)
}

fn network_error(
    operation: &'static str,
    error: reqwest::Error,
    stage: crate::ErrorStage,
) -> Error {
    #[cfg(feature = "tls")]
    let tls = crate::client::certificate_rejection(&error);
    #[cfg(not(feature = "tls"))]
    let tls = false;
    let timeout = error.is_timeout();
    let source = crate::OpaqueError::network(error, tls);
    let context = crate::ErrorContext::request(operation, stage);
    if timeout {
        return Error::Timeout {
            operation,
            source: Some(source),
            context,
        };
    }
    let error = Error::Transport {
        operation,
        source,
        context,
    };
    if tls {
        Error::TlsCertificateRejected {
            source: Box::new(error),
            context: crate::ErrorContext::request(operation, crate::ErrorStage::Verify),
        }
    } else {
        error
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
        return Err(Error::InvalidArtifact { reason:
            "source must be HTTPS or literal loopback HTTP without credentials, query or fragment", source:None,kind:crate::ArtifactKind::Archive, context:crate::error::context!("Client::connect",Verify) });
    }
    Ok(())
}

#[cfg(feature = "download")]
pub(crate) fn download_client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .no_gzip()
        .no_brotli()
        .no_zstd()
        .no_deflate()
        .retry(reqwest::retry::never())
        .connect_timeout(Duration::from_secs(5))
        .read_timeout(Duration::from_secs(30))
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| transport_error("build download client", e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::header::HeaderValue;

    #[test]
    fn duplicate_header_limits_and_consumer_selection() {
        let mut headers = HeaderMap::new();
        for _ in 0..128 {
            headers.append("x", HeaderValue::from_static("test"));
        }
        assert_eq!(validate_headers(&headers), Ok(()));
        headers.append("x", HeaderValue::from_static("test"));
        assert_eq!(validate_headers(&headers), Err(HeaderLimit::Count));
        headers.clear();
        headers.insert("x", HeaderValue::from_bytes(&vec![b'a'; 65535]).unwrap());
        assert_eq!(validate_headers(&headers), Ok(()));
        headers.insert("x", HeaderValue::from_bytes(&vec![b'a'; 65536]).unwrap());
        assert_eq!(validate_headers(&headers), Err(HeaderLimit::Bytes));
        headers.clear();
        headers.append("set-cookie", HeaderValue::from_static("a=b"));
        headers.append("set-cookie", HeaderValue::from_static("c=d"));
        headers.append("content-type", HeaderValue::from_static("image/png"));
        assert_eq!(selected_headers(HeaderSelection::All, &headers).len(), 3);
        assert_eq!(
            selected_headers(HeaderSelection::SetCookie, &headers).len(),
            2
        );
        assert_eq!(
            selected_headers(HeaderSelection::ContentType, &headers).len(),
            1
        );
        assert!(selected_headers(HeaderSelection::None, &headers).is_empty());
    }

    #[test]
    fn stream_growth_respects_spare_capacity_and_length() {
        assert!(checked_length("read system status", Some(u64::MAX), 4096).is_err());
        let mut body = Vec::with_capacity(16);
        let start = body.as_ptr();
        for size in [1, 2, 5, 8] {
            append_chunk(
                "read system status",
                &mut body,
                &vec![1; size],
                30,
                Some(24),
            )
            .unwrap();
            assert_eq!(body.capacity(), 16);
            assert_eq!(body.as_ptr(), start);
        }
        append_chunk("read system status", &mut body, &[1], 30, Some(24)).unwrap();
        assert_eq!(body.capacity(), 24);
        assert!(append_chunk("read system status", &mut body, &[1; 14], 30, None).is_err());
        assert_eq!(body.len(), 17);
    }

    #[test]
    fn io_leaf_must_not_expose_a_dynamic_payload() {
        let os = std::io::Error::from_raw_os_error(2);
        assert_eq!(pure_os_error(&os).unwrap().raw_os_error(), Some(2));
        assert!(pure_os_error(&std::io::Error::other(os)).is_none());
    }

    #[tokio::test]
    async fn diagnostic_stream_retains_only_four_kib() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = crate::internal::test_net::bind_loopback_excluding_default_async()
            .await
            .unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let server = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0; 1024];
            assert!(stream.read(&mut request).await.unwrap() > 0);
            stream
                .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 8192\r\n\r\n")
                .await
                .unwrap();
            stream.write_all(&[b'a'; 8192]).await.unwrap();
        };
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let (_, response) = tokio::join!(server, client.get(url).send());
        let response = response.unwrap();
        let (payload, error) = error_payload(
            "read diagnostic",
            response,
            Some(&[]),
            MAX_RESPONSE_DIAGNOSTIC_BYTES,
        )
        .await
        .expect("read diagnostic prefix");
        assert!(error.is_none());
        assert!(payload.is_truncated());
        assert_eq!(payload.body_bytes.into_vec().capacity(), 4096);
    }
}
