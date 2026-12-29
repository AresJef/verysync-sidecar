//! Send a management request when no typed operation covers the route.
//!
//! Build a [`RawRequest`] from individual path components and query values.
//! Select [`RequestEffect::MayModify`] for any route that can change state,
//! including a GET with side effects. Use [`RequestEffect::ReadOnly`] only
//! when you know the operation has no such effects.
//!
//! Submit it through [`Client::raw_request`](crate::Client::raw_request).
//! Inspect the status and body privately. If a write loses its reply, check
//! current state before deciding whether another submission is safe.
//!
//! See [operation results](https://github.com/AresJef/verysync-sidecar/blob/v0.3.0/docs/public/operation-results.md).

use crate::{internal::limits::*, Error, LimitResource, Result};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use std::fmt;

/// HTTP methods available through the selected management connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RawMethod {
    /// HTTP GET. Some upstream GET routes still modify state.
    Get,
    /// HTTP HEAD.
    Head,
    /// HTTP OPTIONS.
    Options,
    /// HTTP POST.
    Post,
    /// HTTP PUT.
    Put,
    /// HTTP PATCH.
    Patch,
    /// HTTP DELETE.
    Delete,
}
impl RawMethod {
    pub(crate) fn http(self) -> reqwest::Method {
        match self {
            Self::Get => reqwest::Method::GET,
            Self::Head => reqwest::Method::HEAD,
            Self::Options => reqwest::Method::OPTIONS,
            Self::Post => reqwest::Method::POST,
            Self::Put => reqwest::Method::PUT,
            Self::Patch => reqwest::Method::PATCH,
            Self::Delete => reqwest::Method::DELETE,
        }
    }
}

/// The caller's explicit declaration of an unmodeled operation's effects.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequestEffect {
    /// The caller has established that this specific operation only reads data.
    ReadOnly,
    /// The operation can modify state, including state-changing GET routes.
    MayModify,
}

/// A buffered request with structured relative path components and query values.
///
/// Components are encoded individually under the connection's selected base
/// path. They never supply a scheme, authority or independent URL. Debug omits
/// path/query/header/body values because those may contain credentials.
#[derive(Clone)]
pub struct RawRequest {
    pub(crate) method: RawMethod,
    pub(crate) components: Vec<String>,
    pub(crate) query: Vec<(String, String)>,
    pub(crate) headers: HeaderMap,
    pub(crate) body: Option<Vec<u8>>,
    pub(crate) effect: RequestEffect,
}
impl RawRequest {
    /// Choose a method, explicit path components and known request effects.
    ///
    /// Empty, control-containing and literal dot components are rejected. An
    /// empty component collection addresses the configured base path itself.
    /// Slashes and percent signs inside a component are encoded as data.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for an invalid path component or `LimitExceeded` above 64
    /// components or 8 KiB.
    pub fn new<S: Into<String>>(
        method: RawMethod,
        components: impl IntoIterator<Item = S>,
        effect: RequestEffect,
    ) -> Result<Self> {
        let mut parts = Vec::new();
        let mut bytes = 0usize;
        for (index, component) in components.into_iter().enumerate() {
            let context = || {
                crate::error::context!("RawRequest::new", Validate, Some("components"))
                    .detail(None, Some(index))
            };
            if index >= MAX_RAW_COMPONENTS {
                return Err(Error::LimitExceeded {
                    resource: LimitResource::RawComponents,
                    limit: MAX_RAW_COMPONENTS,
                    context: context(),
                });
            }
            let part = component.into();
            bytes = bytes.saturating_add(part.len());
            if bytes > MAX_RAW_COMPONENTS_BYTES {
                return Err(Error::LimitExceeded {
                    resource: LimitResource::InputBytes,
                    limit: MAX_RAW_COMPONENTS_BYTES,
                    context: context(),
                });
            }
            crate::internal::validate::raw_component(&part).map_err(|failure| {
                Error::InvalidInput {
                    issue: crate::InputIssue::Format,
                    reason: failure.detail,
                    context: context(),
                }
            })?;
            parts.push(part);
        }
        Ok(Self {
            method,
            components: parts,
            query: Vec::new(),
            headers: HeaderMap::new(),
            body: None,
            effect,
        })
    }
    /// Append one query parameter, encoding its name and value exactly once.
    ///
    /// # Errors
    ///
    /// Returns `LimitExceeded` above 128 pairs or 16 KiB of query data.
    pub fn query(mut self, name: impl Into<String>, value: impl Into<String>) -> Result<Self> {
        if self.query.len() >= MAX_RAW_QUERY_COUNT {
            return Err(Error::LimitExceeded {
                resource: LimitResource::InputItems,
                limit: MAX_RAW_QUERY_COUNT,
                context: crate::error::context!("RawRequest::query", Validate, Some("name")),
            });
        }
        let name = name.into();
        let value = value.into();
        let used: usize = self.query.iter().map(|(k, v)| k.len() + v.len()).sum();
        if used.saturating_add(name.len()).saturating_add(value.len()) > MAX_RAW_QUERY_BYTES {
            return Err(Error::LimitExceeded {
                resource: LimitResource::RawQueryBytes,
                limit: MAX_RAW_QUERY_BYTES,
                context: crate::error::context!("RawRequest::query", Validate, Some("value")),
            });
        }
        self.query.push((name, value));
        Ok(self)
    }
    /// Set an ordinary request header without overriding transport/authentication.
    ///
    /// Host, connection authentication and hop-by-hop/framing headers are
    /// protected. Header parsing rejects controls without echoing their values.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for malformed or reserved headers and `LimitExceeded` above 64
    /// headers or 16 KiB.
    pub fn header(mut self, name: &str, value: &str) -> Result<Self> {
        let previous = self.headers.get(name);
        if previous.is_none() && self.headers.len() >= MAX_RAW_HEADERS_COUNT {
            return Err(Error::LimitExceeded {
                resource: LimitResource::InputItems,
                limit: MAX_RAW_HEADERS_COUNT,
                context: crate::error::context!("RawRequest::header", Validate, Some("name")),
            });
        }
        let used: usize = self
            .headers
            .iter()
            .map(|(k, v)| k.as_str().len() + v.as_bytes().len())
            .sum();
        let retained = used - previous.map_or(0, |old| name.len() + old.as_bytes().len());
        if retained
            .saturating_add(name.len())
            .saturating_add(value.len())
            > MAX_RAW_HEADERS_BYTES
        {
            return Err(Error::LimitExceeded {
                resource: LimitResource::RawHeaderBytes,
                limit: MAX_RAW_HEADERS_BYTES,
                context: crate::error::context!("RawRequest::header", Validate, Some("value")),
            });
        }
        let name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| Error::InvalidInput {
            reason: "invalid raw request header name",
            issue: crate::InputIssue::Format,
            context: crate::error::context!("RawRequest::header", Validate, Some("name")),
        })?;
        if matches!(
            name.as_str(),
            "host"
                | "authorization"
                | "proxy-authorization"
                | "x-api-key"
                | "connection"
                | "proxy-connection"
                | "content-length"
                | "transfer-encoding"
                | "upgrade"
                | "keep-alive"
                | "te"
                | "trailer"
        ) {
            return Err(Error::InvalidInput {
                reason: "raw requests cannot override connection authentication, host or framing",
                issue: crate::InputIssue::Format,
                context: crate::error::context!("RawRequest::header", Validate, Some("name")),
            });
        }
        let mut value = HeaderValue::from_str(value).map_err(|_| Error::InvalidInput {
            reason: "invalid raw request header value",
            issue: crate::InputIssue::Format,
            context: crate::error::context!("RawRequest::header", Validate, Some("value")),
        })?;
        value.set_sensitive(true);
        self.headers.insert(name, value);
        Ok(self)
    }
    /// Supply an explicit buffered body. No file is opened or streamed implicitly.
    ///
    /// # Errors
    ///
    /// Returns `LimitExceeded` for a body over 16 MiB.
    pub fn body(mut self, bytes: Vec<u8>) -> Result<Self> {
        if bytes.len() > MAX_RAW_BODY_BYTES {
            return Err(Error::LimitExceeded {
                resource: LimitResource::RawBodyBytes,
                limit: MAX_RAW_BODY_BYTES,
                context: crate::error::context!("RawRequest::body", Validate, Some("bytes")),
            });
        }
        self.body = Some(bytes);
        Ok(self)
    }
    /// Encode a JSON value and select its JSON content type.
    ///
    /// # Errors
    ///
    /// Returns `EncodingFailed` if JSON serialization fails or `LimitExceeded` above 16 MiB.
    pub fn json_body(self, value: &serde_json::Value) -> Result<Self> {
        let context = || crate::error::context!("RawRequest::json_body", Validate, Some("value"));
        let mut buffer = crate::internal::validate::BoundedBuffer(Vec::new(), MAX_RAW_BODY_BYTES);
        serde_json::to_writer(&mut buffer, value).map_err(|source| {
            if source.is_io() {
                Error::LimitExceeded {
                    resource: LimitResource::RawBodyBytes,
                    limit: MAX_RAW_BODY_BYTES,
                    context: context(),
                }
            } else {
                Error::EncodingFailed {
                    source: crate::OpaqueError::new(source, crate::ErrorCategory::LocalSystem),
                    context: context(),
                }
            }
        })?;
        let mut request = self
            .header("Content-Type", "application/json")
            .map_err(|error| super::validation_at(error, context()))?;
        request.body = Some(buffer.0);
        Ok(request)
    }
}
impl fmt::Debug for RawRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RawRequest")
            .field("method", &self.method)
            .field("effect", &self.effect)
            .field("component_count", &self.components.len())
            .field("query_count", &self.query.len())
            .field("header_count", &self.headers.len())
            .field("body_bytes", &self.body.as_ref().map(Vec::len))
            .finish_non_exhaustive()
    }
}

/// A bounded raw HTTP response, without a typed business-success interpretation.
///
/// HTTP status, duplicate headers and exact body bytes remain available even
/// for upstream errors. Header/body values may contain secrets; Debug omits them.
#[derive(Clone)]
pub struct RawResponse {
    pub(crate) status: u16,
    pub(crate) headers: Vec<(String, Vec<u8>)>,
    pub(crate) body: Vec<u8>,
}
impl RawResponse {
    /// The actual upstream HTTP status, including non-success statuses.
    pub fn status(&self) -> u16 {
        self.status
    }
    /// Explicitly inspect exact bounded body bytes; no JSON envelope is inferred.
    pub fn body_bytes(&self) -> &[u8] {
        &self.body
    }
    /// Inspect headers with duplicate values and original value bytes preserved.
    pub fn headers(&self) -> impl Iterator<Item = (&str, &[u8])> {
        self.headers
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_slice()))
    }
}
impl fmt::Debug for RawResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RawResponse")
            .field("status", &self.status)
            .field("header_count", &self.headers.len())
            .field("body_bytes", &self.body.len())
            .finish_non_exhaustive()
    }
}
