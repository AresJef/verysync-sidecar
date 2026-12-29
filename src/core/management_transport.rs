//! Per-connection trust and explicit proxy policy, without global state changes.
use crate::internal::limits::{MAX_TRUSTED_CERT_COUNT, MAX_TRUSTED_CERT_TOTAL_BYTES};
use crate::{Error, ManagementEndpoint, Result};
use std::fmt;

/// One explicitly selected HTTP(S) proxy. Ordinary Debug omits its address and
/// credentials. The library does not read proxy environment variables or PAC.
#[derive(Clone)]
pub struct ManagementProxy {
    wire: reqwest::Proxy,
    https: bool,
    authenticated: bool,
}
impl ManagementProxy {
    /// Select an HTTP(S) proxy authority with no user information, query,
    /// fragment, path prefix or zero port. Constructing this does not connect.
    /// HTTPS proxies require `tls`. Supply credentials separately.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the proxy URL is malformed or uses an unsupported scheme.
    /// Without `tls`, a valid HTTPS proxy returns `UnsupportedTransport` here,
    /// before any connection attempt.
    pub fn new(address: &str) -> Result<Self> {
        let endpoint = ManagementEndpoint::http(address).map_err(|error| {
            crate::core::validation_at(
                error,
                crate::error::context!("ManagementProxy::new", Validate, Some("address")),
            )
        })?;
        let url = endpoint.http_url().ok_or(Error::InvalidInput {
            reason: "management proxy requires HTTP(S)",
            issue: crate::InputIssue::Format,
            context: crate::error::context!("ManagementProxy::new", Validate, Some("address")),
        })?;
        if url.path() != "/" {
            return Err(Error::InvalidInput {
                reason: "management proxy must not have a path prefix",
                issue: crate::InputIssue::Format,
                context: crate::error::context!("ManagementProxy::new", Validate, Some("address")),
            });
        }
        let https = url.scheme() == "https";
        #[cfg(not(feature = "tls"))]
        if https {
            return Err(Error::UnsupportedTransport {
                kind: crate::UnsupportedTransportKind::HttpsProxyRequiresTls,
                context: crate::error::context!("ManagementProxy::new", Validate),
            });
        }
        let wire = reqwest::Proxy::all(url.as_str()).map_err(|_| Error::InvalidInput {
            reason: "invalid management proxy authority",
            issue: crate::InputIssue::Format,
            context: crate::error::context!("ManagementProxy::new", Validate, Some("address")),
        })?;
        Ok(Self {
            wire,
            https,
            authenticated: false,
        })
    }
    /// Supply Basic proxy authentication. Values are at most 4096 bytes without
    /// controls; a username cannot contain a colon. Credentials are not added
    /// to the target URL or target Authorization header. An HTTP proxy does not
    /// encrypt credentials on the proxy hop.
    ///
    /// # Errors
    ///
    /// Returns `LimitExceeded` for credentials longer than 4096 bytes per field.
    /// Returns `InvalidInput` for credentials that cannot be used for proxy authentication.
    pub fn basic_auth(mut self, username: &str, password: &str) -> Result<Self> {
        for (value, context, invalid) in [
            (
                username,
                crate::error::context!("ManagementProxy::basic_auth", Validate, Some("username")),
                username.contains(':') || username.chars().any(char::is_control),
            ),
            (
                password,
                crate::error::context!("ManagementProxy::basic_auth", Validate, Some("password")),
                password.chars().any(char::is_control),
            ),
        ] {
            const LIMIT: usize = 4096;
            if value.len() > LIMIT {
                return Err(Error::LimitExceeded {
                    resource: crate::LimitResource::CredentialBytes,
                    limit: LIMIT,
                    context,
                });
            }
            if invalid {
                return Err(Error::InvalidInput {
                    reason: "invalid proxy credentials",
                    issue: crate::InputIssue::Forbidden,
                    context,
                });
            }
        }
        self.wire = self.wire.basic_auth(username, password);
        self.authenticated = true;
        Ok(self)
    }
}
impl fmt::Debug for ManagementProxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManagementProxy")
            .field("https", &self.https)
            .field("authenticated", &self.authenticated)
            .finish_non_exhaustive()
    }
}

/// Per-connection management trust and proxy policy. Default policy uses normal
/// TLS verification and no proxy. Clones retain policy without changing the
/// environment, operating-system trust store or a process-wide client.
#[derive(Clone, Default)]
pub struct ManagementTransport {
    proxy: Option<ManagementProxy>,
    root_bytes: usize,
    #[cfg(feature = "tls")]
    roots: Vec<reqwest::tls::Certificate>,
}
impl ManagementTransport {
    /// Select one explicit proxy. HTTP uses forwarding and HTTPS uses CONNECT.
    /// The client does not fall back to a direct connection on proxy failure.
    pub fn proxy(mut self, proxy: ManagementProxy) -> Self {
        self.proxy = Some(proxy);
        self
    }
    /// Add a PEM bundle merged with normal platform roots. Each bundle must
    /// contain certificates and be at most one MiB; at most 64 additional roots
    /// are accepted across calls. PEM decoding and final TLS validation are
    /// separate; malformed DER can fail at connection construction. Certificate
    /// and hostname verification remain on. Requires `tls`; no system import.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for invalid PEM, `LimitExceeded` for excess trust material or
    /// `UnsupportedTransport` at configuration time for a PEM bundle without `tls`.
    pub fn trusted_certificates_pem(self, bytes: &[u8]) -> Result<Self> {
        let context = || {
            crate::error::context!(
                "ManagementTransport::trusted_certificates_pem",
                Validate,
                Some("bytes")
            )
        };
        self.check_root_budget(bytes.len(), context())?;
        if bytes.is_empty() {
            return Err(Error::InvalidInput {
                reason: "trusted PEM bundle must contain one byte to one MiB",
                issue: crate::InputIssue::Format,
                context: crate::error::context!(
                    "ManagementTransport::trusted_certificates_pem",
                    Validate,
                    Some("bytes")
                ),
            });
        }
        #[cfg(feature = "tls")]
        {
            let certificates = reqwest::tls::Certificate::from_pem_bundle(bytes).map_err(|_| {
                Error::InvalidInput {
                    reason: "trusted PEM certificate bundle cannot be decoded",
                    issue: crate::InputIssue::Format,
                    context: crate::error::context!(
                        "ManagementTransport::trusted_certificates_pem",
                        Validate,
                        Some("bytes")
                    ),
                }
            })?;
            self.with_roots(certificates, bytes.len(), context())
        }
        #[cfg(not(feature = "tls"))]
        {
            Err(Error::UnsupportedTransport {
                kind: crate::UnsupportedTransportKind::TrustedCertificatesRequireTls,
                context: crate::error::context!(
                    "ManagementTransport::trusted_certificates_pem",
                    Validate
                ),
            })
        }
    }
    /// Add one DER certificate, at most one MiB, to normal roots. Full trust-store
    /// validation occurs when the client is built. Hostname verification remains
    /// enabled. Requires `tls` and does not import into the operating system.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for an invalid certificate, `LimitExceeded` for excess trust
    /// material or `UnsupportedTransport` here for a DER certificate without `tls`.
    pub fn trusted_certificate_der(self, bytes: &[u8]) -> Result<Self> {
        let context = || {
            crate::error::context!(
                "ManagementTransport::trusted_certificate_der",
                Validate,
                Some("bytes")
            )
        };
        self.check_root_budget(bytes.len(), context())?;
        if bytes.is_empty() {
            return Err(Error::InvalidInput {
                reason: "trusted DER certificate must contain one byte to one MiB",
                issue: crate::InputIssue::Format,
                context: crate::error::context!(
                    "ManagementTransport::trusted_certificate_der",
                    Validate,
                    Some("bytes")
                ),
            });
        }
        #[cfg(feature = "tls")]
        {
            let certificate =
                reqwest::tls::Certificate::from_der(bytes).map_err(|_| Error::InvalidInput {
                    reason: "trusted DER certificate cannot be decoded",
                    issue: crate::InputIssue::Format,
                    context: crate::error::context!(
                        "ManagementTransport::trusted_certificate_der",
                        Validate,
                        Some("bytes")
                    ),
                })?;
            self.with_roots(vec![certificate], bytes.len(), context())
        }
        #[cfg(not(feature = "tls"))]
        {
            Err(Error::UnsupportedTransport {
                kind: crate::UnsupportedTransportKind::TrustedCertificatesRequireTls,
                context: crate::error::context!(
                    "ManagementTransport::trusted_certificate_der",
                    Validate
                ),
            })
        }
    }
    fn check_root_budget(&self, bytes: usize, context: crate::ErrorContext) -> Result<()> {
        if self.root_bytes.saturating_add(bytes) > MAX_TRUSTED_CERT_TOTAL_BYTES {
            return Err(Error::LimitExceeded {
                resource: crate::LimitResource::InputBytes,
                limit: MAX_TRUSTED_CERT_TOTAL_BYTES,
                context,
            });
        }
        const MAX_INPUT: usize = 1024 * 1024;
        if bytes > MAX_INPUT {
            return Err(Error::LimitExceeded {
                resource: crate::LimitResource::InputBytes,
                limit: MAX_INPUT,
                context,
            });
        }
        if self.root_count() >= MAX_TRUSTED_CERT_COUNT {
            return Err(Error::LimitExceeded {
                resource: crate::LimitResource::InputItems,
                limit: MAX_TRUSTED_CERT_COUNT,
                context,
            });
        }
        Ok(())
    }
    #[cfg(feature = "tls")]
    fn with_roots(
        mut self,
        certificates: Vec<reqwest::tls::Certificate>,
        bytes: usize,
        context: crate::ErrorContext,
    ) -> Result<Self> {
        if certificates.is_empty() {
            return Err(Error::InvalidInput {
                reason: "management transport requires additional roots",
                issue: crate::InputIssue::Format,
                context,
            });
        }
        if certificates.len() > MAX_TRUSTED_CERT_COUNT - self.roots.len() {
            return Err(Error::LimitExceeded {
                resource: crate::LimitResource::InputItems,
                limit: MAX_TRUSTED_CERT_COUNT,
                context,
            });
        }
        self.root_bytes += bytes;
        self.roots.extend(certificates);
        Ok(self)
    }
    fn root_count(&self) -> usize {
        #[cfg(feature = "tls")]
        {
            self.roots.len()
        }
        #[cfg(not(feature = "tls"))]
        {
            0
        }
    }
    pub(crate) fn private_proxy(&self) -> bool {
        self.proxy.as_ref().is_some_and(|p| p.authenticated)
    }
    pub(crate) fn version_diagnostic(&self, value: &str) -> crate::VersionDiagnostic {
        // A credentialed proxy can reflect even the encoded authentication
        // header into a free-form version response. Ordinary errors/Debug do
        // not need that untrusted text; callers can inspect explicit metadata.
        if self.private_proxy() {
            crate::VersionDiagnostic::capture(Some(crate::internal::redact::REDACTED_MARKER), None)
        } else {
            crate::VersionDiagnostic::capture(Some(value), Some(&[]))
        }
    }
    pub(crate) fn apply(
        &self,
        mut builder: reqwest::ClientBuilder,
        endpoint: &ManagementEndpoint,
        context: crate::ErrorContext,
    ) -> Result<reqwest::ClientBuilder> {
        if endpoint.socket_path().is_some() && (self.proxy.is_some() || self.root_count() != 0) {
            return Err(Error::InvalidInput {
                reason: "Unix management sockets do not use TCP proxy or TLS root settings",
                issue: crate::InputIssue::Format,
                context,
            });
        }
        if let Some(proxy) = &self.proxy {
            builder = builder.proxy(proxy.wire.clone());
        }
        #[cfg(feature = "tls")]
        if !self.roots.is_empty() {
            builder = builder.tls_certs_merge(self.roots.clone());
        }
        Ok(builder)
    }
}
impl fmt::Debug for ManagementTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManagementTransport")
            .field("proxy", &self.proxy)
            .field("additional_root_count", &self.root_count())
            .finish()
    }
}
