//! Connect to an already enabled Local-API endpoint.
//!
//! Build [LocalApiConnectOptions] for the selected HTTP or HTTPS address.
//! Supply the device ID you expect and call [LocalApiClient::connect].
//! For GUI API-key access, use [crate::Client] instead. Neither connection
//! owns the process. A successful handshake grants no additional rights.
//!
//! Read [LocalApiClient::folders] for a summary or use
//! [LocalApiClient::folder_configuration] for the licensed full document.
//! Keep license refusals separate from missing data. If a write loses its
//! reply, read the same folder on the same device before considering a change.
//!
//! See [local api](https://github.com/AresJef/verysync-sidecar/blob/v0.3.0/docs/public/local-api.md),
//! [events](https://github.com/AresJef/verysync-sidecar/blob/v0.3.0/docs/public/events.md).
use super::{Connection, RequestAuthorization};
use crate::{
    DeviceId, EngineVersion, Error, InstanceInfo, ManagementEndpoint, ManagementTransport,
    RawRequest, RawResponse, RequestEffect, Result, SystemStatus, VersionCompatibility,
    VersionPolicy, BASELINE_ENGINE_VERSION,
};
use std::{fmt, sync::Arc, time::Duration};
mod actions;
mod common;
mod control;
mod index_events;
pub use actions::{
    LocalApiExitAcknowledgement, LocalApiExitAction, LocalApiUpgradeAcknowledgement,
};
mod writes;
pub use common::{
    LocalApiHardware, LocalApiHistoryFilter, LocalApiHistoryPage, LocalApiHistoryRecord,
};
pub use control::{LocalApiFolder, LocalApiPeer, LocalApiScanAcknowledgement};
pub use writes::LocalApiFolderCollectionUpdate;

#[derive(Clone)]
struct NativeLocalPolicy;
impl RequestAuthorization for NativeLocalPolicy {
    fn authorize(&self, request: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        request
    }
}

/// Explicit HTTP(S) endpoint and limits for an already enabled native Local-API.
///
/// The fixed core applies its own transport/enable/license conditions. GUI keys
/// are not required by the observed enabled loopback reads and are never sent
/// by this connection. Construction makes no request or configuration change.
#[derive(Clone, Debug)]
pub struct LocalApiConnectOptions {
    endpoint: ManagementEndpoint,
    expected_device_id: Option<DeviceId>,
    version_policy: VersionPolicy,
    timeout: Duration,
    response_limit: usize,
    transport: ManagementTransport,
}
impl LocalApiConnectOptions {
    /// Select an explicit HTTP(S) endpoint; the fixed core rejects Unix sockets
    /// before reading the Local-API enabled flag. No default address is chosen.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the endpoint is not HTTP(S).
    pub fn new(endpoint: ManagementEndpoint) -> Result<Self> {
        if endpoint.http_url().is_none() {
            return Err(Error::InvalidInput {
                reason: "native Local-API requires an explicit HTTP(S) endpoint",
                issue: crate::InputIssue::Format,
                context: crate::error::context!(
                    "LocalApiConnectOptions::new",
                    Validate,
                    Some("endpoint")
                ),
            });
        }
        Ok(Self {
            endpoint,
            expected_device_id: None,
            version_policy: VersionPolicy::default(),
            timeout: Duration::from_secs(10),
            response_limit: 1024 * 1024,
            transport: ManagementTransport::default(),
        })
    }
    /// Require an out-of-band identity during the read-only connection handshake.
    pub fn expected_device_id(mut self, identity: DeviceId) -> Self {
        self.expected_device_id = Some(identity);
        self
    }
    /// Explicitly permit an unvalidated version, without promoting its features.
    pub fn version_policy(mut self, policy: VersionPolicy) -> Self {
        self.version_policy = policy;
        self
    }
    /// Bound each complete HTTP response with a nonzero deadline.
    pub fn request_timeout(mut self, timeout: crate::NonZeroTimeout) -> Self {
        self.timeout = timeout.as_duration();
        self
    }
    /// Bound buffered responses in bytes.
    pub fn response_limit(mut self, limit: crate::ResponseLimit) -> Self {
        self.response_limit = limit.get();
        self
    }
    /// Select explicit connection trust/proxy policy; ambient proxies are unused.
    pub fn transport(mut self, transport: ManagementTransport) -> Self {
        self.transport = transport;
        self
    }
}

/// Native Local-API connection, separate from GUI-key management and ownership.
///
/// Clones share this connection and its write lock. A separate GUI client
/// has its own lock. Requests carry no GUI API key, and the engine can refuse
/// individual licensed routes even after a successful connection.
/// The client performs no activation, download, startup, discovery or license change.
/// Native enable, loopback and commercial conditions remain distinct. A reported
/// identity is compared out of band only when the caller supplies an expected ID.
#[derive(Clone)]
pub struct LocalApiClient {
    connection: Connection<NativeLocalPolicy>,
    instance: InstanceInfo,
}
impl fmt::Debug for LocalApiClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalApiClient")
            .field("endpoint_kind", &self.connection.endpoint_kind)
            .field("compatibility", &self.instance.compatibility)
            .finish_non_exhaustive()
    }
}
impl LocalApiClient {
    /// Read native version and identity without supplying a GUI key or changing
    /// settings. Disabled Local-API is not silently enabled or retried. A 404 is
    /// not automatically interpreted as a missing commercial entitlement.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if negotiation fails, `IncompatibleVersion` for a
    /// rejected engine version or `IdentityMismatch` for a different device.
    pub async fn connect(options: LocalApiConnectOptions) -> Result<Self> {
        crate::error::at_entry!("LocalApiClient::connect", async move {
            crate::error::require_runtime(crate::error::context!(
                "LocalApiClient::connect",
                Preflight
            ))?;
            let (http, base) = crate::internal::http::EndpointClientConfig {
                endpoint: &options.endpoint,
                timeout: options.timeout,
                transport: &options.transport,
            }
            .build()?;
            let connection = Connection {
                http,
                base,
                key: NativeLocalPolicy,
                response_limit: options.response_limit,
                mutation_lock: Arc::new(tokio::sync::Mutex::new(())),
                endpoint_kind: options.endpoint.kind(),
                endpoint: options.endpoint,
                timeout: options.timeout,
                version_policy: options.version_policy,
                transport: options.transport,
            };
            let version: EngineVersion = connection
                .get_json("read Local-API version", "rest/localapi/system/version")
                .await?;
            let compatibility = if version.version == BASELINE_ENGINE_VERSION {
                VersionCompatibility::ValidatedBaseline
            } else if options.version_policy == VersionPolicy::AllowUnverified {
                VersionCompatibility::Unverified
            } else {
                return Err(Error::IncompatibleVersion {
                    actual: connection.transport.version_diagnostic(&version.version),
                    context: crate::error::context!("LocalApiClient::connect", Verify),
                });
            };
            let status: SystemStatus = connection
                .get_json("read Local-API identity", "rest/localapi/system/status")
                .await?;
            if let Some(expected) = options.expected_device_id {
                if expected != status.device_id {
                    return Err(Error::IdentityMismatch {
                        expected,
                        actual: status.device_id,
                        context: crate::error::context!("LocalApiClient::connect", Verify),
                    });
                }
            }
            Ok(Self {
                connection,
                instance: InstanceInfo {
                    device_id: status.device_id,
                    version,
                    compatibility,
                },
            })
        })
        .await
    }
    /// Borrow the exact endpoint; no endpoint discovery or fallback is performed.
    pub fn endpoint(&self) -> &ManagementEndpoint {
        &self.connection.endpoint
    }
    /// Identity/version snapshot from the connection's read-only handshake.
    pub fn instance(&self) -> &InstanceInfo {
        &self.instance
    }
    /// Read fresh version metadata without silently revising handshake policy.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn version(&self) -> Result<EngineVersion> {
        crate::error::at_entry!("LocalApiClient::version", async move {
            self.connection
                .get_json("read Local-API version", "rest/localapi/system/version")
                .await
        })
        .await
    }
    /// Read fresh native status and reject a changed instance identity.
    /// Missing metrics remain absent; this does not prove transfer completion.
    ///
    /// # Errors
    ///
    /// Returns `IdentityMismatch` if the responding device differs from the connected device.
    /// Transport and response decoding errors also propagate.
    pub async fn system_status(&self) -> Result<SystemStatus> {
        crate::error::at_entry!("LocalApiClient::system_status", async move {
            let status: SystemStatus = self
                .connection
                .get_json("read Local-API status", "rest/localapi/system/status")
                .await?;
            if status.device_id != self.instance.device_id {
                return Err(Error::IdentityMismatch {
                    expected: self.instance.device_id.clone(),
                    actual: status.device_id,
                    context: crate::error::context!("LocalApiClient::system_status", Verify),
                });
            }
            Ok(status)
        })
        .await
    }
    /// Send bounded raw components beneath `rest/localapi/` on the selected
    /// endpoint. Components exclude that fixed prefix; native responses remain
    /// caller-interpreted. Potential writes serialize and recheck identity first.
    /// No request is retried, enabled, reversed or converted into a license grant.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the exchange fails and `LimitExceeded` if the response
    /// exceeds the configured bounds. After dispatch, a failed exchange for a
    /// `MayModify` request returns `MutationOutcomeUnknown`. Check the affected
    /// state before trying again. Inspect returned statuses before interpreting the body.
    pub async fn raw_request(&self, request: RawRequest) -> Result<RawResponse> {
        crate::error::at_entry!("LocalApiClient::raw_request", async move {
            self.send_guarded(request, crate::internal::http::ResponseMode::Raw)
                .await
        })
        .await
    }

    pub(super) async fn send_guarded(
        &self,
        request: RawRequest,
        mode: crate::internal::http::ResponseMode,
    ) -> Result<RawResponse> {
        let modifying = request.effect == RequestEffect::MayModify;
        let _guard = if modifying {
            Some(self.connection.mutation_lock.lock().await)
        } else {
            None
        };
        if modifying {
            self.system_status().await?;
        }
        self.send_request(request, mode).await
    }

    // Typed callers already hold any required mutation guard.
    pub(super) async fn send_raw(&self, request: RawRequest) -> Result<RawResponse> {
        use crate::internal::http::{HeaderSelection, ResponseMode};
        self.send_request(request, ResponseMode::Checked(HeaderSelection::None))
            .await
    }

    async fn send_request(
        &self,
        request: RawRequest,
        mode: crate::internal::http::ResponseMode,
    ) -> Result<RawResponse> {
        let modifying = request.effect == RequestEffect::MayModify;
        let mut url = self.connection.base.clone();
        url.path_segments_mut()
            .map_err(|_| Error::InvalidInput {
                reason: "Local-API URL cannot contain path segments",
                issue: crate::InputIssue::Format,
                context: crate::error::context!(
                    "LocalApiClient::raw_request",
                    Validate,
                    Some("request")
                ),
            })?
            .pop_if_empty()
            .extend(["rest", "localapi"])
            .extend(&request.components);
        if !request.query.is_empty() {
            url.query_pairs_mut().extend_pairs(&request.query);
        }
        let mut prepared = self
            .connection
            .http
            .request(request.method.http(), url)
            .headers(request.headers);
        if let Some(body) = request.body {
            prepared = prepared.body(body);
        }
        crate::internal::http::send_with_headers(
            "execute raw Local-API request",
            prepared,
            modifying,
            self.connection.response_limit,
            mode,
            |_| {},
        )
        .await
    }
}
