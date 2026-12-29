//! Authenticated management connections, separate from process ownership.

mod auxiliary_control;
mod auxiliary_maintenance;
mod configuration_control;
mod control_identity;
#[cfg(feature = "tls")]
pub(crate) use control_identity::certificate_rejection;
mod control_preflight;
mod control_preview;
mod control_recovery;
mod core_logging;
mod default_versioning;
mod delivery;
mod device_control;
mod device_ignore;
mod device_recovery;
mod device_workflows;
mod directory_creation;
mod file_control;
mod file_mutation;
mod file_transfer;
mod folder_options;
mod folder_workflows;
mod gui_listener;
mod gui_preferences;
mod gui_resources;
mod hardware_control;
mod history_control;
mod ignore_control;
mod invitation_control;
mod ldap_control;
mod license_control;
#[path = "../local_api/mod.rs"]
pub mod local_api;
mod local_sync_control;
mod local_sync_workflows;
mod maintenance_control;
mod management_auth;
mod native_helpers;
mod network_control;
mod official_account_control;
mod preference_workflow;
mod recovery;
mod relay_control;
mod remote_management;
mod scan_control;
mod scheduling;
mod selective;
mod sync_observation;
mod transport_control;
mod upgrade_control;
mod verified_download;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize};
use url::Url;

pub(crate) use crate::internal::retry::retry_delay;
use crate::{
    ApiKey, CreateFolderOptions, DeviceId, Error, FolderConfig, FolderId, FolderPatch,
    FolderRemoval, FolderStatus, FolderUpdate, ManagementEndpoint, PathStyle, ResponseDiagnostic,
    Result, SystemStatus, BASELINE_ENGINE_VERSION,
};
use crate::{RawRequest, RawResponse, RequestEffect};

pub use control_identity::ControlIdentityObservation;
pub use control_preview::{
    SettingsChange, SettingsCommit, SettingsField, SettingsFieldChange, SettingsFieldResult,
    SettingsFieldState, SettingsPreview, SettingsStep, SettingsStepResult, SettingsTarget,
    SettingsValue,
};
pub use control_recovery::GuiListenerRecovery;
pub use device_recovery::{DeviceRemovalEffect, DeviceRemovalRecovery};

/// The policy applied to an engine version during connection.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum VersionPolicy {
    /// Accept only the fixed, validated baseline. This is the default.
    #[default]
    ValidatedOnly,
    /// Explicitly permit an unverified engine version for experimentation.
    ///
    /// This does not turn unverified operations or platforms into supported
    /// ones, and does not suppress authentication, identity, or schema errors.
    AllowUnverified,
}

/// Whether the connected engine matches the validated version baseline.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VersionCompatibility {
    /// The version is exactly the selected baseline.
    ValidatedBaseline,
    /// The caller explicitly permitted a version without acceptance evidence.
    Unverified,
}

/// Build metadata returned by the official version endpoint.
#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineVersion {
    /// The exact upstream version string, including its `v` prefix.
    #[serde(deserialize_with = "nonempty_metadata")]
    pub version: String,
    /// The upstream descriptive build string, if provided.
    pub long_version: Option<String>,
    /// The engine's own OS identifier, such as `darwin`, `windows`, or `linux`.
    #[serde(deserialize_with = "nonempty_metadata")]
    pub os: String,
    /// The engine's own architecture identifier, such as `amd64` or `arm64`.
    #[serde(deserialize_with = "nonempty_metadata")]
    pub arch: String,
    /// Other upstream fields, retained without inventing a schema for them.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}
crate::internal::redact::private_debug!(EngineVersion);

/// Identity and version observed during a connection handshake.
///
/// This is a snapshot, not a live status or evidence that any transfer finished.
#[derive(Clone)]
pub struct InstanceInfo {
    /// The identity read from the selected channel's status endpoint.
    pub device_id: DeviceId,
    /// The version read from the selected channel's version endpoint.
    pub version: EngineVersion,
    /// The version policy outcome, independent of feature/platform acceptance.
    pub compatibility: VersionCompatibility,
}
crate::internal::redact::private_debug!(InstanceInfo);

/// Explicit inputs for connecting to an already running management endpoint.
///
/// Connection performs reads only. It never launches a process, writes engine
/// settings, discovers another endpoint, or takes process ownership.
#[derive(Clone, Debug)]
pub struct ConnectOptions {
    pub(crate) endpoint: ManagementEndpoint,
    api_key: ApiKey,
    pub(crate) expected_device_id: Option<DeviceId>,
    version_policy: VersionPolicy,
    timeout: Duration,
    response_limit: usize,
    pub(crate) transport: crate::ManagementTransport,
}

impl ConnectOptions {
    /// Use the validated version policy, a ten-second request deadline, and a
    /// one-MiB management response limit. No ambient proxy is used.
    pub fn new(endpoint: ManagementEndpoint, api_key: ApiKey) -> Self {
        Self {
            endpoint,
            api_key,
            expected_device_id: None,
            version_policy: VersionPolicy::default(),
            timeout: Duration::from_secs(10),
            response_limit: 1024 * 1024,
            transport: crate::ManagementTransport::default(),
        }
    }

    /// Require an exact identity match in addition to management authentication.
    ///
    /// Without this option, the returned identity is parsed and exposed for the
    /// caller to inspect, but it has not been compared to an out-of-band ID.
    pub fn expected_device_id(mut self, identity: DeviceId) -> Self {
        self.expected_device_id = Some(identity);
        self
    }

    /// Select per-connection trust and an explicit HTTP(S) proxy. Default policy
    /// uses normal TLS verification and no ambient proxy. Credential reconnection
    /// and GUI reload reconciliation retain the selection.
    pub fn transport(mut self, transport: crate::ManagementTransport) -> Self {
        self.transport = transport;
        self
    }

    /// Select the explicit version policy for this connection.
    pub fn version_policy(mut self, policy: VersionPolicy) -> Self {
        self.version_policy = policy;
        self
    }

    /// Set a nonzero deadline covering each complete management response.
    pub fn request_timeout(mut self, timeout: crate::NonZeroTimeout) -> Self {
        self.timeout = timeout.as_duration();
        self
    }

    /// Set a nonzero maximum size for a buffered management response.
    pub fn response_limit(mut self, limit: crate::ResponseLimit) -> Self {
        self.response_limit = limit.get();
        self
    }
}

trait RequestAuthorization: Clone {
    fn preview_secret(&self) -> Option<&str> {
        None
    }
    fn authorize(&self, request: reqwest::RequestBuilder) -> reqwest::RequestBuilder;
}

impl RequestAuthorization for ApiKey {
    fn preview_secret(&self) -> Option<&str> {
        self.secret()
    }
    fn authorize(&self, request: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        request.header("X-API-Key", self.header())
    }
}

#[derive(Clone)]
struct Connection<Authorization = ApiKey> {
    http: reqwest::Client,
    base: Url,
    key: Authorization,
    response_limit: usize,
    mutation_lock: Arc<tokio::sync::Mutex<()>>,
    endpoint_kind: crate::EndpointKind,
    endpoint: ManagementEndpoint,
    timeout: Duration,
    version_policy: VersionPolicy,
    transport: crate::ManagementTransport,
}

/// An authenticated connection that does not own the engine process.
///
/// Borrow the operation family you need from this handle. Clones and borrowed
/// accessors share the authenticated connection and serialize writes through
/// the same lock. Separately connected clients and the native GUI can still
/// change the target between a check and a write.
///
/// Dropping or cloning this value never stops an engine. HTTP redirects and
/// transport-level retries are disabled. Credentials stay on the explicit endpoint.
/// GUI changes can repeat a read-only verification once during listener reload.
/// The default `tls` feature validates HTTPS certificates normally.
#[derive(Clone)]
pub struct Client {
    connection: Connection,
    instance: InstanceInfo,
    pub(crate) transient_read_retries: bool,
    pub(crate) read_retry_budget: Arc<crate::internal::retry::ReadRetryBudget>,
    #[cfg(all(test, feature = "engine-tests"))]
    shutdown_calls: Arc<std::sync::atomic::AtomicUsize>,
}

// Release verification audits the package-version expansion at this site.
pub(crate) fn management_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder().user_agent(concat!("verysync-sidecar/", env!("CARGO_PKG_VERSION")))
}

// Refusal headers survive an interrupted body. A lost reply without a
// refusal still permits read-only reconciliation of the original PATCH.
fn gui_patch_refused(write: crate::ManagementWriteEvidence, error: Option<&Error>) -> bool {
    use crate::operation_summary::{access_refused, operation_cause};

    write
        .status
        .is_some_and(|status| !(200..300).contains(&status))
        || error.is_some_and(|error| {
            access_refused(error)
                || matches!(
                    operation_cause(error),
                    Error::Http { .. } | Error::Api { .. }
                )
        })
}

pub(crate) fn valid_generation(value: &str) -> bool {
    !value.trim().is_empty()
}

impl SystemStatus {
    fn into_generation(self) -> Option<String> {
        self.start_time.filter(|value| valid_generation(value))
    }
}

impl Client {
    pub(crate) async fn acquire_mutation_guard(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.connection.mutation_lock.lock().await
    }

    /// Enable bounded transient reads for eligible high-level operations on this
    /// handle and its clones. Legacy requests retain their single-attempt behavior.
    /// All opted-in handles for the authenticated device in this process can
    /// reserve at most four extra reads in a rolling second. Initial reads do
    /// not use the allowance. Use [crate::OperationOptions::without_read_retry]
    /// to disable the extra read for one call.
    pub fn with_transient_read_retries(mut self) -> Self {
        self.read_retry_budget =
            crate::internal::retry::ReadRetryBudget::for_device(&self.instance.device_id);
        self.transient_read_retries = true;
        self
    }

    /// Borrow the exact selected management endpoint; this performs no discovery.
    pub fn endpoint(&self) -> &ManagementEndpoint {
        &self.connection.endpoint
    }

    fn join_folder_path<'a>(&self, options: &'a crate::JoinFolderOptions) -> Result<&'a str> {
        use crate::SharePermission;
        let share = &options.share;
        if share.device_id != self.instance.device_id {
            return Err(Error::IdentityMismatch {
                expected: share.device_id.clone(),
                actual: self.instance.device_id.clone(),
                context: crate::error::context!("FoldersClient::join", Verify),
            });
        }
        if matches!(share.permission, SharePermission::Unknown(_)) {
            return Err(Error::InvalidInput {
                reason: "cannot register an unknown sharing permission",
                issue: crate::InputIssue::Format,
                context: crate::error::context!("FoldersClient::join", Validate),
            });
        }
        validate_folder_item_id(
            &share.registration_id,
            crate::error::context!("FoldersClient::join", Validate, Some("options")),
        )?;
        if options.path.style() != self.folder_path_style()? {
            return Err(Error::InvalidInput {
                reason: "path syntax differs from the connected engine",
                issue: crate::InputIssue::Format,
                context: crate::error::context!("FoldersClient::join", Validate),
            });
        }
        options.path.to_protocol()
    }

    async fn folder_registration_defaults(
        &self,
    ) -> Result<serde_json::Map<String, serde_json::Value>> {
        self.connection
            .read_json(
                "read folder defaults",
                "rest/config/defaults/folder",
                &[],
                None,
            )
            .await
    }

    async fn prepare_folder_join(
        &self,
        options: &crate::JoinFolderOptions,
        path: &str,
    ) -> Result<serde_json::Value> {
        let share = &options.share;
        self.system_status().await?;
        let configured = self.folders().list().await?;
        for folder in &configured {
            if folder.id == share.registration_id {
                return Err(Error::FolderAlreadyExists {
                    id: folder.id.clone(),
                    context: crate::error::context!("FoldersClient::join", Preflight),
                });
            }
            let known_key = ["secretKey", "readOnlySecret", "readWriteSecret"]
                .iter()
                .any(|field| {
                    folder
                        .extra
                        .get(*field)
                        .and_then(serde_json::Value::as_str)
                        .is_some_and(|value| {
                            value == share.submitted_key.expose_secret()
                                || value == share.read_only_key.expose_secret()
                                || share
                                    .read_write_key
                                    .as_ref()
                                    .is_some_and(|key| value == key.expose_secret())
                        })
                });
            if known_key {
                return Err(Error::ShareAlreadyConfigured {
                    id: folder.id.clone(),
                    context: crate::error::context!("FoldersClient::join", Preflight),
                });
            }
            if !options.allow_shared_path && folder.path.to_protocol().is_ok_and(|p| p == path) {
                return Err(Error::FolderPathAlreadyConfigured {
                    id: folder.id.clone(),
                    context: crate::error::context!("FoldersClient::join", Preflight),
                });
            }
        }
        let mut defaults = self.folder_registration_defaults().await?;
        defaults.insert(
            "id".to_owned(),
            serde_json::json!(share.registration_id.as_str()),
        );
        defaults.insert("path".to_owned(), serde_json::json!(path));
        defaults.insert(
            "secretKey".to_owned(),
            serde_json::json!(share.submitted_key.expose_secret()),
        );
        // Match the actual join route: the engine derives these from the submitted key.
        defaults.insert("readOnlySecret".to_owned(), serde_json::json!(""));
        defaults.insert("readWriteSecret".to_owned(), serde_json::json!(""));
        if let Some(label) = &options.label {
            defaults.insert("label".to_owned(), serde_json::json!(label));
        }
        if let Some(paused) = options.paused {
            defaults.insert("paused".to_owned(), serde_json::json!(paused));
        }
        Ok(serde_json::Value::Object(defaults))
    }

    fn joined_folder_result(
        options: &crate::JoinFolderOptions,
        configuration: FolderConfig,
    ) -> crate::JoinFolderResult {
        let share = &options.share;
        let value = |field: &str| {
            configuration
                .extra
                .get(field)
                .and_then(serde_json::Value::as_str)
        };
        let submitted_key_matches = value("secretKey") == Some(share.submitted_key.expose_secret());
        let read_only_key_matches =
            value("readOnlySecret") == Some(share.read_only_key.expose_secret());
        let read_write_key_matches = value("readWriteSecret")
            == Some(
                share
                    .read_write_key
                    .as_ref()
                    .map_or("", |key| key.expose_secret()),
            );
        crate::JoinFolderResult {
            configuration,
            permission: share.permission.clone(),
            submitted_key_matches,
            read_only_key_matches,
            read_write_key_matches,
            peer_observation: crate::JoinPeerObservation::Unobserved,
        }
    }

    pub(crate) async fn event_wire(
        &self,
        source: &crate::EventSource,
        since: u64,
        limit: usize,
        max_bytes: usize,
    ) -> Result<Vec<crate::events::WireEvent>> {
        let since = since.to_string();
        let limit_text = limit.to_string();
        let mut query = vec![
            ("since", since.as_str()),
            ("limit", limit_text.as_str()),
            ("timeout", "0"),
        ];
        if let crate::EventSource::Filtered(filter) = source {
            query.push(("events", filter.query_value()));
        }
        let url = self.connection.management_url(
            match source {
                crate::EventSource::Standard | crate::EventSource::Filtered(_) => "rest/events",
                crate::EventSource::Disk => "rest/events/disk",
                crate::EventSource::LocalIndex(_) => {
                    return Err(Error::InvalidInput {
                        reason: "Local-API event cursors require a LocalApiClient",
                        issue: crate::InputIssue::Format,
                        context: crate::error::context!("SyncClient::subscribe_events", Validate),
                    })
                }
            },
            &query,
        )?;
        let (status, bytes) = self
            .connection
            .request_bytes("read engine events", reqwest::Method::GET, url, None, false)
            .await?;
        crate::events::decode_wire(
            "read bounded ordered engine events",
            status,
            bytes,
            limit,
            max_bytes,
        )
    }

    pub(crate) async fn request_owned_shutdown(
        &self,
        admission: std::sync::Arc<crate::managed::ShutdownAdmission>,
        deadline: tokio::time::Instant,
        tracking: Option<crate::managed::ShutdownRequestTracking>,
    ) -> Result<()> {
        let write = self.connection.mutation_lock.clone().lock_owned().await;
        let Some(dispatch) = admission.admit().await else {
            return Ok(());
        };
        if tracking.is_some() {
            self.observe_control_identity().await?;
        } else {
            self.system_status().await?;
        }
        let client = self.clone();
        // After admission and identity read, keep both guards with the single
        // write until the transport is done, even if the caller stops waiting.
        tokio::spawn(async move {
            let (_write, _dispatch) = (write, dispatch);
            if admission.is_retired() {
                return Ok(());
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(Error::Timeout {
                    operation: "gracefully stop owned program",
                    source: None,
                    context: crate::error::context!("ManagedInstance::shutdown", Receive),
                });
            }
            tokio::time::timeout_at(deadline, client.send_shutdown(tracking.as_ref()))
                .await
                .map_err(|_| Error::Timeout {
                    operation: "gracefully stop owned program",
                    source: None,
                    context: crate::error::context!("ManagedInstance::shutdown", Receive),
                })?
        })
        .await
        .map_err(|source| Error::TaskFailed {
            source: Some(crate::OpaqueError::new(
                source,
                crate::ErrorCategory::LocalSystem,
            )),
            context: crate::error::context!("ManagedInstance::shutdown", Dispatch),
        })?
    }

    #[cfg(test)]
    pub(crate) async fn test_hold_write_gate(&self) -> tokio::sync::OwnedMutexGuard<()> {
        self.connection.mutation_lock.clone().lock_owned().await
    }

    #[cfg(all(test, feature = "engine-tests"))]
    pub(crate) fn test_shutdown_calls(&self) -> usize {
        self.shutdown_calls
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    async fn send_shutdown(
        &self,
        tracking: Option<&crate::managed::ShutdownRequestTracking>,
    ) -> Result<()> {
        let operation = crate::error::GRACEFUL_SHUTDOWN_OPERATION;
        if tracking.is_some_and(crate::managed::ShutdownRequestTracking::cancelled) {
            return Err(Error::Cancelled {
                operation,
                context: crate::error::context!("ManagedInstance::shutdown", Dispatch),
            });
        }
        #[cfg(all(test, feature = "engine-tests"))]
        self.shutdown_calls
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let request = self.connection.authorized_request(
            reqwest::Method::POST,
            self.connection
                .management_url("rest/system/shutdown", &[])?,
            None,
        );
        let Some(tracking) = tracking else {
            return self
                .connection
                .request_selected_response(operation, request, true, HeaderSelection::None)
                .await
                .map(|_| ());
        };
        tracking.dispatched();
        let response = send_bounded_observing_headers(
            operation,
            request,
            true,
            self.connection.response_limit,
            |status| tracking.response(status, false),
        )
        .await?;
        tracking.response(response.status, true);
        checked_response(operation, response, true).map(|_| ())
    }

    /// Authenticate, apply the version policy, and read/optionally compare ID.
    ///
    /// Success means these management reads succeeded. It does not mean peers
    /// are connected, data has synchronized, or all optional features apply.
    /// Poll this future inside a Tokio runtime with I/O and timers enabled.
    /// A missing runtime is reported before any request is attempted.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if negotiation fails, `IncompatibleVersion` for a
    /// rejected engine version or `IdentityMismatch` for a different device.
    pub async fn connect(options: ConnectOptions) -> Result<Self> {
        crate::error::at_entry!("Client::connect", async move {
            Self::connect_with_secrets(options, &[]).await
        })
        .await
    }

    async fn connect_with_secrets(options: ConnectOptions, additional: &[&str]) -> Result<Self> {
        let endpoint_kind = options.endpoint.kind();
        crate::error::require_runtime(crate::error::context!("Client::connect", Preflight))?;
        let (http, base) = crate::internal::http::EndpointClientConfig {
            endpoint: &options.endpoint,
            timeout: options.timeout,
            transport: &options.transport,
        }
        .build()?;
        let connection = Connection {
            http,
            base,
            key: options.api_key,
            response_limit: options.response_limit,
            mutation_lock: Arc::new(tokio::sync::Mutex::new(())),
            endpoint_kind,
            endpoint: options.endpoint,
            timeout: options.timeout,
            version_policy: options.version_policy,
            transport: options.transport,
        };
        let mut keys = additional.to_vec();
        keys.extend(connection.key.secret());
        let secrets = (!connection.transport.private_proxy() && !crate::error::nested_request())
            .then_some(keys.as_slice());
        let version: EngineVersion = connection
            .read_json("read version", "rest/system/version", &[], secrets)
            .await?;
        let compatibility = if version.version == BASELINE_ENGINE_VERSION {
            VersionCompatibility::ValidatedBaseline
        } else if options.version_policy == VersionPolicy::AllowUnverified {
            VersionCompatibility::Unverified
        } else {
            return Err(Error::IncompatibleVersion {
                actual: connection.transport.version_diagnostic(
                    &crate::internal::redact::redact_secrets(&version.version, &keys),
                ),
                context: crate::error::context!("Client::connect", Verify),
            });
        };
        #[derive(Deserialize)]
        struct StatusIdentity {
            #[serde(rename = "myID", deserialize_with = "device_identity")]
            my_id: DeviceId,
        }
        let status: StatusIdentity = connection
            .read_json("read identity", "rest/system/status", &[], secrets)
            .await?;
        let device_id = status.my_id;
        if let Some(expected) = options.expected_device_id {
            if expected != device_id {
                return Err(Error::IdentityMismatch {
                    expected,
                    actual: device_id,
                    context: crate::error::context!("Client::connect", Verify),
                });
            }
        }
        Ok(Self {
            connection,
            transient_read_retries: false,
            read_retry_budget: Arc::new(crate::internal::retry::ReadRetryBudget::default()),
            #[cfg(all(test, feature = "engine-tests"))]
            shutdown_calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            instance: InstanceInfo {
                device_id,
                version,
                compatibility,
            },
        })
    }

    /// Read current engine build metadata with a new authenticated request.
    ///
    /// This does not replace the handshake snapshot or reclassify its version
    /// policy result. Reconnect after an engine replacement or upgrade to apply
    /// connection version/identity policy to that new instance.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn version(&self) -> Result<EngineVersion> {
        crate::error::at_entry!("Client::version", async move {
            self.connection
                .get_json("read current version", "rest/system/version")
                .await
        })
        .await
    }

    /// Read fresh system status and require the handshake identity to match.
    ///
    /// Missing metrics remain unknown. This read does not own the process or
    /// establish that any particular file batch finished synchronizing.
    ///
    /// # Errors
    ///
    /// Returns `IdentityMismatch` if the responding device differs from the connected device.
    /// Transport and response decoding errors also propagate.
    pub async fn system_status(&self) -> Result<SystemStatus> {
        crate::error::at_entry!("Client::system_status", async move {
            let status: SystemStatus = self
                .connection
                .get_json("read system status", "rest/system/status")
                .await?;
            if status.device_id != self.instance.device_id {
                return Err(Error::IdentityMismatch {
                    expected: self.instance.device_id.clone(),
                    actual: status.device_id,
                    context: crate::error::context!("Client::system_status", Verify),
                });
            }
            Ok(status)
        })
        .await
    }

    fn folder_path_style(&self) -> Result<PathStyle> {
        match self.instance.version.os.as_str() {
            "windows" => Ok(PathStyle::Windows),
            "linux" | "darwin" => Ok(PathStyle::Unix),
            _ => Err(Error::InvalidInput {
                reason: "engine path syntax is unknown; no host-based guess is made",
                issue: crate::InputIssue::Format,
                context: crate::error::context!("Client::system_status", Validate),
            }),
        }
    }

    fn created_folder_inputs<'a>(
        &self,
        options: &'a CreateFolderOptions,
    ) -> Result<(&'a str, Option<serde_json::Value>)> {
        validate_folder_item_id(
            &options.id,
            crate::error::context!("FoldersClient::create", Validate, Some("options")),
        )?;
        let advanced = options
            .advanced
            .as_ref()
            .map(crate::FolderAdvancedPatch::body)
            .transpose()?;
        let style = self.folder_path_style()?;
        if options.path.style() != style {
            return Err(Error::InvalidInput {
                reason: "path syntax differs from the connected engine",
                issue: crate::InputIssue::Format,
                context: crate::error::context!("Client::system_status", Validate),
            });
        }
        Ok((options.path.to_protocol()?, advanced))
    }

    async fn prepare_folder_creation(
        &self,
        options: &CreateFolderOptions,
        path: &str,
        advanced: Option<&serde_json::Value>,
    ) -> Result<serde_json::Value> {
        self.system_status().await?;
        let configured = self.folders().list().await?;
        if configured.iter().any(|folder| folder.id == options.id) {
            return Err(Error::FolderAlreadyExists {
                id: options.id.clone(),
                context: crate::error::context!("Client::system_status", Preflight),
            });
        }
        if !options.allow_shared_path {
            if let Some(folder) = configured.iter().find(|folder| {
                folder
                    .path
                    .to_protocol()
                    .is_ok_and(|configured| configured == path)
            }) {
                return Err(Error::FolderPathAlreadyConfigured {
                    id: folder.id.clone(),
                    context: crate::error::context!("Client::system_status", Preflight),
                });
            }
        }
        let mut defaults = self.folder_registration_defaults().await?;
        defaults.insert("id".to_owned(), serde_json::json!(options.id.as_str()));
        defaults.insert("path".to_owned(), serde_json::json!(path));
        if let Some(body) = advanced {
            defaults.extend(
                body.as_object()
                    .ok_or(Error::InvalidInput {
                        reason: "initial folder settings must be an object",
                        issue: crate::InputIssue::Format,
                        context: crate::error::context!("Client::system_status", Validate),
                    })?
                    .clone(),
            );
        }
        if let Some(label) = &options.label {
            defaults.insert("label".to_owned(), serde_json::json!(label));
        }
        if let Some(paused) = options.paused {
            defaults.insert("paused".to_owned(), serde_json::json!(paused));
        }
        Ok(serde_json::Value::Object(defaults))
    }

    fn folder_patch_body(patch: &FolderPatch) -> Result<serde_json::Value> {
        patch.validate_for_write()?;
        serde_json::to_value(patch).map_err(|source| crate::Error::EncodingFailed {
            source: crate::OpaqueError::new(source, crate::ErrorCategory::LocalSystem),
            context: crate::error::context!("Client::system_status", Validate),
        })
    }

    async fn submit_folder_patch(&self, url: Url, body: &serde_json::Value) -> Result<u16> {
        let (status, _) = self
            .connection
            .request_bytes(
                "update folder",
                reqwest::Method::PATCH,
                url,
                Some(body),
                true,
            )
            .await?;
        Ok(status)
    }

    /// Send an explicit raw request only through this management connection.
    ///
    /// Components/queries are encoded under the configured base path. The
    /// connection's authentication, deadline, response bound and redirect/retry
    /// policy remain active. MayModify requests serialize with typed mutations
    /// and recheck instance identity first, even when their HTTP method is GET.
    /// The caller is responsible for declaring an unmodeled operation's effects.
    ///
    /// All HTTP statuses, headers and body bytes are retained. A returned raw
    /// response is not a typed business-success or capability-support claim.
    /// Transport/body failures after a possible write remain unknown outcomes.
    ///
    /// # Errors
    ///
    /// Read and preflight failures can return `Transport`, `Timeout` or `LimitExceeded` directly.
    /// Inspect returned HTTP statuses, including refusals. For `MayModify`, a failed exchange
    /// after dispatch can return [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown).
    pub async fn raw_request(&self, request: RawRequest) -> Result<RawResponse> {
        crate::error::at_entry!("Client::raw_request", async move {
            let mutation = request.effect == RequestEffect::MayModify;
            let _guard = if mutation {
                Some(self.connection.mutation_lock.lock().await)
            } else {
                None
            };
            if mutation {
                self.system_status().await?;
            }
            let mut url = crate::internal::validate::append_segments(
                &self.connection.base,
                request.components.iter().map(String::as_str),
            )
            .map_err(|failure| {
                Error::invalid_input(
                    failure.detail,
                    crate::error::context!("Client::raw_request", Validate, Some("request")),
                )
            })?;
            if !request.query.is_empty() {
                url.query_pairs_mut().extend_pairs(
                    request
                        .query
                        .iter()
                        .map(|(name, value)| (name.as_str(), value.as_str())),
                );
            }
            let mut outgoing = self
                .connection
                .http
                .request(request.method.http(), url)
                .headers(request.headers)
                .header("X-API-Key", self.connection.key.header());
            if let Some(body) = request.body {
                outgoing = outgoing.body(body);
            }
            self.connection
                .receive_response("raw management request", outgoing, mutation)
                .await
        })
        .await
    }

    /// Inspect code/evidence, target-scope match and unprobed instance conditions.
    ///
    /// This uses the handshake snapshot and performs no I/O. Reconnect after
    /// changing the engine. Library implementation and historical validation
    /// do not establish this instance's optional authorization or license.
    pub fn capabilities(&self) -> crate::CapabilityReport {
        crate::CapabilityReport::build(
            &self.instance,
            self.connection.endpoint_kind,
            self.connection.base.scheme() == "https",
        )
    }

    /// Borrow the authenticated identity/version snapshot captured on connect.
    pub fn instance(&self) -> &InstanceInfo {
        &self.instance
    }
}
impl crate::folders::FoldersClient<'_> {
    /// Explicitly ask this engine to generate a fresh read/write and read-only pair.
    /// Generation registers no folder; these credentials are not management keys.
    ///
    /// # Errors
    ///
    /// Decoding a malformed success body returns `InvalidResponse` directly. Preflight failures
    /// and explicit access refusals also return directly. A lost reply after dispatch can return
    /// [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown).
    pub async fn generate_share(self) -> Result<crate::GeneratedShare> {
        crate::error::at_entry!("FoldersClient::generate_share", async move {
            let _guard = self.0.connection.mutation_lock.lock().await;
            self.0.system_status().await?;
            let (status, bytes) = self
                .0
                .connection
                .request_bytes(
                    "generate sharing keys",
                    reqwest::Method::GET,
                    self.0
                        .connection
                        .management_url("rest/svc/folder/secret", &[])?,
                    None,
                    true,
                )
                .await?;
            crate::sharing::generated(status, bytes)
        })
        .await
    }

    /// Validate a sharing key on this authenticated target and prepare its local ID.
    /// No key-format permission guess, cross-node ID equality or folder registration.
    ///
    /// # Errors
    ///
    /// Returns a request error if the native operation fails or `InvalidResponse` for malformed
    /// output. A lost reply cannot establish whether the engine performed the operation.
    pub async fn validate_share_key(self, key: &crate::ShareKey) -> Result<crate::ValidatedShare> {
        crate::error::at_entry!("FoldersClient::validate_share_key", async move {
            self.0.system_status().await?;
            let connection = &self.0.connection;
            let url = connection.management_url(
                "rest/svc/folder/secret_validate",
                &[("key", key.expose_secret())],
            )?;
            let request = connection.authorized_request(reqwest::Method::GET, url, None);
            let secrets = connection
                .preview_secrets()
                .map(|[api_key]| [api_key, key.expose_secret()]);
            let response = send_bounded(
                "validate sharing key",
                request,
                false,
                connection.response_limit,
            )
            .await?;
            let RawResponse {
                status,
                body: bytes,
                ..
            } = checked_with_secrets(
                "validate sharing key",
                response,
                false,
                secrets.as_ref().map(|keys| keys.as_slice()),
            )?;
            crate::sharing::validated(
                self.0.instance.device_id.clone(),
                key.clone(),
                status,
                bytes,
            )
        })
        .await
    }

    /// Register an engine-validated sharing key, then read the actual local configuration.
    ///
    /// Use preparation from this same target. The key establishes group membership;
    /// no directory ID is manually copied from another node. Readback does not
    /// establish peer association, remote acceptance or file synchronization.
    /// A proposed dot-segment ID is rejected before the registration POST.
    /// Reconcile folder_id after cancellation/unknown outcome before retrying.
    ///
    /// # Errors
    ///
    /// Preflight failures and explicit access refusals can return directly. If dispatch leaves the
    /// outcome uncertain, keep [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown)
    /// and check the affected state before retrying.
    pub async fn join(self, options: &crate::JoinFolderOptions) -> Result<crate::JoinFolderResult> {
        crate::error::at_entry!("FoldersClient::join", async move {
            let style = self.0.folder_path_style()?;
            let at_options = |error| {
                crate::core::validation_at(
                    error,
                    crate::error::context!("FoldersClient::join", Validate, Some("options")),
                )
            };
            options.validate_for_target(style).map_err(at_options)?;
            let path = self.0.join_folder_path(options)?;
            let _guard = self.0.connection.mutation_lock.lock().await;
            let body = self.0.prepare_folder_join(options, path).await?;
            crate::folders::validate_merged_registration(
                options.folder_id(),
                &options.path,
                &body,
                style,
            )
            .map_err(|error| {
                crate::core::validation_at(
                    error,
                    crate::error::context!("FoldersClient::join", Validate),
                )
            })?;
            self.0
                .connection
                .post_json("register sharing key", "rest/config/folders", &body)
                .await?;
            let configuration =
                self.get(&options.share.registration_id)
                    .await
                    .map_err(|source| Error::MutationOutcomeUnknown {
                        operation: "read back sharing registration",
                        source: Box::new(source),
                        context: crate::error::context!("FoldersClient::join", Dispatch),
                    })?;
            Ok(Client::joined_folder_result(options, configuration))
        })
        .await
    }

    /// Request one whole-folder scan, with fresh identity/existence checks.
    ///
    /// This response alone is not a scan-completion receipt. Establish
    /// observe_next_scan first to observe an actual cycle. A failed modifying
    /// response can be an unknown outcome and is never automatically retried.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for a malformed folder ID (including `.` or `..`),
    /// `LimitExceeded` for an ID over 256 bytes, or `ScanNotIdle` if the folder is not ready.
    /// Preflight failures and explicit access refusals can return directly. If dispatch leaves the
    /// outcome uncertain, keep [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown)
    /// and check the affected state before retrying.
    pub async fn request_scan(self, folder: &FolderId) -> Result<()> {
        crate::error::at_entry!("FoldersClient::request_scan", async move {
            crate::folders::validate_write_id(
                folder,
                crate::error::context!("FoldersClient::request_scan", Validate, Some("folder")),
            )?;
            let _guard = self.0.connection.mutation_lock.lock().await;
            self.0.system_status().await?;
            if self.get(folder).await?.paused {
                return Err(Error::ScanNotIdle {
                    context: crate::error::context!("FoldersClient::request_scan", Observe),
                });
            }
            let url = self
                .0
                .connection
                .management_url("rest/db/scan", &[("folder", folder.as_str())])?;
            self.0
                .connection
                .request_bytes(
                    "request folder scan",
                    reqwest::Method::POST,
                    url,
                    None,
                    true,
                )
                .await
                .map(|_| ())
        })
        .await
    }

    /// Read current synchronization state for one configured folder.
    ///
    /// The opaque identifier is encoded as one query value. Activity and
    /// counters are a snapshot, not a transfer or business-batch guarantee.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn status(self, folder: &FolderId) -> Result<FolderStatus> {
        crate::error::at_entry!("FoldersClient::status", async move {
            self.0
                .connection
                .get_json_with_query(
                    "read folder status",
                    "rest/db/status",
                    &[("folder", folder.as_str())],
                )
                .await
        })
        .await
    }

    /// Read configured folders while retaining their target paths and extra fields.
    ///
    /// This reads the configuration snapshot and extracts its folders. It does
    /// not expose other configuration values or access the caller's filesystem.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn list(self) -> Result<Vec<FolderConfig>> {
        crate::error::at_entry!("FoldersClient::list", async move {
            let style = self.0.folder_path_style()?;
            const OPERATION: &str = "read configured folders";
            let wire: crate::folders::WireFolderIndex = self
                .0
                .connection
                .read_json(OPERATION, "rest/config", &[], None)
                .await?;
            wire.folders
                .into_iter()
                .map(|folder| folder.into_response_config(style, OPERATION))
                .collect()
        })
        .await
    }

    /// Find one exact opaque ID in the current folder configuration snapshot.
    ///
    /// # Errors
    ///
    /// Returns `FolderNotFound` if the selected folder is absent or propagates the configuration
    /// read failure.
    pub async fn get(self, id: &FolderId) -> Result<FolderConfig> {
        crate::error::at_entry!("FoldersClient::get", async move {
            self.list()
                .await?
                .into_iter()
                .find(|folder| folder.id == *id)
                .ok_or_else(|| Error::FolderNotFound {
                    id: id.clone(),
                    context: crate::error::context!("FoldersClient::get", Preflight),
                })
        })
        .await
    }

    /// Register a new folder from upstream defaults, then read its configuration.
    ///
    /// Existing IDs and, by default, identical path strings are rejected before
    /// POST. Dot-segment IDs cannot be registered through this method.
    /// Clones of this Client serialize creation. The upstream POST is an
    /// upsert and ignores the tested If-Match condition: independent clients or
    /// other writers must coordinate; this is not an atomic create-if-absent.
    ///
    /// Success means configuration was accepted and read back. Directory setup,
    /// scanning and synchronization can continue afterward; inspect folder status.
    /// After cancellation or MutationOutcomeUnknown, read the ID before retrying.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for incompatible settings.
    /// Preflight failures and explicit access refusals can return directly. If dispatch leaves the
    /// outcome uncertain, keep [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown)
    /// and check the affected state before retrying.
    pub async fn create(self, options: &CreateFolderOptions) -> Result<FolderConfig> {
        crate::error::at_entry!("FoldersClient::create", async move {
            let style = self.0.folder_path_style()?;
            let at_options = |error| {
                crate::core::validation_at(
                    error,
                    crate::error::context!("FoldersClient::create", Validate, Some("options")),
                )
            };
            options.validate_for_target(style).map_err(at_options)?;
            let (path, advanced) = self.0.created_folder_inputs(options)?;
            let _guard = self.0.connection.mutation_lock.lock().await;
            let body = self
                .0
                .prepare_folder_creation(options, path, advanced.as_ref())
                .await?;
            options.validate_merged(&body, style).map_err(|error| {
                crate::core::validation_at(
                    error,
                    crate::error::context!("FoldersClient::create", Validate),
                )
            })?;
            self.0
                .connection
                .post_json("create folder", "rest/config/folders", &body)
                .await?;
            let configuration =
                self.get(&options.id)
                    .await
                    .map_err(|source| Error::MutationOutcomeUnknown {
                        operation: "read back created folder",
                        source: Box::new(source),
                        context: crate::error::context!("FoldersClient::create", Dispatch),
                    })?;
            if options.advanced.is_some() {
                configuration.advanced_configuration().map_err(|source| {
                    Error::MutationOutcomeUnknown {
                        operation: "read back created folder",
                        source: Box::new(source),
                        context: crate::error::context!("FoldersClient::create", Dispatch),
                    }
                })?;
            }
            Ok(configuration)
        })
        .await
    }

    /// Change only the requested fields, then return actual configuration readback.
    ///
    /// Check `requested_fields_match`; a successful HTTP acknowledgment is not
    /// treated as proof that every requested value is already visible. Runtime
    /// activity remains a separate observation through [`Self::status`].
    /// Clones serialize modifications and recheck identity before writing, but
    /// independent writers still need coordination. No mutation is retried.
    /// Empty patches and literal dot-segment IDs are rejected before requests;
    /// the latter cannot be addressed without URL path normalization.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for incompatible settings.
    /// Preflight failures and explicit access refusals can return directly. If dispatch leaves the
    /// outcome uncertain, keep [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown)
    /// and check the affected state before retrying.
    pub async fn update(self, id: &FolderId, patch: &FolderPatch) -> Result<FolderUpdate> {
        crate::error::at_entry!("FoldersClient::update", async move {
            let id_context = crate::error::context!("FoldersClient::update", Validate, Some("id"));
            self.update_folder(id, patch, id_context).await
        })
        .await
    }

    async fn update_folder(
        self,
        id: &FolderId,
        patch: &FolderPatch,
        id_context: crate::ErrorContext,
    ) -> Result<FolderUpdate> {
        crate::folders::validate_write_id(id, id_context)?;
        patch.validate_for_write().map_err(|error| {
            crate::core::validation_at(
                error,
                crate::error::context!("FoldersClient::update", Validate, Some("patch")),
            )
        })?;
        let url = self.0.connection.folder_url(id)?;
        let body = Client::folder_patch_body(patch)?;
        let _guard = self.0.connection.mutation_lock.lock().await;
        self.0.system_status().await?;
        self.get(id).await?;
        self.0.submit_folder_patch(url, &body).await?;
        let configuration = self
            .get(id)
            .await
            .map_err(|source| Error::MutationOutcomeUnknown {
                operation: "read back updated folder",
                source: Box::new(source),
                context: crate::error::context!("FoldersClient::update", Dispatch),
            })?;
        Ok(FolderUpdate {
            requested_fields_match: patch.matches(&configuration),
            configuration,
        })
    }

    /// Request folder-level pause and return configuration readback.
    ///
    /// This does not pause the instance or its devices. Runtime shutdown of
    /// folder activity can follow configuration application asynchronously.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for incompatible settings.
    /// Preflight failures and explicit access refusals can return directly. If dispatch leaves the
    /// outcome uncertain, keep [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown)
    /// and check the affected state before retrying.
    pub async fn set_paused(self, id: &FolderId, paused: bool) -> Result<FolderUpdate> {
        crate::error::at_entry!("FoldersClient::set_paused", async move {
            self.update_folder(
                id,
                &FolderPatch::default().paused(paused),
                crate::error::context!("FoldersClient::set_paused", Validate, Some("id")),
            )
            .await
        })
        .await
    }

    /// Unregister one exact folder ID without requesting deletion of its files.
    ///
    /// Only the configuration DELETE is sent, with no file-deletion parameter
    /// or body. The target and identity must still exist before the write.
    /// Inspect `configuration_absent` on the returned snapshot. Identity checks
    /// on each side of the read can detect a changed endpoint. Each check uses
    /// a separate request, so deployments that replace instances must coordinate
    /// the change with callers. The controller leaves local paths untouched.
    /// If readback fails, check the folder list on the intended instance before
    /// removing another registration. The client sends DELETE once.
    ///
    /// # Errors
    ///
    /// Preflight failures and explicit access refusals can return directly. If dispatch leaves the
    /// outcome uncertain, keep [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown)
    /// and check the affected state before retrying.
    pub async fn remove_keep_files(self, id: &FolderId) -> Result<FolderRemoval> {
        crate::error::at_entry!("FoldersClient::remove_keep_files", async move {
            crate::folders::validate_write_id(
                id,
                crate::error::context!("FoldersClient::remove_keep_files", Validate, Some("id")),
            )?;
            let url = self.0.connection.folder_url(id)?;
            let _guard = self.0.connection.mutation_lock.lock().await;
            self.0.system_status().await?;
            let previous_configuration = self.get(id).await?;
            self.0
                .connection
                .request_bytes(
                    "unregister folder",
                    reqwest::Method::DELETE,
                    url,
                    None,
                    true,
                )
                .await?;
            let readback = async {
                self.0.system_status().await?;
                let configured = self.list().await?;
                self.0.system_status().await?;
                Ok::<_, Error>(configured)
            };
            let configured = readback
                .await
                .map_err(|source| Error::MutationOutcomeUnknown {
                    operation: "read back unregistered folder",
                    source: Box::new(source),
                    context: crate::error::context!("FoldersClient::remove_keep_files", Dispatch),
                })?;
            Ok(FolderRemoval {
                previous_configuration,
                configuration_absent: !configured.iter().any(|folder| folder.id == *id),
            })
        })
        .await
    }
}

impl crate::admin::AdminClient<'_> {
    /// Request normal engine shutdown once, after a fresh identity check.
    ///
    /// A successful reply acknowledges the request. Use
    /// [crate::ManagedInstance::shutdown] to observe exit for an owned process.
    /// If the outcome is unknown, check whether the selected instance is still
    /// running before sending another request. The client attempts shutdown once.
    ///
    /// # Errors
    ///
    /// Preflight failures and explicit access refusals can return directly. If dispatch leaves the
    /// outcome uncertain, keep [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown)
    /// and check the affected state before retrying.
    pub async fn request_shutdown(self) -> Result<()> {
        crate::error::at_entry!("AdminClient::request_shutdown", async move {
            let _guard = self.0.connection.mutation_lock.lock().await;
            self.0.system_status().await?;
            self.0.send_shutdown(None).await
        })
        .await
    }

    /// Request the native restart action once after checking the current identity.
    ///
    /// Success acknowledges the command, without waiting for another program
    /// generation. A monitor may relaunch an externally managed program. The
    /// library's owned inner program instead exits with the native restart code;
    /// use [`crate::ManagedInstance::restart`] for explicit owned stop/start.
    /// An uncertain write or invalid acknowledgement is never retried. Observe
    /// a fresh identity and changed start time separately when reconciling it.
    ///
    /// # Errors
    ///
    /// Preflight failures and explicit access refusals can return directly. If dispatch leaves the
    /// outcome uncertain, keep [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown)
    /// and check the affected state before retrying.
    pub async fn request_restart(self) -> Result<()> {
        crate::error::at_entry!("AdminClient::request_restart", async move {
            #[derive(Deserialize)]
            struct Acknowledgement {
                ok: String,
            }
            let _guard = self.0.connection.mutation_lock.lock().await;
            self.0.system_status().await?;
            let (status, bytes) = self
                .0
                .connection
                .request_bytes(
                    "request native restart",
                    reqwest::Method::POST,
                    self.0
                        .connection
                        .management_url("rest/system/restart", &[])?,
                    None,
                    true,
                )
                .await?;
            let uncertain = || Error::MutationOutcomeUnknown {
                operation: "validate native restart acknowledgement",
                source: Box::new(Error::InvalidResponse {
                    operation: "request native restart",
                    response: Some(ResponseDiagnostic::new(status, &bytes)),
                    issue: crate::ResponseIssue::Decode,
                    source: None,
                    context: crate::error::context!("Client::connect", Receive),
                }),
                context: crate::error::context!("AdminClient::request_restart", Dispatch),
            };
            if !json_object(&bytes) {
                return Err(uncertain());
            }
            let acknowledgement: Acknowledgement =
                serde_json::from_slice(&bytes).map_err(|_| uncertain())?;
            if acknowledgement.ok != "restarting" {
                return Err(uncertain());
            }
            Ok(())
        })
        .await
    }
}

crate::internal::redact::private_debug!(Client);

fn validate_folder_item_id(id: &FolderId, context: crate::ErrorContext) -> Result<()> {
    if matches!(id.as_str(), "." | "..") {
        return Err(Error::InvalidInput {
            reason: "dot-segment folder IDs cannot be addressed by an item URL",
            issue: crate::InputIssue::Format,
            context,
        });
    }
    Ok(())
}

pub(crate) use crate::internal::http::{
    send_bounded, send_bounded_reporting_headers, send_bounded_with_status,
};
use crate::internal::http::{
    send_bounded_observing_headers, send_with_headers, transport_error, HeaderSelection,
    ResponseMode,
};

impl<Authorization: RequestAuthorization> Connection<Authorization> {
    fn preview_secrets(&self) -> Option<[&str; 1]> {
        if self.transport.private_proxy() || crate::error::nested_request() {
            return None;
        }
        Some([self.key.preview_secret()?])
    }
    fn json_preview<'a>(&'a self, body: &'a serde_json::Value) -> Option<Vec<&'a str>> {
        let mut keys = self.preview_secrets()?.to_vec();
        crate::internal::redact::json_secrets(body, &mut keys)?;
        Some(keys)
    }

    async fn send_workflow_write(
        &self,
        operation: &'static str,
        request: reqwest::RequestBuilder,
        context: &crate::operation_options::OperationContext,
        evidence: &mut crate::ManagementWriteEvidence,
        body: Option<&serde_json::Value>,
    ) -> Result<RawResponse> {
        // An opaque prepared request cannot prove which credentials it carries.
        let secrets = body.and_then(|value| self.json_preview(value));
        crate::internal::workflow::submit(
            operation,
            request,
            self.response_limit,
            context,
            evidence,
            secrets.as_deref(),
        )
        .await
    }

    async fn get_json<T: DeserializeOwned>(
        &self,
        operation: &'static str,
        route: &'static str,
    ) -> Result<T> {
        self.get_json_with_query(operation, route, &[]).await
    }

    async fn get_json_with_query<T: DeserializeOwned>(
        &self,
        operation: &'static str,
        route: &'static str,
        query: &[(&str, &str)],
    ) -> Result<T> {
        self.read_json(
            operation,
            route,
            query,
            self.preview_secrets().as_ref().map(|keys| keys.as_slice()),
        )
        .await
    }

    async fn read_json<T: DeserializeOwned>(
        &self,
        operation: &'static str,
        route: &'static str,
        query: &[(&str, &str)],
        secrets: Option<&[&str]>,
    ) -> Result<T> {
        let url = self.management_url(route, query)?;
        self.read_json_url(operation, url, secrets).await
    }

    async fn read_json_url<T: DeserializeOwned>(
        &self,
        operation: &'static str,
        url: Url,
        secrets: Option<&[&str]>,
    ) -> Result<T> {
        let request = self.authorized_request(reqwest::Method::GET, url, None);
        let response = send_bounded(operation, request, false, self.response_limit).await?;
        let RawResponse {
            status,
            body: bytes,
            ..
        } = checked_with_secrets(operation, response, false, secrets)?;
        serde_json::from_slice(&bytes).map_err(|source| Error::InvalidResponse {
            operation,
            response: Some(ResponseDiagnostic::capture(status, &bytes, secrets)),
            issue: crate::ResponseIssue::Decode,
            source: Some(crate::OpaqueError::new(
                source,
                crate::ErrorCategory::Transport,
            )),
            context: crate::ErrorContext::request(operation, crate::ErrorStage::Receive),
        })
    }
    async fn post_json(
        &self,
        operation: &'static str,
        route: &'static str,
        body: &serde_json::Value,
    ) -> Result<()> {
        self.request_bytes(
            operation,
            reqwest::Method::POST,
            self.management_url(route, &[])?,
            Some(body),
            true,
        )
        .await
        .map(|_| ())
    }
    fn management_url(&self, route: &str, query: &[(&str, &str)]) -> Result<Url> {
        let mut url = crate::internal::validate::append_segments(&self.base, route.split('/'))
            .map_err(|failure| {
                Error::invalid_input(
                    failure.detail,
                    crate::error::context!("Client::connect", Validate),
                )
            })?;
        if !query.is_empty() {
            url.query_pairs_mut().extend_pairs(query.iter().copied());
        }
        Ok(url)
    }

    fn folder_url(&self, id: &FolderId) -> Result<Url> {
        validate_folder_item_id(id, crate::error::context!("FoldersClient::get", Validate))?;
        let mut url = self.management_url("rest/config/folders/", &[])?;
        url.path_segments_mut()
            .map_err(|_| Error::InvalidInput {
                reason: "management URL cannot contain path segments",
                issue: crate::InputIssue::Format,
                context: crate::error::context!("FoldersClient::get", Validate),
            })?
            .pop_if_empty()
            .push(id.as_str());
        Ok(url)
    }

    async fn request_bytes(
        &self,
        operation: &'static str,
        method: reqwest::Method,
        url: Url,
        body: Option<&serde_json::Value>,
        mutation: bool,
    ) -> Result<(u16, Vec<u8>)> {
        let request = self.authorized_request(method, url, body);
        if let Some(body) = body {
            let response = send_bounded(operation, request, mutation, self.response_limit).await?;
            let secrets = self.json_preview(body);
            let response = checked_with_secrets(operation, response, mutation, secrets.as_deref())?;
            return Ok((response.status, response.body));
        }
        self.request_prepared(operation, request, mutation).await
    }

    fn authorized_request(
        &self,
        method: reqwest::Method,
        url: Url,
        body: Option<&serde_json::Value>,
    ) -> reqwest::RequestBuilder {
        let request = self.key.authorize(self.http.request(method, url));
        if let Some(body) = body {
            request.json(body)
        } else {
            request
        }
    }

    async fn request_prepared(
        &self,
        operation: &'static str,
        request: reqwest::RequestBuilder,
        mutation: bool,
    ) -> Result<(u16, Vec<u8>)> {
        let response = self
            .request_selected_response(operation, request, mutation, HeaderSelection::None)
            .await?;
        Ok((response.status, response.body))
    }

    async fn request_prepared_response(
        &self,
        operation: &'static str,
        request: reqwest::RequestBuilder,
        mutation: bool,
    ) -> Result<RawResponse> {
        self.request_selected_response(operation, request, mutation, HeaderSelection::ContentType)
            .await
    }

    async fn request_selected_response(
        &self,
        operation: &'static str,
        request: reqwest::RequestBuilder,
        mutation: bool,
        selection: HeaderSelection,
    ) -> Result<RawResponse> {
        let response = send_with_headers(
            operation,
            request,
            mutation,
            self.response_limit,
            ResponseMode::Checked(selection),
            |_| {},
        )
        .await?;
        let secrets = if mutation {
            None
        } else {
            self.preview_secrets()
        };
        checked_with_secrets(
            operation,
            response,
            mutation,
            secrets.as_ref().map(|v| v.as_slice()),
        )
    }

    async fn receive_response(
        &self,
        operation: &'static str,
        request: reqwest::RequestBuilder,
        mutation: bool,
    ) -> Result<RawResponse> {
        send_with_headers(
            operation,
            request,
            mutation,
            self.response_limit,
            ResponseMode::Raw,
            |_| {},
        )
        .await
    }
}

pub(crate) async fn send_checked_cookie(
    operation: &'static str,
    request: reqwest::RequestBuilder,
    mutation: bool,
    response_limit: usize,
) -> Result<RawResponse> {
    let response = send_with_headers(
        operation,
        request,
        mutation,
        response_limit,
        ResponseMode::Checked(HeaderSelection::SetCookie),
        |_| {},
    )
    .await?;
    checked_response(operation, response, mutation)
}

fn json_object(bytes: &[u8]) -> bool {
    bytes.iter().find(|byte| !byte.is_ascii_whitespace()) == Some(&b'{')
}

pub(crate) fn checked_response(
    operation: &'static str,
    response: RawResponse,
    mutation: bool,
) -> Result<RawResponse> {
    checked_with_secrets(operation, response, mutation, None)
}

pub(crate) fn checked_with_secrets(
    operation: &'static str,
    response: RawResponse,
    mutation: bool,
    secrets: Option<&[&str]>,
) -> Result<RawResponse> {
    let RawResponse {
        status,
        body: bytes,
        headers,
    } = response;
    if status == 401 {
        return Err(Error::Authentication {
            status,
            context: crate::ErrorContext::request(operation, crate::ErrorStage::Receive),
        });
    }
    let uncertain = |source| mutation_error(operation, mutation, source);
    if status == 403 {
        return Err(Error::AccessDenied {
            response: ResponseDiagnostic::capture(status, &bytes, secrets),
            context: crate::ErrorContext::request(operation, crate::ErrorStage::Receive),
        });
    }
    if !(200..300).contains(&status) {
        return Err(uncertain(Error::Http {
            response: ResponseDiagnostic::capture(status, &bytes, secrets),
            context: crate::ErrorContext::request(operation, crate::ErrorStage::Receive),
        }));
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ErrorEnvelope {
        error: String,
        #[serde(default)]
        code: Option<i64>,
    }
    // Serde can deserialize structs from JSON sequences. Only an actual JSON
    // object can be a native error envelope; a one/two-element data array must
    // never become Api or LicenseRequired because it fits those struct fields.
    if json_object(&bytes) {
        if let Ok(envelope) = serde_json::from_slice::<ErrorEnvelope>(&bytes) {
            if !envelope.error.is_empty() {
                if envelope.code == Some(3000) {
                    return Err(Error::LicenseRequired {
                        code: 3000,
                        response: ResponseDiagnostic::capture(status, &bytes, secrets),
                        context: crate::ErrorContext::request(
                            operation,
                            crate::ErrorStage::Receive,
                        ),
                    });
                }
                return Err(uncertain(Error::Api {
                    operation,
                    response: ResponseDiagnostic::capture(status, &bytes, secrets),
                    context: crate::ErrorContext::request(operation, crate::ErrorStage::Receive),
                }));
            }
        }
    }
    Ok(RawResponse {
        status,
        headers,
        body: bytes,
    })
}

pub(crate) fn mutation_error(operation: &'static str, mutation: bool, source: Error) -> Error {
    if mutation {
        Error::MutationOutcomeUnknown {
            operation,
            source: Box::new(source),
            context: crate::ErrorContext::request(operation, crate::ErrorStage::Dispatch),
        }
    } else {
        source
    }
}

pub(crate) use crate::internal::workflow::workflow_write_result;
fn nonempty_metadata<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<String, D::Error> {
    let value = String::deserialize(deserializer)?;
    if value.is_empty() {
        return Err(serde::de::Error::custom(
            "required engine metadata is empty",
        ));
    }
    Ok(value)
}

fn device_identity<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<DeviceId, D::Error> {
    let value = String::deserialize(deserializer)?;
    DeviceId::parse(&value).map_err(|_| serde::de::Error::custom("invalid engine identity layout"))
}
impl Client {
    /// Borrow this connection to manage folder registrations and shares.
    /// Writes use the same lock as this client and its clones.
    pub fn folders(&self) -> crate::folders::FoldersClient<'_> {
        crate::folders::FoldersClient(self)
    }

    /// Borrow this connection to inspect peers and change device registrations.
    /// Writes use the same lock as this client and its clones.
    pub fn devices(&self) -> crate::devices::DevicesClient<'_> {
        crate::devices::DevicesClient(self)
    }

    /// Borrow this connection to inspect or transfer files.
    /// Writes use the same lock as this client and its clones.
    pub fn files(&self) -> crate::files::FilesClient<'_> {
        crate::files::FilesClient(self)
    }

    /// Borrow this connection to observe scans and synchronization.
    /// Writes use the same lock as this client and its clones.
    pub fn sync(&self) -> crate::sync::SyncClient<'_> {
        crate::sync::SyncClient(self)
    }

    /// Borrow this connection to manage Local Sync jobs.
    /// Writes use the same lock as this client and its clones.
    pub fn local_sync(&self) -> crate::sync::LocalSyncClient<'_> {
        crate::sync::LocalSyncClient(self)
    }

    /// Borrow this connection to inspect network settings and connectivity.
    /// Writes use the same lock as this client and its clones.
    pub fn network(&self) -> crate::network::NetworkClient<'_> {
        crate::network::NetworkClient(self)
    }

    /// Borrow this connection to manage the instance and its listener.
    /// Writes use the same lock as this client and its clones.
    pub fn admin(&self) -> crate::admin::AdminClient<'_> {
        crate::admin::AdminClient(self)
    }

    /// Borrow this connection to query the provider or submit an upgrade.
    /// Writes use the same lock as this client and its clones.
    pub fn upgrades(&self) -> crate::managed::UpgradesClient<'_> {
        crate::managed::UpgradesClient(self)
    }
}

async fn save_checkpoint(
    sink: &mut Option<crate::CheckpointSink<'_>>,
    receipt: crate::ControlOperationReceipt,
) -> Result<()> {
    if let Some(save) = sink {
        save.persist(receipt).await?;
    }
    Ok(())
}
