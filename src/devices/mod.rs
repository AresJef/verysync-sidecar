//! Register a remote device or change how this instance treats a peer.
//!
//! Start with [`Client::devices`](crate::Client::devices). Use `list` to find
//! configured identities, including this instance. Use `get` for a known ID.
//! Read `defaults` before choosing overrides for a new peer.
//!
//! [Configure a peer](https://github.com/AresJef/verysync-sidecar/blob/v0.3.0/docs/public/devices.md) with `create` or change selected
//! fields with `update`. To keep submission and readback together, choose
//! `create_and_verify` or `update_and_verify`. Check live connections separately.
//!
//! For [folder offers](https://github.com/AresJef/verysync-sidecar/blob/v0.3.0/docs/public/invitations.md), use `client.folders()`.
//! After an interrupted removal, [reopen the receipt](https://github.com/AresJef/verysync-sidecar/blob/v0.3.0/docs/public/devices.md#recover-a-device-removal-result-after-an-interruption)
//! before deciding whether another change is needed.
pub(crate) mod device_options;
/// Select whether to wait for disconnection before deleting the registration.
#[derive(Debug, Clone, Copy)]
pub enum DeviceRemovalMode {
    /// Delete directly, without pausing the peer.
    Direct,
    /// Pause if necessary and confirm disconnection before deleting.
    DisconnectFirst {
        /// Total removal deadline including checkpoint persistence.
        timeout: std::time::Duration,
    },
}

use crate::{DeviceId, DeviceTransport, Error, FolderId, Result};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fmt};

/// Compression setting reported by the selected engine.
#[derive(Clone, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DeviceCompression {
    /// Compress all eligible data.
    Always,
    /// Compress protocol metadata.
    Metadata,
    /// Do not request compression.
    Never,
    /// An unrecognized readback value, retained for explicit inspection.
    /// Typed mutations reject this variant rather than guessing its semantics.
    #[serde(untagged)]
    Unknown(String),
}
impl fmt::Debug for DeviceCompression {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Always => "DeviceCompression::Always",
            Self::Metadata => "DeviceCompression::Metadata",
            Self::Never => "DeviceCompression::Never",
            Self::Unknown(_) => "DeviceCompression::Unknown([REDACTED])",
        })
    }
}

/// A device configuration snapshot. This is not proof of a live peer connection.
#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceConfig {
    /// Actual configured certificate identity.
    #[serde(rename = "deviceID")]
    pub device_id: DeviceId,
    /// Configured display name, which the engine may later update on connection.
    pub name: String,
    /// Engine-interpreted peer addresses, such as `dynamic` or `tcp://host:port`.
    /// These are protocol addresses, not local filesystem paths.
    pub addresses: Vec<String>,
    /// Current compression setting, retaining future unknown values.
    pub compression: DeviceCompression,
    /// Device-level pause setting, independent of folder or instance pauses.
    pub paused: bool,
    /// Native permission for this peer to request remote management. This does
    /// not establish a license, a usable tunnel or a successful GUI session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_tunnel: Option<bool>,
    /// Native remote GUI port selection, if reported. This is target-side
    /// configuration, not an address to discover or contact automatically.
    #[serde(
        rename = "remoteGUIPort",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub remote_gui_port: Option<u16>,
    /// Actual transport selectors, if reported. An empty list means engine policy,
    /// not proof that every transport is disabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_transports: Option<Vec<DeviceTransport>>,
    /// Per-device upload limit in KiB/s; zero removes this device limiter.
    #[serde(
        rename = "maxSendKbps",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub max_send_kib_per_second: Option<u32>,
    /// Per-device download limit in KiB/s; independent of the global limiter.
    #[serde(
        rename = "maxRecvKbps",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub max_receive_kib_per_second: Option<u32>,
    /// Other actual fields. Values can be sensitive; Debug omits them.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}
impl fmt::Debug for DeviceConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceConfig")
            .field("paused", &self.paused)
            .field("address_count", &self.addresses.len())
            .field("extra_field_count", &self.extra.len())
            .finish_non_exhaustive()
    }
}
impl DeviceConfig {
    /// Decode additional actual peer selections without another request.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the advanced configuration contains invalid native fields.
    pub fn advanced_configuration(&self) -> Result<crate::DeviceAdvancedConfig> {
        crate::DeviceAdvancedConfig::from_fields(&self.extra)
    }
}

/// Actual device defaults. The template's identity may be empty, unlike a peer ID.
#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceDefaults {
    /// Default display name.
    pub name: String,
    /// Default peer address policy.
    pub addresses: Vec<String>,
    /// Default compression policy.
    pub compression: DeviceCompression,
    /// Default device-level pause.
    pub paused: bool,
    /// Default native remote-management permission for newly registered peers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_tunnel: Option<bool>,
    /// Default native remote GUI port selection, if reported.
    #[serde(
        rename = "remoteGUIPort",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub remote_gui_port: Option<u16>,
    /// Actual default selectors, if supplied. Empty follows the engine policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_transports: Option<Vec<DeviceTransport>>,
    /// Per-device upload limit in KiB/s; zero removes this device limiter.
    #[serde(
        rename = "maxSendKbps",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub max_send_kib_per_second: Option<u32>,
    /// Per-device download limit in KiB/s; independent of the global limiter.
    #[serde(
        rename = "maxRecvKbps",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub max_receive_kib_per_second: Option<u32>,
    /// Unmodeled defaults, preserved verbatim when creating a peer.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}
impl fmt::Debug for DeviceDefaults {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceDefaults")
            .field("paused", &self.paused)
            .field("address_count", &self.addresses.len())
            .field("extra_field_count", &self.extra.len())
            .finish_non_exhaustive()
    }
}
impl DeviceDefaults {
    /// Decode additional actual creation selections. Missing fields stay absent.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the advanced configuration contains invalid native fields.
    pub fn advanced_configuration(&self) -> Result<crate::DeviceAdvancedConfig> {
        crate::DeviceAdvancedConfig::from_fields(&self.extra)
    }
}

/// Explicit peer changes. Unspecified fields are not sent by PATCH.
#[derive(Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DevicePatch {
    #[serde(flatten)]
    advanced: Option<crate::DeviceAdvancedPatch>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) addresses: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) compression: Option<DeviceCompression>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) paused: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) allow_tunnel: Option<bool>,
    #[serde(rename = "remoteGUIPort", skip_serializing_if = "Option::is_none")]
    pub(crate) remote_gui_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) allowed_transports: Option<Vec<DeviceTransport>>,
    #[serde(rename = "maxSendKbps", skip_serializing_if = "Option::is_none")]
    pub(crate) max_send_kib_per_second: Option<u32>,
    #[serde(rename = "maxRecvKbps", skip_serializing_if = "Option::is_none")]
    pub(crate) max_receive_kib_per_second: Option<u32>,
}
impl DevicePatch {
    /// Select additional peer fields through the same guarded mutation path.
    /// This replaces the selected advanced subpatch, without changing other fields.
    pub fn advanced_configuration(mut self, patch: crate::DeviceAdvancedPatch) -> Self {
        self.advanced = Some(patch);
        self
    }
    /// Explicitly grant or revoke this peer's native remote-management permission.
    /// Granting it does not purchase, issue or validate a license.
    pub fn allow_tunnel(mut self, value: bool) -> Self {
        self.allow_tunnel = Some(value);
        self
    }
    /// Select an explicit nonzero native remote GUI port. The library never
    /// discovers a port or uses this field as a management connection address.
    pub fn remote_gui_port(mut self, value: crate::NonZeroPort) -> Self {
        self.remote_gui_port = Some(value.get());
        self
    }
    /// Set the display name, including an explicitly empty name.
    pub fn name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }
    /// Replace this peer's explicit protocol address list.
    /// The library does not resolve, connect to, or infer reachability of them.
    pub fn addresses(mut self, addresses: Vec<String>) -> Self {
        self.addresses = Some(addresses);
        self
    }
    /// Select one of the known compression values.
    pub fn compression(mut self, compression: DeviceCompression) -> Self {
        self.compression = Some(compression);
        self
    }
    /// Set only this device's pause layer.
    pub fn paused(mut self, paused: bool) -> Self {
        self.paused = Some(paused);
        self
    }
    /// Replace explicit protocol selectors; an empty list asks for engine policy.
    /// A matching readback does not prove a UDP/relay path has been exercised.
    pub fn allowed_transports(mut self, values: Vec<DeviceTransport>) -> Self {
        self.allowed_transports = Some(values);
        self
    }
    /// Set this peer's upload limit in KiB/s; Unlimited removes this limiter.
    pub fn max_send_kib_per_second(mut self, value: crate::network::RateLimitKibPerSecond) -> Self {
        self.max_send_kib_per_second = Some(value.get());
        self
    }
    /// Set this peer's download limit in KiB/s; Unlimited removes this limiter.
    pub fn max_receive_kib_per_second(
        mut self,
        value: crate::network::RateLimitKibPerSecond,
    ) -> Self {
        self.max_receive_kib_per_second = Some(value.get());
        self
    }
    fn validate_fields(&self) -> Result<()> {
        for rate in [
            self.max_send_kib_per_second,
            self.max_receive_kib_per_second,
        ]
        .into_iter()
        .flatten()
        {
            crate::scheduling::validate_rate(rate)?;
        }

        if self.is_empty() {
            return Err(Error::InvalidInput {
                reason: "device patch must contain at least one field",
                issue: crate::InputIssue::Format,
                context: crate::error::context!("DevicePatch::validate", Validate),
            });
        }
        if matches!(self.compression, Some(DeviceCompression::Unknown(_))) {
            return Err(Error::InvalidInput {
                reason: "unknown device compression cannot be submitted by a typed mutation",
                issue: crate::InputIssue::Format,
                context: crate::error::context!("DevicePatch::validate", Validate),
            });
        }
        if self
            .allowed_transports
            .as_ref()
            .is_some_and(|v| v.iter().any(|t| matches!(t, DeviceTransport::Unknown(_))))
        {
            return Err(Error::InvalidInput {
                reason: "unknown device transport cannot be submitted by a typed mutation",
                issue: crate::InputIssue::Format,
                context: crate::error::context!("DevicePatch::validate", Validate),
            });
        }
        if self.addresses.as_ref().is_some_and(|values| {
            values
                .iter()
                .any(|v| v.is_empty() || v.chars().any(char::is_control))
        }) {
            return Err(Error::InvalidInput {
                reason: "device addresses must be nonempty values without control characters",
                issue: crate::InputIssue::Missing,
                context: crate::error::context!("DevicePatch::validate", Validate),
            });
        }
        Ok(())
    }
    pub(crate) fn matches(&self, value: &DeviceConfig) -> bool {
        self.advanced
            .as_ref()
            .is_none_or(|v| v.matches(&value.extra))
            && self.name.as_ref().is_none_or(|v| *v == value.name)
            && self
                .addresses
                .as_ref()
                .is_none_or(|v| *v == value.addresses)
            && self
                .compression
                .as_ref()
                .is_none_or(|v| *v == value.compression)
            && self.paused.is_none_or(|v| v == value.paused)
            && self
                .allow_tunnel
                .is_none_or(|v| value.allow_tunnel == Some(v))
            && self
                .remote_gui_port
                .is_none_or(|v| value.remote_gui_port == Some(v))
            && self
                .max_send_kib_per_second
                .is_none_or(|v| value.max_send_kib_per_second == Some(v))
            && self
                .max_receive_kib_per_second
                .is_none_or(|v| value.max_receive_kib_per_second == Some(v))
            && self
                .allowed_transports
                .as_ref()
                .is_none_or(|v| value.allowed_transports.as_ref() == Some(v))
    }
    pub(crate) fn validate_advanced_readback(
        &self,
        fields: &BTreeMap<String, serde_json::Value>,
    ) -> Result<()> {
        if self.advanced.is_some() {
            crate::DeviceAdvancedConfig::from_fields(fields)?;
        }
        Ok(())
    }
}
impl fmt::Debug for DevicePatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DevicePatch")
            .field("changes_advanced", &self.advanced.is_some())
            .field("changes_name", &self.name.is_some())
            .field("changes_addresses", &self.addresses.is_some())
            .field("changes_compression", &self.compression.is_some())
            .field("changes_transports", &self.allowed_transports.is_some())
            .field("paused", &self.paused)
            .finish()
    }
}

/// A new exact peer identity plus explicit overrides of this instance's defaults.
#[derive(Clone)]
pub struct CreateDeviceOptions {
    pub(crate) id: DeviceId,
    pub(crate) patch: DevicePatch,
}
impl CreateDeviceOptions {
    /// Create a new peer with upstream defaults; do not replace an existing ID.
    pub fn new(id: DeviceId) -> Self {
        Self {
            id,
            patch: DevicePatch::default(),
        }
    }
    /// Supply explicit overrides, preserving all other engine defaults.
    pub fn settings(mut self, patch: DevicePatch) -> Self {
        self.patch = patch;
        self
    }
    /// The requested identity, useful for reconciling cancellation or lost replies.
    pub fn device_id(&self) -> &DeviceId {
        &self.id
    }
}
impl fmt::Debug for CreateDeviceOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateDeviceOptions")
            .field("settings", &self.patch)
            .finish_non_exhaustive()
    }
}

/// Configuration readback following one creation or patch, not transfer evidence.
#[derive(Clone, Debug)]
pub struct DeviceUpdate {
    /// The current engine-reported device configuration.
    pub configuration: DeviceConfig,
    /// Whether every explicit requested field matches this readback.
    pub requested_fields_match: bool,
}

/// What the selected endpoint reports about a specific remote registration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum DeviceWorkflowOutcome {
    /// The configured peer already had the requested fields.
    AlreadyMatched,
    /// The current exact configuration matches the requested fields.
    CurrentMatches,
    /// The peer's current configuration is absent or differs.
    CurrentDiffers,
    /// The operation ended before dispatching a request.
    NotSubmitted,
    /// The complete native response refused the request.
    Rejected,
    /// The current configuration could not be verified.
    Unconfirmed,
}

/// Original device write and separately verified configuration and connectivity.
#[derive(Debug)]
#[non_exhaustive]
#[must_use]
pub struct DeviceWorkflowReport {
    /// State of the selected peer's requested configuration.
    pub outcome: DeviceWorkflowOutcome,
    /// Transport facts about the single optional write.
    pub write: crate::ManagementWriteEvidence,
    /// `None` when the patch already matched. Preserve `Some(Err(error))`
    /// even when a later read shows the requested settings.
    pub original: Option<Result<()>>,
    /// The exact current remote device, when it was observed.
    pub observed: Option<DeviceConfig>,
    /// Latest exact peer entry during the requested connectivity check.
    pub connection: Option<crate::PeerConnection>,
    /// Whether the optional connected state was observed. A missing native
    /// connection record cannot prove the device disconnected.
    pub expected_connection_observed: Option<bool>,
    /// Why trustworthy data or a desired connection state could not be observed.
    pub observation_error: Option<Error>,
}

impl DeviceWorkflowReport {
    /// Summarize the configuration and an optional connection goal.
    pub fn completion(&self) -> crate::OperationCompletion {
        match self.outcome {
            DeviceWorkflowOutcome::AlreadyMatched | DeviceWorkflowOutcome::CurrentMatches => {
                if self.expected_connection_observed == Some(false) {
                    crate::OperationCompletion::PartiallyCompleted
                } else {
                    crate::OperationCompletion::Completed
                }
            }
            DeviceWorkflowOutcome::Unconfirmed => crate::OperationCompletion::Unconfirmed,
            _ => crate::OperationCompletion::GoalNotMet,
        }
    }
}

impl fmt::Display for DeviceWorkflowReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.outcome {
            DeviceWorkflowOutcome::AlreadyMatched => "The selected device configuration already matched.",
            DeviceWorkflowOutcome::CurrentMatches => "The current configuration for the selected device matches.",
            DeviceWorkflowOutcome::CurrentDiffers => "The selected device is absent or reports a different configuration.",
            DeviceWorkflowOutcome::NotSubmitted => "The call ended before sending a change for the selected device.",
            DeviceWorkflowOutcome::Rejected => "VerySync declined the device change. Check management permissions.",
            DeviceWorkflowOutcome::Unconfirmed => "The current device configuration could not be verified. Check the selected registration before trying again.",
        })?;
        if self.expected_connection_observed == Some(false) {
            f.write_str(" The requested connection state was not confirmed.")?;
        }
        if self.outcome == DeviceWorkflowOutcome::NotSubmitted {
            if let Some(Err(source)) = &self.original {
                write!(f, " {source}")?;
            }
        }
        Ok(())
    }
}

/// Observations following one device DELETE. No local file deletion is requested.
#[derive(Clone, Debug)]
pub struct DeviceRemoval {
    /// Configuration observed immediately before the modifying request.
    pub previous_configuration: DeviceConfig,
    /// Whether the exact ID is absent from the following device snapshot.
    pub configuration_absent: bool,
    /// Folder IDs still referring to the peer in the following folder snapshot.
    /// An empty list observes detachment, not synchronization or file deletion.
    pub remaining_folder_associations: Vec<FolderId>,
}

pub use crate::client::DeviceRemovalEffect;
pub use crate::client::DeviceRemovalRecovery;
pub use crate::device_options::DeviceAdvancedConfig;
pub use crate::device_options::DeviceAdvancedPatch;
pub use crate::device_options::IntroductionSource;

crate::internal::redact::private_debug!(DevicesClient<'_>);

/// Borrow `client.devices()` to configure remote peers.
///
/// Copies borrow the same client and share its authenticated connection and
/// write lock with client clones. Coordinate writes from independent clients separately.
#[derive(Clone, Copy)]
pub struct DevicesClient<'a>(pub(crate) &'a crate::Client);

impl DevicePatch {
    /// Count selected wire fields, including explicit clears.
    pub fn selected_field_count(&self) -> usize {
        usize::from(self.name.is_some())
            + usize::from(self.addresses.is_some())
            + usize::from(self.compression.is_some())
            + usize::from(self.paused.is_some())
            + usize::from(self.allow_tunnel.is_some())
            + usize::from(self.remote_gui_port.is_some())
            + usize::from(self.allowed_transports.is_some())
            + usize::from(self.max_send_kib_per_second.is_some())
            + usize::from(self.max_receive_kib_per_second.is_some())
            + self
                .advanced
                .as_ref()
                .map_or(0, |patch| patch.selected_field_count())
    }
    /// Whether no fields were selected.
    pub fn is_empty(&self) -> bool {
        self.selected_field_count() == 0
    }
    /// Send an empty peer name. The engine can later adopt a name on connection.
    pub fn clear_name(self) -> Self {
        self.name("")
    }
    /// Replace the entire address list with an empty list.
    pub fn clear_addresses(self) -> Self {
        self.addresses(Vec::new())
    }
    /// Send an empty list to use engine policy for allowed transports.
    pub fn clear_allowed_transports(self) -> Self {
        self.allowed_transports(Vec::new())
    }
    pub(crate) fn validate_selection(&self, required: bool) -> Result<()> {
        if !required && self.is_empty() && self.advanced.is_none() {
            return Ok(());
        }
        self.validate()
    }
    /// Validate all selected fields before submission.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for an invalid field selection or incompatible values.
    pub fn validate(&self) -> crate::Result<()> {
        self.validate_submission().map_err(|error| {
            crate::core::validation_at(
                error,
                crate::error::context!("DevicePatch::validate", Validate),
            )
        })
    }
    fn validate_submission(&self) -> crate::Result<()> {
        if let Some(patch) = &self.advanced {
            patch.validate_for_write()?;
        }
        crate::admin::preferences::validate_patch(self)?;
        const DIRECT: &[&str] = &[
            "tcp", "tcp4", "tcp6", "udp", "udp4", "udp6", "quic", "quic4", "quic6",
        ];
        for address in self.addresses.iter().flatten() {
            let Some((scheme, _)) = address.trim_start().split_once("://") else {
                continue;
            };
            if scheme.eq_ignore_ascii_case("relay") {
                crate::network::relay::RelayUrl::parse(address)?;
            } else if DIRECT
                .iter()
                .any(|known| scheme.eq_ignore_ascii_case(known))
            {
                crate::internal::validate::authority(address, DIRECT)
                    .map_err(crate::admin::preferences::validation_error)?;
            }
        }
        self.validate_fields()
    }
}

#[test]
fn device_destinations_enforce_remote_ports_and_keep_selectors() {
    let device = |address: &str| {
        DevicePatch::default()
            .addresses(vec![address.into()])
            .validate()
    };
    for host in ["127.0.0.1", "[::1]"] {
        for (port, valid) in [("0", false), ("000", false), ("22000", true)] {
            for scheme in ["relay", "ReLaY"] {
                let url = format!("{scheme}://{host}:{port}/");
                assert_eq!(device(&url).is_ok(), valid);
                assert_eq!(
                    crate::network::RelayUrl::parse(&url)
                        .and_then(|url| crate::network::TransportPatch::default()
                            .relay_addresses(vec![url])
                            .validate())
                        .is_ok(),
                    valid
                );
            }
            for scheme in ["tcp", "TCP", "udp", "QuIc", "tcp4", "udp6"] {
                assert_eq!(device(&format!("{scheme}://{host}:{port}")).is_ok(), valid);
            }
        }
    }
    assert!(device("dynamic").is_ok());
    assert!(device("default").is_ok());
    assert!(device("relay://user@host:22000/").is_err());
}
