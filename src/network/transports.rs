//! Explicit transport settings and separately reported tracker/NAT state.
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fmt};

/// Read the stored protocol choices. Check the peer connection for the protocol in use.
#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TransportConfig {
    /// Whether the built-in tracker is enabled.
    pub tracker_enabled: bool,
    /// Whether UDP transport is enabled.
    pub udp_enabled: bool,
    /// Configured UDP port.
    pub udp_port: u16,
    /// Whether automatic NAT mapping is enabled.
    pub nat_enabled: bool,
    /// Whether relay client transport is enabled.
    pub relays_enabled: bool,
    /// Whether TCP punching is enabled; distinct from NAT mapping.
    pub tcp_punch_enabled: bool,
    /// Explicit STUN server selectors. Empty is retained as returned.
    pub stun_servers: Vec<String>,
    /// Explicit relay client addresses. This does not enable a relay server.
    pub custom_relay_addresses: Vec<String>,
    /// Configured NAT lease in whole minutes.
    pub nat_lease_minutes: u32,
    /// Configured NAT renewal in whole minutes.
    pub nat_renewal_minutes: u32,
    /// Configured NAT operation timeout in whole seconds.
    pub nat_timeout_seconds: u32,
    /// Other actual settings; values may contain private data.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}
impl fmt::Debug for TransportConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TransportConfig")
            .field("tracker_enabled", &self.tracker_enabled)
            .field("udp_enabled", &self.udp_enabled)
            .field("nat_enabled", &self.nat_enabled)
            .field("relays_enabled", &self.relays_enabled)
            .finish_non_exhaustive()
    }
}

/// Send only explicitly selected transport settings. Network traffic can result.
#[derive(Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TransportPatch {
    #[serde(skip_serializing_if = "Option::is_none")]
    tracker_enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    udp_enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    udp_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    nat_enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    relays_enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tcp_punch_enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stun_servers: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    custom_relay_addresses: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    nat_lease_minutes: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    nat_renewal_minutes: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    nat_timeout_seconds: Option<u32>,
}
impl TransportPatch {
    /// Explicitly enable or disable the built-in tracker.
    pub fn tracker(mut self, enabled: bool) -> Self {
        self.tracker_enabled = Some(enabled);
        self
    }
    /// Explicitly enable or disable UDP transport.
    pub fn udp(mut self, enabled: bool) -> Self {
        self.udp_enabled = Some(enabled);
        self
    }
    /// Select a nonzero UDP port independently of listener and management ports.
    pub fn udp_port(mut self, port: crate::NonZeroPort) -> Self {
        self.udp_port = Some(port.get());
        self
    }
    /// Explicitly enable or disable NAT mapping.
    pub fn nat_mapping(mut self, enabled: bool) -> Self {
        self.nat_enabled = Some(enabled);
        self
    }
    /// Explicitly enable or disable relay client transport.
    pub fn relay_client(mut self, enabled: bool) -> Self {
        self.relays_enabled = Some(enabled);
        self
    }
    /// Explicitly enable or disable TCP punching.
    pub fn tcp_punching(mut self, enabled: bool) -> Self {
        self.tcp_punch_enabled = Some(enabled);
        self
    }
    /// Replace STUN server selectors without enabling NAT mapping or UDP.
    pub fn stun_servers(mut self, values: Vec<String>) -> Self {
        self.stun_servers = Some(values);
        self
    }
    /// Replace relay addresses without enabling relay client transport.
    pub fn relay_addresses(mut self, values: Vec<crate::network::RelayUrl>) -> Self {
        self.custom_relay_addresses = Some(
            values
                .into_iter()
                .map(|url| url.as_str().to_owned())
                .collect(),
        );
        self
    }
    /// Select the NAT lease duration in whole minutes.
    pub fn nat_lease_minutes(mut self, value: u32) -> Self {
        self.nat_lease_minutes = Some(value);
        self
    }
    /// Select the NAT renewal duration in whole minutes.
    pub fn nat_renewal_minutes(mut self, value: u32) -> Self {
        self.nat_renewal_minutes = Some(value);
        self
    }
    /// Select the NAT request timeout in whole seconds.
    pub fn nat_timeout_seconds(mut self, value: u32) -> Self {
        self.nat_timeout_seconds = Some(value);
        self
    }
    pub(super) fn validate_fields(&self) -> Result<()> {
        if self.is_empty() {
            return Err(Error::InvalidInput {
                reason: "transport patch must contain at least one field",
                issue: crate::InputIssue::Format,
                context: crate::error::context!("TransportPatch::validate", Validate),
            });
        }
        for value in self
            .stun_servers
            .iter()
            .chain(self.custom_relay_addresses.iter())
            .flatten()
        {
            if value.is_empty() || value.chars().any(char::is_control) {
                return Err(Error::InvalidInput {
                    reason: "transport addresses must be nonempty without controls",
                    issue: crate::InputIssue::Missing,
                    context: crate::error::context!("TransportPatch::validate", Validate),
                });
            }
        }
        Ok(())
    }
}
impl fmt::Debug for TransportPatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TransportPatch")
            .field("tracker", &self.tracker_enabled)
            .field("udp", &self.udp_enabled)
            .field("nat", &self.nat_enabled)
            .field("relay_client", &self.relays_enabled)
            .finish_non_exhaustive()
    }
}
/// Current tracker observations, with unknown states and metadata retained.
#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrackerStatus {
    /// Actual state label; an unfamiliar value is not guessed as connected.
    #[serde(rename = "connectStatus")]
    pub connection_state: String,
    /// Actual reason when provided. It may contain private network information.
    pub disconnect_reason: Option<String>,
    /// Other actual fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}
impl fmt::Debug for TrackerStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrackerStatus")
            .field("has_disconnect_reason", &self.disconnect_reason.is_some())
            .finish_non_exhaustive()
    }
}
/// Engine-reported tracker and NAT state, not an independent traversal test.
#[derive(Clone, Deserialize)]
pub struct TransportStatus {
    /// Reported NAT classification; unknown remains the upstream unknown label.
    #[serde(rename = "natType")]
    pub nat_type: String,
    /// Actual tracker state.
    #[serde(rename = "trackerStatus")]
    pub tracker: TrackerStatus,
}
impl fmt::Debug for TransportStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TransportStatus")
            .field("tracker", &self.tracker)
            .finish_non_exhaustive()
    }
}

impl TransportPatch {
    /// Count selected wire fields, including explicit clears.
    pub fn selected_field_count(&self) -> usize {
        usize::from(self.tracker_enabled.is_some())
            + usize::from(self.udp_enabled.is_some())
            + usize::from(self.udp_port.is_some())
            + usize::from(self.nat_enabled.is_some())
            + usize::from(self.relays_enabled.is_some())
            + usize::from(self.tcp_punch_enabled.is_some())
            + usize::from(self.stun_servers.is_some())
            + usize::from(self.custom_relay_addresses.is_some())
            + usize::from(self.nat_lease_minutes.is_some())
            + usize::from(self.nat_renewal_minutes.is_some())
            + usize::from(self.nat_timeout_seconds.is_some())
    }
    /// Whether no fields were selected.
    pub fn is_empty(&self) -> bool {
        self.selected_field_count() == 0
    }
    /// Select an empty list for STUN servers. Omitting this field leaves it unchanged.
    pub fn clear_stun_servers(self) -> Self {
        self.stun_servers(Vec::new())
    }
    /// Select an empty list for relay addresses. Omitting this field leaves it unchanged.
    pub fn clear_relay_addresses(self) -> Self {
        self.relay_addresses(Vec::new())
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
                crate::error::context!("TransportPatch::validate", Validate),
            )
        })
    }
    fn validate_submission(&self) -> crate::Result<()> {
        crate::admin::preferences::validate_patch(self)?;
        self.validate_fields()
    }
}
