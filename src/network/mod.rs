//! Check how a device finds peers and connects to them.
//!
//! Start with [Client::network](crate::Client::network). Read the stored
//! settings, then inspect [NetworkClient::listener_status] for bound addresses
//! and [NetworkClient::connections] for the actual peer and transport.
//! Discovery records alone cannot confirm a connection or file delivery.
//!
//! Submit network and transport patches through
//! [change_preferences](crate::admin::AdminClient::change_preferences).
//! Relay and tunnel probes can generate traffic. Check the reported result
//! before attempting a separate authenticated connection.
//!
//! See [network](https://github.com/AresJef/verysync-sidecar/blob/v0.3.0/docs/public/network.md),
//! [transports](https://github.com/AresJef/verysync-sidecar/blob/v0.3.0/docs/public/transports.md),
//! [relay](https://github.com/AresJef/verysync-sidecar/blob/v0.3.0/docs/public/relay.md),
//! [remote management](https://github.com/AresJef/verysync-sidecar/blob/v0.3.0/docs/public/remote-management.md).
pub(crate) mod relay;
pub(crate) mod remote_management;
pub use crate::remote_management::DeviceTunnelProbe;
pub(crate) mod transports;

use crate::{DeviceId, Error, Result};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fmt};

/// A transport selector accepted in the fixed GUI's device configuration.
#[derive(Clone, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DeviceTransport {
    /// The TCP protocol selector.
    Tcp,
    /// The UDP protocol selector; runtime validation is separate.
    Udp,
    /// The relay selector; runtime validation is separate.
    Relay,
    /// Unrecognized readback, retained but refused by typed writes.
    #[serde(untagged)]
    Unknown(String),
}
impl fmt::Debug for DeviceTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Tcp => "DeviceTransport::Tcp",
            Self::Udp => "DeviceTransport::Udp",
            Self::Relay => "DeviceTransport::Relay",
            Self::Unknown(_) => "DeviceTransport::Unknown([REDACTED])",
        })
    }
}

/// Current listener and discovery options, independent of actual reachability.
#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkConfig {
    /// Engine-interpreted listening URLs. Empty means no configured listeners.
    pub listen_addresses: Vec<String>,
    /// Stored discovery server selectors. The fixed kernel was observed using
    /// built-in providers even after custom selectors were saved and restarted.
    /// This field does not establish which server is actually contacted.
    pub global_announce_servers: Vec<String>,
    /// Whether global discovery is enabled in configuration.
    pub global_announce_enabled: bool,
    /// Whether local discovery is enabled in configuration.
    pub local_announce_enabled: bool,
    /// Configured local discovery port.
    pub local_announce_port: u16,
    /// Engine-interpreted local multicast address.
    #[serde(rename = "localAnnounceMCAddr")]
    pub local_announce_mc_addr: String,
    /// Actual reconnection interval in seconds, including engine normalization.
    #[serde(rename = "reconnectionIntervalS")]
    pub reconnection_interval_seconds: u64,
    /// Stored outgoing-connection threshold, when reported. It does not promise
    /// that the engine will establish that many connections.
    pub connection_limit_enough: Option<u32>,
    /// Stored maximum simultaneous connections. Zero means no configured cap;
    /// a settings receipt alone does not establish an actual connection count.
    pub connection_limit_max: Option<u32>,
    /// Other actual options. Values may contain secrets; Debug omits them.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}
impl fmt::Debug for NetworkConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NetworkConfig")
            .field("listener_count", &self.listen_addresses.len())
            .field("global_discovery", &self.global_announce_enabled)
            .field("local_discovery", &self.local_announce_enabled)
            .field("extra_field_count", &self.extra.len())
            .finish_non_exhaustive()
    }
}

/// Partial network settings. Unspecified fields are never sent by PATCH.
#[derive(Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkPatch {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) listen_addresses: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) global_announce_enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) local_announce_enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) local_announce_port: Option<u16>,
    #[serde(
        rename = "localAnnounceMCAddr",
        skip_serializing_if = "Option::is_none"
    )]
    pub(crate) local_announce_mc_addr: Option<String>,
    #[serde(
        rename = "reconnectionIntervalS",
        skip_serializing_if = "Option::is_none"
    )]
    pub(crate) reconnection_interval_seconds: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) connection_limit_max: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) connection_limit_enough: Option<u32>,
}
impl NetworkPatch {
    /// Replace the listening URL list; this does not change the management URL.
    pub fn listen_addresses(mut self, values: Vec<String>) -> Self {
        self.listen_addresses = Some(values);
        self
    }
    /// Set global discovery explicitly. Observe actual results separately.
    pub fn global_discovery(mut self, value: bool) -> Self {
        self.global_announce_enabled = Some(value);
        self
    }
    /// Set local discovery explicitly. This can emit local-network traffic.
    pub fn local_discovery(mut self, value: bool) -> Self {
        self.local_announce_enabled = Some(value);
        self
    }
    /// Choose the local discovery port.
    pub fn local_discovery_port(mut self, value: crate::admin::BindPort) -> Self {
        self.local_announce_port = Some(value.wire());
        self
    }
    /// Choose the engine-interpreted local multicast address.
    pub fn local_discovery_multicast(mut self, value: impl Into<String>) -> Self {
        self.local_announce_mc_addr = Some(value.into());
        self
    }
    /// Choose whole seconds; the engine can normalize it. Zero is rejected.
    pub fn reconnection_interval_seconds(mut self, value: u64) -> Self {
        self.reconnection_interval_seconds = Some(value);
        self
    }
    /// Remove the simultaneous connection cap.
    pub fn clear_connection_limit_max(self) -> Self {
        self.connection_limit_max(0)
    }
    /// Disable the outgoing connection threshold.
    pub fn clear_connection_limit_enough(self) -> Self {
        self.connection_limit_enough(0)
    }
    /// Set the maximum simultaneous connections. Zero removes the configured
    /// cap. Observe live peers separately; existing connections are not promised
    /// to be evicted. Values above i32::MAX are refused before network I/O.
    pub fn connection_limit_max(mut self, value: u32) -> Self {
        self.connection_limit_max = Some(value);
        self
    }
    /// Set the engine's threshold for stopping additional outgoing connections.
    /// Zero disables this threshold. It is independent of the incoming maximum
    /// and does not promise that the target number of connections will form.
    /// Values above i32::MAX are refused before network I/O.
    pub fn connection_limit_enough(mut self, value: u32) -> Self {
        self.connection_limit_enough = Some(value);
        self
    }
    pub(super) fn validate_fields(&self) -> Result<()> {
        if self.is_empty() {
            return Err(Error::InvalidInput {
                reason: "network patch must contain at least one field",
                issue: crate::InputIssue::Format,
                context: crate::error::context!("NetworkPatch::validate", Validate),
            });
        }
        if self.reconnection_interval_seconds == Some(0) {
            return Err(Error::InvalidInput {
                reason: "reconnection interval must be nonzero",
                issue: crate::InputIssue::OutOfRange,
                context: crate::error::context!("NetworkPatch::validate", Validate),
            });
        }
        if [self.connection_limit_max, self.connection_limit_enough]
            .into_iter()
            .flatten()
            .any(|value| value > i32::MAX as u32)
        {
            return Err(Error::InvalidInput {
                reason: "connection limit exceeds the portable native integer range",
                issue: crate::InputIssue::OutOfRange,
                context: crate::error::context!("NetworkPatch::validate", Validate),
            });
        }
        for value in self
            .listen_addresses
            .iter()
            .flatten()
            .map(String::as_str)
            .chain(self.local_announce_mc_addr.as_deref())
        {
            if value.is_empty() || value.chars().any(char::is_control) {
                return Err(Error::InvalidInput {
                    reason: "network addresses must be nonempty without control characters",
                    issue: crate::InputIssue::Missing,
                    context: crate::error::context!("NetworkPatch::validate", Validate),
                });
            }
        }
        Ok(())
    }
}
impl fmt::Debug for NetworkPatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NetworkPatch")
            .field("changes_listeners", &self.listen_addresses.is_some())
            .field("global_discovery", &self.global_announce_enabled)
            .field("local_discovery", &self.local_announce_enabled)
            .finish_non_exhaustive()
    }
}

/// Observed connection kind, retaining unrecognized future types.
#[derive(Clone, Eq, PartialEq, Deserialize)]
pub enum PeerConnectionType {
    /// A TCP client-side connection.
    #[serde(rename = "tcp-client")]
    TcpClient,
    /// A TCP server-side connection.
    #[serde(rename = "tcp-server")]
    TcpServer,
    /// A QUIC client connection, observed with UDP-only device selectors.
    #[serde(rename = "quic-client")]
    QuicClient,
    /// A QUIC server connection, observed with UDP-only device selectors.
    #[serde(rename = "quic-server")]
    QuicServer,
    /// A relay session initiated by this peer.
    #[serde(rename = "relay-client")]
    RelayClient,
    /// A relay session accepted by this peer.
    #[serde(rename = "relay-server")]
    RelayServer,
    /// An unrecognized upstream type, not guessed as direct or relayed.
    #[serde(untagged)]
    Unknown(String),
}
impl fmt::Debug for PeerConnectionType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TcpClient => "PeerConnectionType::TcpClient",
            Self::TcpServer => "PeerConnectionType::TcpServer",
            Self::QuicClient => "PeerConnectionType::QuicClient",
            Self::QuicServer => "PeerConnectionType::QuicServer",
            Self::RelayClient => "PeerConnectionType::RelayClient",
            Self::RelayServer => "PeerConnectionType::RelayServer",
            Self::Unknown(_) => "PeerConnectionType::Unknown([REDACTED])",
        })
    }
}
/// Fresh peer connection data; absent metrics remain unknown, not zero.
#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PeerConnection {
    /// The engine's actual connected flag.
    pub connected: bool,
    /// Reported device-level pause, when present.
    pub paused: Option<bool>,
    /// Reported connection address; does not grant access or verify a peer itself.
    pub address: Option<String>,
    /// Transport observed for this peer. A missing or null value leaves the route unknown.
    #[serde(rename = "type")]
    pub connection_type: Option<PeerConnectionType>,
    /// Cumulative incoming bytes, when reported.
    pub in_bytes_total: Option<u64>,
    /// Cumulative outgoing bytes, when reported.
    pub out_bytes_total: Option<u64>,
    /// Local-network classification. Missing or null differs from `Some(false)`.
    pub is_local: Option<bool>,
    /// Upstream connection timestamp, without timezone conversion.
    pub started_at: Option<String>,
    /// Other actual fields, including unmodeled primary-connection metadata.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}
impl fmt::Debug for PeerConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerConnection")
            .field("connected", &self.connected)
            .field("paused", &self.paused)
            .field("connection_type", &self.connection_type)
            .field("extra_field_count", &self.extra.len())
            .finish_non_exhaustive()
    }
}
/// Engine-reported aggregate connection counters.
#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionTotals {
    /// Reported incoming bytes; missing remains unknown.
    pub in_bytes_total: Option<u64>,
    /// Reported outgoing bytes; missing remains unknown.
    pub out_bytes_total: Option<u64>,
    /// Other actual fields, hidden from Debug.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}
impl fmt::Debug for ConnectionTotals {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectionTotals")
            .field("in_bytes_total", &self.in_bytes_total)
            .field("out_bytes_total", &self.out_bytes_total)
            .finish_non_exhaustive()
    }
}
/// One engine response, not a transfer-completion or durable-presence receipt.
#[derive(Clone, Deserialize)]
pub struct ConnectionSnapshot {
    /// Actual peer entries. An absent ID is not a fabricated disconnected record.
    pub connections: BTreeMap<DeviceId, PeerConnection>,
    /// Aggregate counters, when the engine supplies them.
    pub total: Option<ConnectionTotals>,
    /// Other response fields, omitted from ordinary formatting.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}
impl fmt::Debug for ConnectionSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectionSnapshot")
            .field("peer_count", &self.connections.len())
            .field("total", &self.total)
            .field("extra_field_count", &self.extra.len())
            .finish_non_exhaustive()
    }
}

/// Actual status for one configured listener/service key.
#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListenerStatus {
    /// Current engine error, if reported; not inferred from empty addresses.
    pub error: Option<String>,
    /// Actual engine-reported local addresses.
    pub lan_addresses: Vec<String>,
    /// Actual engine-reported external addresses, not independent WAN proof.
    pub wan_addresses: Vec<String>,
    /// Other actual fields, omitted from ordinary formatting.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}
impl fmt::Debug for ListenerStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ListenerStatus")
            .field("error_present", &self.error.is_some())
            .field("lan_address_count", &self.lan_addresses.len())
            .field("wan_address_count", &self.wan_addresses.len())
            .finish_non_exhaustive()
    }
}

/// One actual discovery-cache record. An entry does not establish connectivity.
#[derive(Clone, Deserialize)]
pub struct DiscoveryRecord {
    /// Engine-reported candidate addresses, retained exactly as received.
    pub addresses: Vec<String>,
    /// Other actual metadata; absent information is not invented.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}
impl fmt::Debug for DiscoveryRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DiscoveryRecord")
            .field("address_count", &self.addresses.len())
            .field("extra_field_count", &self.extra.len())
            .finish_non_exhaustive()
    }
}

pub use crate::relay::RelayProbe;
pub use crate::relay::RelayProbeResult;
pub use crate::relay::RelayRuntimeOptions;
pub use crate::relay::RelayServerConfig;
pub use crate::relay::RelayServerPatch;
pub use crate::relay::RelayServerStatus;
pub use crate::relay::RelayUrl;
pub use crate::transports::TrackerStatus;
pub use crate::transports::TransportConfig;
pub use crate::transports::TransportPatch;
pub use crate::transports::TransportStatus;

crate::internal::redact::private_debug!(NetworkClient<'_>);

/// Borrow this handle from [Client::network](crate::Client::network).
///
/// Copies share the parent connection and its write lock with other handles
/// and client clones. Coordinate separately with independent connections and
/// external writers. Dropping the handle leaves the engine running.
#[derive(Clone, Copy)]
pub struct NetworkClient<'a>(pub(crate) &'a crate::Client);

impl NetworkPatch {
    /// Count selected wire fields, including explicit clears.
    pub fn selected_field_count(&self) -> usize {
        usize::from(self.listen_addresses.is_some())
            + usize::from(self.global_announce_enabled.is_some())
            + usize::from(self.local_announce_enabled.is_some())
            + usize::from(self.local_announce_port.is_some())
            + usize::from(self.local_announce_mc_addr.is_some())
            + usize::from(self.reconnection_interval_seconds.is_some())
            + usize::from(self.connection_limit_max.is_some())
            + usize::from(self.connection_limit_enough.is_some())
    }
    /// Whether no fields were selected.
    pub fn is_empty(&self) -> bool {
        self.selected_field_count() == 0
    }
    /// Select an empty list for listen addresses. Omitting this field leaves it unchanged.
    pub fn clear_listen_addresses(self) -> Self {
        self.listen_addresses(Vec::new())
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
                crate::error::context!("NetworkPatch::validate", Validate),
            )
        })
    }
    fn validate_submission(&self) -> crate::Result<()> {
        crate::admin::preferences::validate_patch(self)?;
        self.validate_fields()
    }
}

/// A transfer rate in KiB per second.
#[non_exhaustive]
#[derive(Clone, Copy)]
pub enum RateLimitKibPerSecond {
    /// Remove the rate cap.
    Unlimited,
    /// Apply a positive rate cap.
    Limited(std::num::NonZeroU32),
}
impl RateLimitKibPerSecond {
    /// Return the native unsigned value, with zero denoting unlimited.
    pub fn get(self) -> u32 {
        match self {
            Self::Unlimited => 0,
            Self::Limited(n) => n.get(),
        }
    }
    /// Check portability to a signed native integer.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the selected rate exceeds the signed native range.
    pub fn wire(self) -> crate::Result<i32> {
        match self {
            Self::Unlimited => Ok(0),
            Self::Limited(n) => i32::try_from(n.get()).map_err(|_| crate::Error::InvalidInput {
                reason: "native selection exceeds signed 32-bit range",
                issue: crate::InputIssue::OutOfRange,
                context: crate::error::context!("RateLimitKibPerSecond::wire", Validate),
            }),
        }
    }
}
#[test]
fn native_limit_rejects_unsigned_overflow() {
    assert_eq!(RateLimitKibPerSecond::Unlimited.wire().unwrap(), 0);
    assert_eq!(
        RateLimitKibPerSecond::Limited(std::num::NonZeroU32::MIN)
            .wire()
            .unwrap(),
        1
    );
    assert!(RateLimitKibPerSecond::Limited(std::num::NonZeroU32::MAX)
        .wire()
        .is_err());
}

crate::internal::redact::private_debug!(RateLimitKibPerSecond);
