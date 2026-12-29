//! Authenticated network settings and separately observed live state.
use crate::{
    ConnectionSnapshot, DeviceId, DiscoveryRecord, Error, ListenerStatus, NetworkConfig, Result,
};
use serde::Deserialize;
use std::collections::BTreeMap;

impl crate::network::NetworkClient<'_> {
    /// Read actual listener/discovery settings, preserving unmodeled options.
    /// Compare these settings with `listener_status` and `connections` on the same device.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn network_configuration(self) -> Result<NetworkConfig> {
        crate::error::at_entry!("NetworkClient::network_configuration", async move {
            #[derive(Deserialize)]
            struct Config {
                options: NetworkConfig,
            }
            let config: Config = self
                .0
                .connection
                .get_json("read network configuration", "rest/config")
                .await?;
            Ok(config.options)
        })
        .await
    }

    /// Read a fresh peer snapshot after checking the target identity.
    /// A missing peer is distinct from a present `connected: false` entry.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn connections(self) -> Result<ConnectionSnapshot> {
        crate::error::at_entry!("NetworkClient::connections", async move {
            self.0.system_status().await?;
            self.0
                .connection
                .get_json("read peer connections", "rest/system/connections")
                .await
        })
        .await
    }

    /// Read actual listener/service addresses and errors with identity checking.
    /// External-address reports are not an independent test of WAN reachability.
    ///
    /// # Errors
    ///
    /// Returns `IdentityMismatch` if the responding device differs from the connected device.
    /// Transport and response decoding errors also propagate.
    pub async fn listener_status(self) -> Result<BTreeMap<String, ListenerStatus>> {
        crate::error::at_entry!("NetworkClient::listener_status", async move {
            #[derive(Deserialize)]
            struct Status {
                #[serde(rename = "myID")]
                identity: DeviceId,
                #[serde(rename = "connectionServiceStatus")]
                listeners: BTreeMap<String, ListenerStatus>,
            }
            let status: Status = self
                .0
                .connection
                .get_json("read listener status", "rest/system/status")
                .await?;
            if status.identity != self.0.instance.device_id {
                return Err(Error::IdentityMismatch {
                    expected: self.0.instance.device_id.clone(),
                    actual: status.identity,
                    context: crate::error::context!("NetworkClient::listener_status", Verify),
                });
            }
            Ok(status.listeners)
        })
        .await
    }

    /// Read the current discovery cache without starting discovery or resolving.
    /// Cache keys are preserved as upstream strings, not normalized into IDs.
    /// Empty data, protocol errors and malformed responses remain distinct.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn discovery_cache(self) -> Result<BTreeMap<String, DiscoveryRecord>> {
        crate::error::at_entry!("NetworkClient::discovery_cache", async move {
            self.0.system_status().await?;
            self.0
                .connection
                .get_json("read discovery cache", "rest/system/discovery")
                .await
        })
        .await
    }
}
