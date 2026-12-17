//! Authenticated network settings and separately observed live state.
use crate::{
    ConnectionSnapshot, DeviceId, DiscoveryRecord, Error, ListenerStatus, NetworkConfig, Result,
};
use serde::Deserialize;
use std::collections::BTreeMap;

impl crate::network::NetworkClient<'_> {
    /// Read actual listener/discovery settings, preserving unmodeled options.
    pub async fn network_configuration(self) -> Result<NetworkConfig> {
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
    }

    /// Read a fresh peer snapshot after checking the target identity.
    /// A missing peer is distinct from a present `connected: false` entry.
    pub async fn connections(self) -> Result<ConnectionSnapshot> {
        self.0.system_status().await?;
        self.0
            .connection
            .get_json("read peer connections", "rest/system/connections")
            .await
    }

    /// Read actual listener/service addresses and errors with identity checking.
    /// External-address reports are not an independent test of WAN reachability.
    pub async fn listener_status(self) -> Result<BTreeMap<String, ListenerStatus>> {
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
            });
        }
        Ok(status.listeners)
    }

    /// Read the current discovery cache without starting discovery or resolving.
    /// Cache keys are preserved as upstream strings, not normalized into IDs.
    /// Empty data, protocol errors and malformed responses remain distinct.
    pub async fn discovery_cache(self) -> Result<BTreeMap<String, DiscoveryRecord>> {
        self.0.system_status().await?;
        self.0
            .connection
            .get_json("read discovery cache", "rest/system/discovery")
            .await
    }
}
