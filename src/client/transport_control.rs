//! Explicit options changes and fresh tracker/NAT observations.
use crate::{DeviceId, Error, Result, TransportConfig, TransportStatus};
use serde::Deserialize;

impl crate::network::NetworkClient<'_> {
    /// Read current transport settings without enabling any protocol.
    pub async fn transport_configuration(self) -> Result<TransportConfig> {
        #[derive(Deserialize)]
        struct Config {
            options: TransportConfig,
        }
        let config: Config = self
            .0
            .connection
            .get_json("read transport configuration", "rest/config")
            .await?;
        Ok(config.options)
    }

    /// Read fresh reported tracker/NAT state, checking the response's identity.
    pub async fn transport_status(self) -> Result<TransportStatus> {
        #[derive(Deserialize)]
        struct Status {
            #[serde(rename = "myID")]
            identity: DeviceId,
            #[serde(flatten)]
            transport: TransportStatus,
        }
        let status: Status = self
            .0
            .connection
            .get_json("read transport status", "rest/system/status")
            .await?;
        if status.identity != self.0.instance.device_id {
            return Err(Error::IdentityMismatch {
                expected: self.0.instance.device_id.clone(),
                actual: status.identity,
            });
        }
        Ok(status.transport)
    }
}
