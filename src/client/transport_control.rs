//! Explicit options changes and fresh tracker/NAT observations.
use crate::{DeviceId, Error, Result, TransportConfig, TransportStatus};
use serde::Deserialize;

impl crate::network::NetworkClient<'_> {
    /// Read current transport settings without enabling any protocol.
    /// Compare with `transport_status` for tracker and NAT observations.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn transport_configuration(self) -> Result<TransportConfig> {
        crate::error::at_entry!("NetworkClient::transport_configuration", async move {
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
        })
        .await
    }

    /// Read fresh reported tracker/NAT state, checking the response's identity.
    ///
    /// # Errors
    ///
    /// Returns `IdentityMismatch` if the responding device differs from the connected device.
    /// Transport and response decoding errors also propagate.
    pub async fn transport_status(self) -> Result<TransportStatus> {
        crate::error::at_entry!("NetworkClient::transport_status", async move {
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
                    context: crate::error::context!("NetworkClient::transport_status", Verify),
                });
            }
            Ok(status.transport)
        })
        .await
    }
}
