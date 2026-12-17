//! Guarded relay configuration and separately observed runtime.
use crate::{Error, RelayProbe, RelayServerConfig, RelayServerStatus, Result};
use serde::Deserialize;

impl crate::network::NetworkClient<'_> {
    /// Ask this engine to probe one explicit relay URL. This emits network traffic.
    /// No probe is automatic or retried; its result remains distinct from HTTP
    /// success and from an independent cross-WAN acceptance.
    pub async fn probe_relay(self, address: &str) -> Result<RelayProbe> {
        let url = url::Url::parse(address).map_err(|_| Error::InvalidConfiguration {
            reason: "relay probe requires an absolute relay URL",
        })?;
        if url.scheme() != "relay"
            || url.host_str().is_none()
            || url.port().is_none_or(|p| p == 0)
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
            || address.chars().any(char::is_control)
        {
            return Err(Error::InvalidConfiguration{reason:"relay probe requires a relay host and nonzero port without userinfo or fragment"});
        }
        let _guard = self.0.connection.mutation_lock.lock().await;
        self.0.system_status().await?;
        let url = self
            .0
            .connection
            .management_url("rest/svc/test/relay", &[("relay", address)])?;
        let (status, bytes) = self
            .0
            .connection
            .request_bytes(
                "probe selected relay",
                reqwest::Method::GET,
                url,
                None,
                true,
            )
            .await?;
        serde_json::from_slice(&bytes).map_err(|_| Error::InvalidResponse {
            operation: "read relay probe result",
            response: crate::ResponseDiagnostic::new(status, bytes),
        })
    }

    /// Read stored relay options without starting a relay or probing its URL.
    pub async fn relay_server_configuration(self) -> Result<RelayServerConfig> {
        #[derive(Deserialize)]
        struct Config {
            #[serde(rename = "relayServer")]
            relay: RelayServerConfig,
        }
        let config: Config = self
            .0
            .connection
            .get_json("read relay configuration", "rest/config")
            .await?;
        Ok(config.relay)
    }

    /// Read actual relay state after a fresh management identity check.
    pub async fn relay_server_status(self) -> Result<RelayServerStatus> {
        self.0.system_status().await?;
        self.0
            .connection
            .get_json("read relay status", "rest/relaysrv/status")
            .await
    }

    /// Read the engine's bounded rate-history array without inventing its units
    /// or timestamps. An empty array is distinct from a failed request.
    pub async fn relay_rate_samples(self) -> Result<Vec<u64>> {
        self.0.system_status().await?;
        self.0
            .connection
            .get_json("read relay rate samples", "rest/relaysrv/rates")
            .await
    }
}
