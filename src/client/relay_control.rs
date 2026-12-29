//! Guarded relay configuration and separately observed runtime.
use crate::{Error, RelayProbe, RelayServerConfig, RelayServerStatus, Result};
use serde::Deserialize;

impl crate::network::NetworkClient<'_> {
    /// Ask this engine to probe one explicit relay URL. This emits network traffic.
    /// No probe is automatic or retried; its result remains distinct from HTTP
    /// success and from an independent cross-WAN acceptance.
    /// A failed or unknown native result can arrive in `Ok(probe)`. Inspect `result` and `error`.
    ///
    /// # Errors
    ///
    /// Decoding a malformed success body returns `InvalidResponse` directly. Preflight failures
    /// and explicit access refusals also return directly. A lost reply after dispatch can return
    /// [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown).
    pub async fn probe_relay(self, address: &crate::network::RelayUrl) -> Result<RelayProbe> {
        crate::error::at_entry!("NetworkClient::probe_relay", async move {
            let address = address.as_str();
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
            serde_json::from_slice(&bytes).map_err(|source| Error::InvalidResponse {
                operation: "read relay probe result",
                response: Some(crate::ResponseDiagnostic::new(status, bytes)),
                issue: crate::ResponseIssue::Decode,
                source: Some(crate::OpaqueError::new(
                    source,
                    crate::ErrorCategory::Transport,
                )),
                context: crate::error::context!("NetworkClient::probe_relay", Receive),
            })
        })
        .await
    }

    /// Read stored relay options without starting a relay or probing its URL.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn relay_server_configuration(self) -> Result<RelayServerConfig> {
        crate::error::at_entry!("NetworkClient::relay_server_configuration", async move {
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
        })
        .await
    }

    /// Read actual relay state after a fresh management identity check.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn relay_server_status(self) -> Result<RelayServerStatus> {
        crate::error::at_entry!("NetworkClient::relay_server_status", async move {
            self.0.system_status().await?;
            self.0
                .connection
                .get_json("read relay status", "rest/relaysrv/status")
                .await
        })
        .await
    }

    /// Read the engine's bounded rate-history array without inventing its units
    /// or timestamps. An empty array is distinct from a failed request.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn relay_rate_samples(self) -> Result<Vec<u64>> {
        crate::error::at_entry!("NetworkClient::relay_rate_samples", async move {
            self.0.system_status().await?;
            self.0
                .connection
                .get_json("read relay rate samples", "rest/relaysrv/rates")
                .await
        })
        .await
    }
}
