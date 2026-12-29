//! One explicit native tunnel probe without discovery, retries or license changes.
use super::{mutation_error, ConnectOptions};
use crate::{
    ApiKey, DeviceId, DeviceTunnelProbe, Error, ManagementEndpoint, ResponseDiagnostic, Result,
};

impl ConnectOptions {
    /// Build connection options for an official remote-management gateway.
    /// Append the exact target device ID beneath its HTTP(S) base path and require
    /// that identity during the normal authenticated handshake. Supply the target
    /// instance's API key. This does not start a gateway, grant permission, probe
    /// a peer, acquire a license or choose a default port. A licensed native
    /// remote session has separate acceptance requirements.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for a non-HTTP(S) gateway or `LimitExceeded` if appending the
    /// device ID exceeds the URL budget.
    pub fn remote_tunnel(
        gateway: ManagementEndpoint,
        target: DeviceId,
        target_api_key: ApiKey,
    ) -> Result<Self> {
        let mut url = gateway.http_url().cloned().ok_or(Error::InvalidInput {
            reason: "remote management gateway must be an explicit HTTP(S) endpoint",
            issue: crate::InputIssue::Format,
            context: crate::error::context!(
                "ConnectOptions::remote_tunnel",
                Validate,
                Some("gateway")
            ),
        })?;
        url.path_segments_mut()
            .map_err(|_| Error::InvalidInput {
                reason: "remote management gateway cannot contain path segments",
                issue: crate::InputIssue::Format,
                context: crate::error::context!(
                    "ConnectOptions::remote_tunnel",
                    Validate,
                    Some("gateway")
                ),
            })?
            .pop_if_empty()
            .push(target.as_str())
            .push("");
        let endpoint = ManagementEndpoint::http(url.as_str())?;
        Ok(Self::new(endpoint, target_api_key).expected_device_id(target))
    }
}

impl crate::network::NetworkClient<'_> {
    /// Probe one exact configured remote peer using the native tunnel handler.
    /// This GET can initiate peer traffic, so it serializes with mutations and
    /// checks the local identity first. It does not resume devices, open a GUI
    /// session, select a gateway or alter authorization. Negative native results
    /// are returned as data. No probe is retried or HTTP redirect followed.
    /// An unavailable tunnel is an `Ok` observation. Inspect the native error before connecting.
    ///
    /// # Errors
    ///
    /// Preflight failures and explicit access refusals return directly. After dispatch, a lost or
    /// malformed reply returns `MutationOutcomeUnknown`. Keep the wrapper, inspect
    /// `operation_cause()` and avoid blind retries.
    pub async fn probe_device_tunnel(self, peer: &DeviceId) -> Result<DeviceTunnelProbe> {
        crate::error::at_entry!("NetworkClient::probe_device_tunnel", async move {
            const OPERATION: &str = "probe native device tunnel";
            self.0.require_remote_device(peer)?;
            let _guard = self.0.connection.mutation_lock.lock().await;
            self.0.system_status().await?;
            self.0.devices().get(peer).await?;
            let mut url = self.0.connection.management_url("rest/tunnel/test/", &[])?;
            // The fixed native handler redirects the unsuffixed form. Build the
            // canonical route explicitly rather than following credential redirects.
            url.path_segments_mut()
                .map_err(|_| Error::InvalidInput {
                    reason: "native tunnel URL cannot contain path segments",
                    issue: crate::InputIssue::Format,
                    context: crate::error::context!(
                        "NetworkClient::probe_device_tunnel",
                        Validate,
                        Some("peer")
                    ),
                })?
                .pop_if_empty()
                .push(peer.as_str())
                .push("");
            let (status, bytes) = self
                .0
                .connection
                .request_bytes(OPERATION, reqwest::Method::GET, url, None, true)
                .await?;
            let probe: DeviceTunnelProbe = serde_json::from_slice(&bytes).map_err(|_| {
                mutation_error(
                    OPERATION,
                    true,
                    Error::InvalidResponse {
                        operation: OPERATION,
                        response: Some(ResponseDiagnostic::new(status, &bytes)),
                        issue: crate::ResponseIssue::Decode,
                        source: None,
                        context: crate::error::context!(
                            "NetworkClient::probe_device_tunnel",
                            Receive
                        ),
                    },
                )
            })?;
            if probe.device_id() != peer {
                return Err(mutation_error(
                    OPERATION,
                    true,
                    Error::IdentityMismatch {
                        expected: peer.clone(),
                        actual: probe.device.clone(),
                        context: crate::error::context!(
                            "NetworkClient::probe_device_tunnel",
                            Verify
                        ),
                    },
                ));
            }
            Ok(probe)
        })
        .await
    }
}
