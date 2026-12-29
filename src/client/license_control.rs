//! Native license reads and single explicit state-changing GET requests.
use super::{mutation_error, workflow_write_result, Client};
use crate::{
    DeviceId, Error, LicenseChange, LicenseRequestKind, LicenseStatus, LicenseWorkflowReport,
    ManagementWriteEvidence, OperationOptions, OperationPhase, ResponseDiagnostic, Result,
};
use serde::Deserialize;
use std::collections::BTreeMap;

#[derive(Deserialize)]
struct LicenseStatusWire {
    #[serde(rename = "myID")]
    device_id: DeviceId,
    #[serde(rename = "myLicense")]
    license: LicenseStatus,
}
impl Client {
    async fn change_licenses(&self, request: LicenseRequestKind) -> Result<LicenseChange> {
        let (route, operation) = license_route(request);
        let _guard = self.connection.mutation_lock.lock().await;
        self.system_status().await?;
        let (status, bytes) = self
            .connection
            .request_bytes(
                operation,
                reqwest::Method::GET,
                self.connection.management_url(route, &[])?,
                None,
                true,
            )
            .await?;
        let acknowledgement = license_acknowledgement(operation, status, bytes)?;
        let observed = self
            .admin()
            .license_status()
            .await
            .map_err(|e| mutation_error(operation, true, e))?;
        Ok(LicenseChange {
            request,
            status: observed,
            acknowledgement,
        })
    }
}
impl crate::admin::AdminClient<'_> {
    /// Read actual `myLicense` with a fresh device identity check. Missing/null
    /// license data is a response error; an empty object is retained. This does
    /// not refresh a license, contact its issuer or test any licensed feature.
    ///
    /// # Errors
    ///
    /// Returns `IdentityMismatch` if the responding device differs from the connected device.
    /// Transport and response decoding errors also propagate.
    pub async fn license_status(self) -> Result<LicenseStatus> {
        crate::error::at_entry!("AdminClient::license_status", async move {
            let wire: LicenseStatusWire = self
                .0
                .connection
                .get_json("read native licenses", "rest/system/status")
                .await?;
            if wire.device_id != self.0.instance.device_id {
                return Err(Error::IdentityMismatch {
                    expected: self.0.instance.device_id.clone(),
                    actual: wire.device_id,
                    context: crate::error::context!("AdminClient::license_status", Verify),
                });
            }
            Ok(wire.license)
        })
        .await
    }

    /// Explicitly request one native license refresh. This can contact the
    /// issuer and persist native data. An acknowledgement and observed records
    /// do not establish a paid feature's actual behavior. No request is retried.
    ///
    /// # Errors
    ///
    /// Preflight failures and explicit access refusals return directly. After dispatch, a lost or
    /// malformed reply returns `MutationOutcomeUnknown`. Keep the wrapper, inspect
    /// `operation_cause()` and avoid blind retries.
    pub async fn fetch_licenses(self) -> Result<LicenseChange> {
        crate::error::at_entry!("AdminClient::fetch_licenses", async move {
            self.0.change_licenses(LicenseRequestKind::Refresh).await
        })
        .await
    }

    /// Explicitly request one native Pro trial. This can contact VerySync,
    /// consume trial eligibility and persist authorization data. The library
    /// never calls this implicitly, accepts terms or purchases a license.
    /// Real trial issuance and licensed effects have separate acceptance gates.
    ///
    /// # Errors
    ///
    /// Preflight failures and explicit access refusals can return directly. If dispatch leaves the
    /// outcome uncertain, keep [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown)
    /// and check the affected state before retrying.
    pub async fn request_pro_trial(self) -> Result<LicenseChange> {
        crate::error::at_entry!("AdminClient::request_pro_trial", async move {
            self.0.change_licenses(LicenseRequestKind::ProTrial).await
        })
        .await
    }

    /// Submit the selected license refresh or trial request once and read the
    /// current license data within the same deadline. A trial request can
    /// consume eligibility. The SDK preserves an unknown reply even when the
    /// latest license data reports Pro. Supply the reference time in Unix seconds
    /// for `current_pro`. The SDK never retries the request or exercises paid features.
    ///
    /// # Errors
    ///
    /// Invalid input or request setup can fail directly. In `Ok(report)`, inspect
    /// `original` for preflight or submission errors and `observation_error` for
    /// failed verification. Preserve `MutationOutcomeUnknown` after dispatch.
    /// A refusal can leave `observed` and `observation_error` both absent.
    /// Read current entitlement separately from request acceptance.
    pub async fn request_license_and_verify(
        self,
        request: LicenseRequestKind,
        observed_unix_seconds: i64,
        options: OperationOptions,
    ) -> Result<LicenseWorkflowReport> {
        crate::error::at_entry!("AdminClient::request_license_and_verify", async move {
            let context = options.start()?;
            let (route, operation) = license_route(request);
            let url = self.0.connection.management_url(route, &[])?;
            let write_deadline = context.dispatch_deadline();
            let mut guard = None;
            let mut write = ManagementWriteEvidence::default();
            let mut before = None;
            let attempt = context
                .wait(write_deadline, operation, async {
                    context.phase(OperationPhase::Checking);
                    guard = Some(self.0.connection.mutation_lock.lock().await);
                    before = Some(self.license_status().await?);
                    if tokio::time::Instant::now() >= write_deadline {
                        return Err(Error::Timeout {
                            operation,
                            source: None,
                            context: crate::error::context!(
                                "AdminClient::request_license_and_verify",
                                Receive
                            ),
                        });
                    }
                    let outgoing =
                        self.0
                            .connection
                            .authorized_request(reqwest::Method::GET, url, None);
                    let response = self
                        .0
                        .connection
                        .send_workflow_write(operation, outgoing, &context, &mut write, None)
                        .await?;
                    license_acknowledgement(operation, response.status, response.body)
                })
                .await;
            let original = workflow_write_result(operation, write, attempt);
            let (observed, observation_error) = if write.dispatched
                && !matches!(
                    original,
                    Err(Error::Authentication { .. }
                        | Error::AccessDenied { .. }
                        | Error::LicenseRequired { .. })
                ) {
                context.phase(OperationPhase::Verifying);
                match context
                    .wait(
                        context.deadline,
                        "check the current license records",
                        self.license_status(),
                    )
                    .await
                {
                    Ok(status) => (Some(status), None),
                    Err(source) => (None, Some(source)),
                }
            } else {
                (None, None)
            };
            drop(guard);
            context.phase(OperationPhase::Finished);
            Ok(LicenseWorkflowReport {
                request,
                write,
                original,
                before,
                current_pro: observed
                    .as_ref()
                    .map(|status| status.pro_at(observed_unix_seconds)),
                observed,
                observation_error,
            })
        })
        .await
    }
}

fn license_route(request: LicenseRequestKind) -> (&'static str, &'static str) {
    match request {
        LicenseRequestKind::Refresh => ("rest/license/fetch", "refresh native licenses"),
        LicenseRequestKind::ProTrial => ("rest/license/trial", "request native Pro trial"),
    }
}

fn license_acknowledgement(
    operation: &'static str,
    status: u16,
    bytes: Vec<u8>,
) -> Result<crate::ResponseReceipt> {
    let native: BTreeMap<String, serde_json::Value> =
        serde_json::from_slice(&bytes).map_err(|_| {
            mutation_error(
                operation,
                true,
                Error::InvalidResponse {
                    operation,
                    response: Some(ResponseDiagnostic::new(status, &bytes)),
                    issue: crate::ResponseIssue::Decode,
                    source: None,
                    context: crate::error::context!(
                        "AdminClient::request_license_and_verify",
                        Receive
                    ),
                },
            )
        })?;
    if native.get("error").is_some_and(|v| !v.is_null()) {
        return Err(mutation_error(
            operation,
            true,
            Error::Api {
                operation,
                response: ResponseDiagnostic::new(status, bytes),
                context: crate::error::context!("AdminClient::request_license_and_verify", Receive),
            },
        ));
    }
    Ok(crate::ResponseReceipt::new(status, bytes))
}
