//! Explicit native helpers, without local UI or automatic link handling.
use super::mutation_error;
use crate::{
    DeviceId, Error, NativeHealth, NativeHealthStatus, NativeMigrationProgress, NativeRandomString,
    NativeUsageReport, PendingNativeLink, ResponseDiagnostic, Result, TargetIpLocation,
};
use serde::Deserialize;
use std::{collections::BTreeMap, net::IpAddr};

impl crate::admin::AdminClient<'_> {
    /// Explicitly request one native random string. `RandomStringLength::Omit` omits the native
    /// length query; `RandomStringLength::NativeZero` explicitly selects its 32-character default.
    /// Positive lengths through `u16::MAX` request that exact byte count.
    /// The known native receipt must contain matching ASCII alphanumeric data.
    /// No cryptographic strength, uniqueness or credential suitability is
    /// promised; use `ApiKey::generate` for secure management credentials.
    /// Generation serializes with mutations and is never retried. A lost or
    /// malformed acknowledgement leaves an explicitly unknown outcome.
    ///
    /// # Errors
    ///
    /// Preflight failures and explicit access refusals return directly. After dispatch, a lost or
    /// malformed reply returns `MutationOutcomeUnknown`. Keep the wrapper, inspect
    /// `operation_cause()` and avoid blind retries.
    pub async fn random_string(
        self,
        length: crate::admin::RandomStringLength,
    ) -> Result<NativeRandomString> {
        crate::error::at_entry!("AdminClient::random_string", async move {
            let operation = "generate native random string";
            let _guard = self.0.connection.mutation_lock.lock().await;
            self.0.system_status().await?;
            let length = length.wire();
            let length_text = length.map(|n| n.to_string());
            let query: Vec<_> = length_text
                .as_deref()
                .map(|n| ("length", n))
                .into_iter()
                .collect();
            let (status, bytes) = self
                .0
                .connection
                .request_bytes(
                    operation,
                    reqwest::Method::GET,
                    self.0
                        .connection
                        .management_url("rest/svc/random/string", &query)?,
                    None,
                    true,
                )
                .await?;
            let invalid = || {
                mutation_error(
                    operation,
                    true,
                    Error::InvalidResponse {
                        operation,
                        response: Some(ResponseDiagnostic::new(status, &bytes)),
                        issue: crate::ResponseIssue::Decode,
                        source: None,
                        context: crate::error::context!("AdminClient::random_string", Receive),
                    },
                )
            };
            let result: NativeRandomString =
                serde_json::from_slice(&bytes).map_err(|_| invalid())?;
            if result
                .extra
                .get("error")
                .is_some_and(|e| !e.is_null() && e.as_str() != Some(""))
            {
                return Err(mutation_error(
                    operation,
                    true,
                    Error::Api {
                        operation,
                        response: ResponseDiagnostic::new(status, bytes),
                        context: crate::error::context!("AdminClient::random_string", Receive),
                    },
                ));
            }
            let expected = usize::from(length.filter(|n| *n > 0).unwrap_or(32));
            if result.value.len() != expected
                || !result.value.bytes().all(|b| b.is_ascii_alphanumeric())
            {
                return Err(invalid());
            }
            Ok(result)
        })
        .await
    }

    /// Read global native migration progress after checking the selected target
    /// identity. This neither starts a migration nor associates the snapshot
    /// with a caller's task. `finished` and task error text are independent.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn native_migration_progress(self) -> Result<NativeMigrationProgress> {
        crate::error::at_entry!("AdminClient::native_migration_progress", async move {
            self.0.system_status().await?;
            self.0
                .connection
                .get_json("read native migration progress", "rest/migrate/progress")
                .await
        })
        .await
    }

    /// Read the selected program's native HTTP health snapshot. The native route
    /// itself is unauthenticated; this method uses the existing authenticated
    /// connection and checks its expected identity before the read. It is not a
    /// pre-authentication port probe or proof that synchronization has completed.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn native_health(self) -> Result<NativeHealth> {
        crate::error::at_entry!("AdminClient::native_health", async move {
            #[derive(Deserialize)]
            struct Reply {
                status: Option<String>,
                #[serde(default)]
                error: Option<String>,
                #[serde(flatten)]
                extra: BTreeMap<String, serde_json::Value>,
            }
            let operation = "read native health";
            self.0.system_status().await?;
            let (status, bytes) = self
                .0
                .connection
                .request_bytes(
                    operation,
                    reqwest::Method::GET,
                    self.0
                        .connection
                        .management_url("rest/noauth/health", &[])?,
                    None,
                    false,
                )
                .await?;
            let invalid = || Error::InvalidResponse {
                operation,
                response: Some(ResponseDiagnostic::new(status, &bytes)),
                issue: crate::ResponseIssue::Decode,
                source: None,
                context: crate::error::context!("AdminClient::native_health", Receive),
            };
            let reply: Reply = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
            if reply
                .error
                .as_deref()
                .is_some_and(|error| !error.is_empty())
            {
                return Err(Error::Api {
                    operation,
                    response: ResponseDiagnostic::new(status, bytes),
                    context: crate::error::context!("AdminClient::native_health", Receive),
                });
            }
            let native_status = reply
                .status
                .filter(|status| !status.is_empty())
                .ok_or_else(invalid)?;
            Ok(NativeHealth {
                status: if native_status == "OK" {
                    NativeHealthStatus::Ok
                } else {
                    NativeHealthStatus::Other(native_status)
                },
                extra: reply.extra,
            })
        })
        .await
    }

    /// Explicitly generate one native decimal random number. No cryptographic
    /// strength, uniqueness or suitability for credentials is promised. Use
    /// `ApiKey::generate` for a secure management key instead. This GET is
    /// treated as a mutation because native random state can advance; it is
    /// never retried, including after a malformed acknowledgement.
    ///
    /// # Errors
    ///
    /// Preflight failures and explicit access refusals return directly. After dispatch, a lost or
    /// malformed reply returns `MutationOutcomeUnknown`. Keep the wrapper, inspect
    /// `operation_cause()` and avoid blind retries.
    pub async fn native_random_number(self) -> Result<u64> {
        crate::error::at_entry!("AdminClient::native_random_number", async move {
            #[derive(Deserialize)]
            struct Reply {
                random: String,
            }
            let operation = "generate native random number";
            let _guard = self.0.connection.mutation_lock.lock().await;
            self.0.system_status().await?;
            let (status, bytes) = self
                .0
                .connection
                .request_bytes(
                    operation,
                    reqwest::Method::GET,
                    self.0
                        .connection
                        .management_url("rest/svc/random/number", &[])?,
                    None,
                    true,
                )
                .await?;
            let invalid = || {
                mutation_error(
                    operation,
                    true,
                    Error::InvalidResponse {
                        operation,
                        response: Some(ResponseDiagnostic::new(status, &bytes)),
                        issue: crate::ResponseIssue::Decode,
                        source: None,
                        context: crate::error::context!(
                            "AdminClient::native_random_number",
                            Receive
                        ),
                    },
                )
            };
            let reply: Reply = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
            if reply.random.is_empty() || !reply.random.bytes().all(|b| b.is_ascii_digit()) {
                return Err(invalid());
            }
            reply.random.parse().map_err(|_| invalid())
        })
        .await
    }

    /// Request target-side lookup for one explicit IP. This can use native
    /// network/data services; it is not a controller-side lookup. The echoed IP
    /// must match. Empty native location strings are preserved as valid data.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn lookup_target_ip(self, ip: IpAddr) -> Result<TargetIpLocation> {
        crate::error::at_entry!("AdminClient::lookup_target_ip", async move {
            #[derive(Deserialize)]
            struct Reply {
                ip: IpAddr,
                pro: String,
                city: String,
                addr: String,
                #[serde(flatten)]
                extra: BTreeMap<String, serde_json::Value>,
            }
            let operation = "look up target IP location";
            self.0.system_status().await?;
            let value = ip.to_string();
            let (status, bytes) = self
                .0
                .connection
                .request_bytes(
                    operation,
                    reqwest::Method::GET,
                    self.0
                        .connection
                        .management_url("rest/svc/ip/lookup", &[("ip", &value)])?,
                    None,
                    false,
                )
                .await?;
            let invalid = || Error::InvalidResponse {
                operation,
                response: Some(ResponseDiagnostic::new(status, &bytes)),
                issue: crate::ResponseIssue::Decode,
                source: None,
                context: crate::error::context!("AdminClient::lookup_target_ip", Receive),
            };
            let reply: Reply = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
            if reply.ip != ip {
                return Err(invalid());
            }
            Ok(TargetIpLocation {
                ip,
                province: reply.pro,
                city: reply.city,
                description: reply.addr,
                extra: reply.extra,
            })
        })
        .await
    }

    /// Explicitly collect the native report snapshot. The SDK neither enables
    /// usage reporting nor uploads this response. Collection can affect native
    /// diagnostic state, so it serializes with mutations and is never retried.
    /// Counters and benchmark-like fields remain native observations only.
    ///
    /// # Errors
    ///
    /// Preflight failures and explicit access refusals return directly. After dispatch, a lost or
    /// malformed reply returns `MutationOutcomeUnknown`. Keep the wrapper, inspect
    /// `operation_cause()` and avoid blind retries.
    pub async fn collect_native_usage_report(self) -> Result<NativeUsageReport> {
        crate::error::at_entry!("AdminClient::collect_native_usage_report", async move {
            let operation = "collect native usage report";
            let _guard = self.0.connection.mutation_lock.lock().await;
            self.0.system_status().await?;
            let (status, bytes) = self
                .0
                .connection
                .request_bytes(
                    operation,
                    reqwest::Method::GET,
                    self.0.connection.management_url("rest/svc/report", &[])?,
                    None,
                    true,
                )
                .await?;
            let invalid = || {
                mutation_error(
                    operation,
                    true,
                    Error::InvalidResponse {
                        operation,
                        response: Some(ResponseDiagnostic::new(status, &bytes)),
                        issue: crate::ResponseIssue::Decode,
                        source: None,
                        context: crate::error::context!(
                            "AdminClient::collect_native_usage_report",
                            Receive
                        ),
                    },
                )
            };
            let report: NativeUsageReport =
                serde_json::from_slice(&bytes).map_err(|_| invalid())?;
            if report.version.is_empty() || report.platform.is_empty() {
                return Err(invalid());
            }
            Ok(report)
        })
        .await
    }

    /// Explicitly retrieve one native GUI-link snapshot. The fixed engine can
    /// return an empty link immediately. No returned text is opened, followed,
    /// parsed as a sharing key or automatically registered. Treat it as private,
    /// untrusted data. The call conservatively uses mutation semantics because
    /// native link delivery may consume state; uncertain results are not retried.
    ///
    /// # Errors
    ///
    /// Preflight failures and explicit access refusals return directly. After dispatch, a lost or
    /// malformed reply returns `MutationOutcomeUnknown`. The link may already have been consumed.
    /// Keep the wrapper, inspect `operation_cause()` and avoid blind retries.
    pub async fn pending_native_link(self) -> Result<PendingNativeLink> {
        crate::error::at_entry!("AdminClient::pending_native_link", async move {
            #[derive(Deserialize)]
            struct Reply {
                link: String,
                #[serde(flatten)]
                extra: BTreeMap<String, serde_json::Value>,
            }
            let operation = "retrieve native pending link";
            let _guard = self.0.connection.mutation_lock.lock().await;
            self.0.system_status().await?;
            let (status, bytes) = self
                .0
                .connection
                .request_bytes(
                    operation,
                    reqwest::Method::GET,
                    self.0
                        .connection
                        .management_url("rest/svc/link/await", &[])?,
                    None,
                    true,
                )
                .await?;
            let reply: Reply = serde_json::from_slice(&bytes).map_err(|_| {
                mutation_error(
                    operation,
                    true,
                    Error::InvalidResponse {
                        operation,
                        response: Some(ResponseDiagnostic::new(status, bytes)),
                        issue: crate::ResponseIssue::Decode,
                        source: None,
                        context: crate::error::context!(
                            "AdminClient::pending_native_link",
                            Receive
                        ),
                    },
                )
            })?;
            Ok(PendingNativeLink {
                link: if reply.link.is_empty() {
                    None
                } else {
                    Some(reply.link)
                },
                extra: reply.extra,
            })
        })
        .await
    }
}

impl crate::devices::DevicesClient<'_> {
    /// Normalize/validate a device ID using the target's native service. This
    /// accepts native forms such as lowercase or ungrouped text, unlike the
    /// local layout-only `DeviceId::parse`. It neither adds a device nor verifies
    /// possession of a remote certificate. Native rejection remains an error.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn normalize_device_id(self, value: &str) -> Result<DeviceId> {
        crate::error::at_entry!("DevicesClient::normalize_device_id", async move {
            crate::admin::preferences::check_text(
                value,
                1024,
                crate::error::context!(
                    "DevicesClient::normalize_device_id",
                    Validate,
                    Some("value")
                ),
            )?;
            if value.is_empty() || value.chars().any(char::is_control) {
                return Err(Error::InvalidInput {
                    reason: "native device ID input must be nonempty, bounded and free of controls",
                    issue: crate::InputIssue::Missing,
                    context: crate::error::context!(
                        "DevicesClient::normalize_device_id",
                        Validate,
                        Some("value")
                    ),
                });
            }
            #[derive(Deserialize)]
            struct Reply {
                id: DeviceId,
            }
            self.0.system_status().await?;
            let reply: Reply = self
                .0
                .connection
                .get_json_with_query(
                    "normalize native device ID",
                    "rest/svc/deviceid",
                    &[("id", value)],
                )
                .await?;
            Ok(reply.id)
        })
        .await
    }
}
