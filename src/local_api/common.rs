//! Shared native Local-API handlers, with their actual per-route gates.
use super::LocalApiClient;
use crate::{
    Error, FolderId, FolderStatus, GeneratedShare, ListPage, NativeCpuHardware,
    NativeMemoryHardware, NativeNetworkHardware, RawMethod, RawRequest, RequestEffect,
    ResponseDiagnostic, Result, ShareKey, ValidatedShare,
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fmt};

/// Explicit native history filters. Timestamp strings must be RFC3339; the SDK
/// preserves their spelling and does not supply the controller's current time.
/// Leap seconds and precision finer than nanoseconds are rejected.
#[derive(Clone, Default, Serialize)]
#[non_exhaustive]
pub struct LocalApiHistoryFilter {
    /// Optional native name filter; matching semantics remain the target's.
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    /// Restrict the native query to one folder identifier.
    #[serde(skip_serializing_if = "Option::is_none")]
    folder: Option<FolderId>,
    /// Native action label; future labels are not rewritten or guessed.
    #[serde(skip_serializing_if = "Option::is_none")]
    action: Option<String>,
    /// Optional RFC3339 native start boundary.
    #[serde(skip_serializing_if = "Option::is_none")]
    start: Option<String>,
    /// Optional RFC3339 native end boundary.
    #[serde(skip_serializing_if = "Option::is_none")]
    end: Option<String>,
}
crate::internal::redact::private_debug!(LocalApiHistoryFilter);
impl LocalApiHistoryFilter {
    /// Use `None` to omit a filter. A supplied boundary retains its original offset.
    /// Validate optional text filters and inclusive RFC3339 time boundaries.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if one of the selected history filters is malformed.
    pub fn new(
        name: Option<String>,
        folder: Option<FolderId>,
        action: Option<String>,
        start: Option<String>,
        end: Option<String>,
    ) -> Result<Self> {
        let filter = Self {
            name,
            folder,
            action,
            start,
            end,
        };
        filter.validate()?;
        Ok(filter)
    }
    /// Name supplied by the caller, or `None` for no name filter.
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }
    /// Folder ID supplied for this query, if any.
    pub fn folder(&self) -> Option<&FolderId> {
        self.folder.as_ref()
    }
    /// Native action filter.
    pub fn action(&self) -> Option<&str> {
        self.action.as_deref()
    }
    /// Inclusive RFC3339 start, or `None` for no lower bound.
    pub fn start(&self) -> Option<&str> {
        self.start.as_deref()
    }
    /// Inclusive RFC3339 end, or `None` for no upper bound.
    pub fn end(&self) -> Option<&str> {
        self.end.as_deref()
    }
    fn validate(&self) -> Result<()> {
        let name = crate::error::context!("LocalApiHistoryFilter::new", Validate, Some("name"));
        let action = crate::error::context!("LocalApiHistoryFilter::new", Validate, Some("action"));
        for (context, text) in [(name, &self.name), (action, &self.action)] {
            if let Some(value) = text {
                if value.len() > 4096 {
                    return Err(Error::LimitExceeded {
                        resource: crate::LimitResource::InputBytes,
                        limit: 4096,
                        context,
                    });
                }
                if value.chars().any(char::is_control) {
                    return Err(Error::InvalidInput {
                        reason: "history text filters must be bounded and free of controls",
                        issue: crate::InputIssue::Format,
                        context,
                    });
                }
            }
        }
        let timestamp = |context: crate::ErrorContext, value: &Option<String>| {
            let Some(value) = value else { return Ok(None) };
            if value.len() > 128 {
                return Err(Error::LimitExceeded {
                    resource: crate::LimitResource::InputBytes,
                    limit: 128,
                    context,
                });
            }
            crate::timestamps::parse_rfc3339(value)
                .map(Some)
                .ok_or(Error::InvalidInput {
                    reason: "history timestamps must use RFC3339",
                    issue: crate::InputIssue::Format,
                    context,
                })
        };
        let (start, end) = (
            timestamp(
                crate::error::context!("LocalApiHistoryFilter::new", Validate, Some("start")),
                &self.start,
            )?,
            timestamp(
                crate::error::context!("LocalApiHistoryFilter::new", Validate, Some("end")),
                &self.end,
            )?,
        );
        if start.zip(end).is_some_and(|(start, end)| start > end) {
            return Err(Error::InvalidInput {
                reason: "history start must not follow its end",
                issue: crate::InputIssue::Format,
                context: crate::error::context!(
                    "LocalApiHistoryFilter::new",
                    Validate,
                    Some("end")
                ),
            });
        }
        Ok(())
    }
    fn query(&self) -> Result<String> {
        serde_json::to_string(self).map_err(|source| crate::Error::EncodingFailed {
            source: crate::OpaqueError::new(source, crate::ErrorCategory::LocalSystem),
            context: crate::error::context!(
                "LocalApiClient::folder_history",
                Validate,
                Some("filter")
            ),
        })
    }
}

/// One actual native audit record. All known fields use native omitempty, so
/// absence is retained. Integer timestamp units are not assumed or converted.
#[derive(Clone, Deserialize)]
pub struct LocalApiHistoryRecord {
    /// Native signed record index, when emitted.
    pub idx: Option<i64>,
    /// Native integer modified timestamp, when emitted.
    pub modified: Option<i64>,
    /// Native integer event timestamp, when emitted.
    pub event_time: Option<i64>,
    /// Native action label, including unrecognized future values.
    pub action: Option<String>,
    /// Native item type label.
    #[serde(rename = "type")]
    pub kind: Option<String>,
    /// Private native display label.
    pub label: Option<String>,
    /// Private native item name.
    pub name: Option<String>,
    /// Native opaque folder identifier, without a cross-node equality claim.
    pub folder_id: Option<String>,
    /// Native device identifier text, without guessing its representation.
    pub device_id: Option<String>,
    /// Private native device name.
    pub device_name: Option<String>,
    /// Additional native fields, omitted from ordinary Debug.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}
impl fmt::Debug for LocalApiHistoryRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalApiHistoryRecord")
            .finish_non_exhaustive()
    }
}
/// One bounded native history page; a null record collection remains absent.
#[derive(Clone, Deserialize)]
pub struct LocalApiHistoryPage {
    /// Native signed total; it is not replaced by the returned record count.
    pub total: i64,
    /// Native records, preserving null separately from an empty array.
    #[serde(rename = "data")]
    pub records: Option<Vec<LocalApiHistoryRecord>>,
    /// Additional actual page fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}
impl fmt::Debug for LocalApiHistoryPage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalApiHistoryPage")
            .field("total", &self.total)
            .field("record_count", &self.records.as_ref().map(Vec::len))
            .finish_non_exhaustive()
    }
}

/// The native Local-API hardware object's three typed sections. Partial native
/// hardware failures remain bounded errors; no zero inventory is fabricated.
#[derive(Clone, Deserialize)]
pub struct LocalApiHardware {
    /// Native CPU inventory; no controller hardware is substituted.
    pub cpu: NativeCpuHardware,
    /// Native memory inventory, preserving negative unknown markers.
    pub memory: NativeMemoryHardware,
    /// Native network interface inventory.
    pub network: NativeNetworkHardware,
    /// Other private native fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}
impl fmt::Debug for LocalApiHardware {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalApiHardware").finish_non_exhaustive()
    }
}

impl LocalApiClient {
    /// Read native current peer connections. This does not initiate discovery,
    /// dial a peer or establish WAN reachability; Local-API entitlement applies.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn connections(&self) -> Result<crate::ConnectionSnapshot> {
        crate::error::at_entry!("LocalApiClient::connections", async move {
            self.control_json(
                RawRequest::new(
                    RawMethod::Get,
                    ["system", "connections"],
                    RequestEffect::ReadOnly,
                )?,
                "read Local-API peer connections",
            )
            .await
        })
        .await
    }

    /// Read native per-folder statistics, without inventing records for omitted
    /// IDs or turning these counters into a synchronization completion receipt.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn folder_statistics(&self) -> Result<BTreeMap<FolderId, crate::FolderStatistics>> {
        crate::error::at_entry!("LocalApiClient::folder_statistics", async move {
            self.control_json(
                RawRequest::new(RawMethod::Get, ["stats", "folder"], RequestEffect::ReadOnly)?,
                "read Local-API folder statistics",
            )
            .await
        })
        .await
    }

    /// Read native per-file progress for one configured folder. Empty data is
    /// not completion; a missing native progress state remains an error.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn folder_download_progress(
        &self,
        folder: &FolderId,
    ) -> Result<crate::FolderDownloadProgress> {
        crate::error::at_entry!("LocalApiClient::folder_download_progress", async move {
            self.folder(folder).await?;
            self.control_json(
                RawRequest::new(
                    RawMethod::Get,
                    ["folder", "downloadprogress"],
                    RequestEffect::ReadOnly,
                )?
                .query("folder", folder.as_str())?,
                "read Local-API download progress",
            )
            .await
        })
        .await
    }

    /// Read completion records for configured peers of this folder. The native
    /// handler excludes this instance and can return a subset after peer errors.
    /// Reported completion does not prove connectivity, bytes or file durability.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn folder_completions(
        &self,
        folder: &FolderId,
    ) -> Result<BTreeMap<crate::DeviceId, crate::CompletionSnapshot>> {
        crate::error::at_entry!("LocalApiClient::folder_completions", async move {
            self.folder(folder).await?;
            self.control_json(
                RawRequest::new(
                    RawMethod::Get,
                    ["folder", "completion"],
                    RequestEffect::ReadOnly,
                )?
                .query("folder", folder.as_str())?,
                "read Local-API folder completions",
            )
            .await
        })
        .await
    }
    /// Read the native hardware object. An embedded section error fails the
    /// typed read with exact bounded diagnostics, preserving partial raw data.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn hardware(&self) -> Result<LocalApiHardware> {
        crate::error::at_entry!("LocalApiClient::hardware", async move {
            let operation = "read Local-API hardware";
            let response = self
                .control_response(
                    RawRequest::new(RawMethod::Get, ["hardware"], RequestEffect::ReadOnly)?,
                    operation,
                )
                .await?;
            let value: serde_json::Value = serde_json::from_slice(&response.body)
                .map_err(|_| invalid(operation, &response))?;
            if !value.is_object()
                || ["cpu", "memory", "network"]
                    .iter()
                    .any(|name| !value.get(name).is_some_and(serde_json::Value::is_object))
            {
                return Err(invalid(operation, &response));
            }
            if ["cpu", "memory", "network"].iter().any(|name| {
                value
                    .get(name)
                    .and_then(|v| v.get("error"))
                    .is_some_and(|v| !v.is_null())
            }) {
                return Err(Error::Api {
                    operation,
                    response: ResponseDiagnostic::new(response.status, response.body),
                    context: crate::error::context!("LocalApiClient::hardware", Receive),
                });
            }
            serde_json::from_value(value).map_err(|_| invalid(operation, &response))
        })
        .await
    }

    /// Read the native map of folder summaries. The core omits individual
    /// folders whose summary failed; absence does not establish a zero result.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn folder_summaries(&self) -> Result<BTreeMap<FolderId, FolderStatus>> {
        crate::error::at_entry!("LocalApiClient::folder_summaries", async move {
            self.control_json(
                RawRequest::new(
                    RawMethod::Get,
                    ["folders", "summary"],
                    RequestEffect::ReadOnly,
                )?,
                "read Local-API folder summaries",
            )
            .await
        })
        .await
    }

    /// Read one explicit history page with validated native filters. A native
    /// backend error is an Api error, not an empty successful page. No recording
    /// preference, Pro entitlement, file, reset or pagination is changed.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn folder_history(
        &self,
        page: ListPage,
        filter: &LocalApiHistoryFilter,
    ) -> Result<LocalApiHistoryPage> {
        crate::error::at_entry!("LocalApiClient::folder_history", async move {
            let request = RawRequest::new(
                RawMethod::Get,
                ["folders", "history"],
                RequestEffect::ReadOnly,
            )?
            .query("page", page.number().to_string())?
            .query("perpage", page.per_page().to_string())?
            .query("filters", filter.query()?)?;
            let operation = "read Local-API folder history";
            let response = self.control_response(request, operation).await?;
            let value: serde_json::Value = serde_json::from_slice(&response.body)
                .map_err(|_| invalid(operation, &response))?;
            if value.get("data").is_none() {
                return Err(invalid(operation, &response));
            }
            match value.get("error") {
                Some(serde_json::Value::Null) => {}
                Some(serde_json::Value::String(error)) if error.is_empty() => {}
                Some(serde_json::Value::String(_)) => {
                    return Err(Error::Api {
                        operation,
                        response: ResponseDiagnostic::new(response.status, response.body),
                        context: crate::error::context!("LocalApiClient::folder_history", Receive),
                    })
                }
                _ => return Err(invalid(operation, &response)),
            }
            serde_json::from_value(value).map_err(|_| invalid(operation, &response))
        })
        .await
    }

    /// Generate new share material through the native licensed GET. Generation
    /// consumes randomness and is treated as a mutation, but registers no folder.
    /// The returned local suggestion is not a stable key or cross-node ID.
    ///
    /// # Errors
    ///
    /// Returns a request error if the native operation fails or `InvalidResponse` for malformed
    /// output. A lost reply cannot establish whether the engine performed the operation.
    pub async fn generate_share(&self) -> Result<GeneratedShare> {
        crate::error::at_entry!("LocalApiClient::generate_share", async move {
            let response = self
                .control_response(
                    RawRequest::new(RawMethod::Get, ["secret"], RequestEffect::MayModify)?,
                    "generate Local-API share",
                )
                .await?;
            crate::sharing::generated(response.status, response.body)
        })
        .await
    }

    /// Validate an explicit sharing key through the native licensed GET. Native
    /// rejection preserves arbitrary error JSON; it is not constrained to text.
    /// Fresh random suggested IDs can differ across calls; no folder is joined.
    ///
    /// # Errors
    ///
    /// Returns a request error if the native operation fails or `InvalidResponse` for malformed
    /// output. A lost reply cannot establish whether the engine performed the operation.
    pub async fn validate_share_key(&self, key: &ShareKey) -> Result<ValidatedShare> {
        crate::error::at_entry!("LocalApiClient::validate_share_key", async move {
            let request = RawRequest::new(
                RawMethod::Get,
                ["secret", "check"],
                RequestEffect::MayModify,
            )?
            .query("key", key.expose_secret())?;
            let response = self
                .control_response(request, "validate Local-API share")
                .await?;
            crate::sharing::validated(
                self.instance.device_id.clone(),
                key.clone(),
                response.status,
                response.body,
            )
        })
        .await
    }
}

fn invalid(operation: &'static str, response: &crate::RawResponse) -> Error {
    Error::InvalidResponse {
        operation,
        response: Some(ResponseDiagnostic::new(response.status, &response.body)),
        issue: crate::ResponseIssue::Decode,
        source: None,
        context: crate::error::context!("LocalApiClient::validate_share_key", Receive),
    }
}

#[test]
fn history_filters_validate_before_encoding() -> Result<()> {
    let folder = FolderId::parse("folder")?;
    let filter = LocalApiHistoryFilter::new(
        Some("name".into()),
        Some(folder.clone()),
        Some("action".into()),
        Some("2026-01-01T00:00:00Z".into()),
        None,
    )?;
    assert_eq!(filter.folder(), Some(&folder));
    assert_eq!(filter.name(), Some("name"));
    assert_eq!(filter.action(), Some("action"));
    assert_eq!(filter.start(), Some("2026-01-01T00:00:00Z"));
    assert_eq!(filter.end(), None);
    assert!(LocalApiHistoryFilter::new(None, None, None, None, Some("invalid".into())).is_err());
    Ok(())
}
