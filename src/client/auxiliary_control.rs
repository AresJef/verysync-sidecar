//! Native directory-picker contracts verified against the selected engine.
use super::{mutation_error, Client};
use crate::{
    Error, ResponseDiagnostic, Result, TargetDirectoryCreation, TargetDirectoryEntry,
    TargetDirectoryLocation, TargetPath,
};
use serde::Deserialize;
use std::collections::BTreeMap;

impl Client {
    fn auxiliary_path<'a>(
        &self,
        path: &'a TargetPath,
        context: crate::ErrorContext,
    ) -> Result<&'a str> {
        if path.style() != self.folder_path_style()? {
            return Err(Error::InvalidInput {
                reason: "path syntax differs from the connected engine",
                issue: crate::InputIssue::Format,
                context,
            });
        }
        path.to_protocol()
            .map_err(|error| crate::core::validation_at(error, context))
    }
}
impl crate::admin::AdminClient<'_> {
    /// Probe a directory on the target. Read `writeable` alongside `native_error`.
    /// Checking ancestors sends attempt=true; false omits the query. Native
    /// code can search at most ten parents after a missing-path error.
    /// No controller filesystem I/O or path traversal occurs.
    ///
    /// Tested v2.33.2 macOS/Linux/Windows probes return false with an empty
    /// error object even for a writable directory. Inspect the native result; neither HTTP
    /// success nor this flag reliably proves permissions or future writes.
    ///
    /// Native writable-directory code can temporarily adjust permissions.
    /// This GET therefore uses the mutation lock, fresh identity verification
    /// and unknown-outcome errors. No retry, SDK chmod or creation occurs.
    ///
    /// # Errors
    ///
    /// Preflight failures and explicit access refusals return directly. After dispatch, a lost or
    /// malformed reply returns `MutationOutcomeUnknown`. Permissions may have changed. Keep the
    /// wrapper, inspect `operation_cause()` and avoid blind retries.
    pub async fn probe_target_path_writeability(
        self,
        path: &TargetPath,
        check_ancestors: bool,
    ) -> Result<crate::NativePathWriteability> {
        crate::error::at_entry!("AdminClient::probe_target_path_writeability", async move {
            let value = self.0.auxiliary_path(
                path,
                crate::error::context!(
                    "AdminClient::probe_target_path_writeability",
                    Validate,
                    Some("path")
                ),
            )?;
            let operation = "probe native target path writeability";
            let _guard = self.0.connection.mutation_lock.lock().await;
            self.0.system_status().await?;
            let mut query = vec![("path", value)];
            if check_ancestors {
                query.push(("attempt", "true"));
            }
            let (status, bytes) = self
                .0
                .connection
                .request_bytes(
                    operation,
                    reqwest::Method::GET,
                    self.0
                        .connection
                        .management_url("rest/fs/path/writeable", &query)?,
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
                            "AdminClient::probe_target_path_writeability",
                            Receive
                        ),
                    },
                )
            };
            #[derive(Deserialize)]
            struct Probe {
                path: String,
                #[serde(rename = "lastPath")]
                last_path: String,
                attempt: String,
                writeable: bool,
                #[serde(flatten)]
                extra: BTreeMap<String, serde_json::Value>,
            }
            let mut probe: Probe = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
            let native_error = probe.extra.remove("error").ok_or_else(invalid)?;
            let style = self.0.folder_path_style()?;
            Ok(crate::NativePathWriteability {
                path: TargetPath::remote(style, probe.path).map_err(|_| invalid())?,
                last_path: TargetPath::remote(style, probe.last_path).map_err(|_| invalid())?,
                writeable: probe.writeable,
                attempt: probe.attempt,
                native_error,
                extra: probe.extra,
            })
        })
        .await
    }

    /// Read native path completions or roots once, independently from the
    /// directory-picker list. Returned paths retain the target's syntax and
    /// native order, and are untrusted remote values. No controller filesystem
    /// I/O, prefix expansion, retry or follow-up traversal occurs.
    /// Native empty output can mean no matching directory, an unavailable path
    /// or an unsupported backend; it does not prove existence or support.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn browse_target_paths(
        self,
        options: &crate::TargetPathBrowseOptions,
    ) -> Result<crate::TargetPathCompletions> {
        crate::error::at_entry!("AdminClient::browse_target_paths", async move {
            if let Some(name) = &options.filesystem {
                crate::admin::preferences::check_text(
                    name,
                    128,
                    crate::error::context!(
                        "AdminClient::browse_target_paths",
                        Validate,
                        Some("options")
                    ),
                )?;
                if name.is_empty() || name.chars().any(char::is_control) {
                    return Err(Error::InvalidInput {
                        reason:
                            "native browse filesystem selector must be nonempty and control-free",
                        issue: if name.is_empty() {
                            crate::InputIssue::Missing
                        } else {
                            crate::InputIssue::Format
                        },
                        context: crate::error::context!(
                            "AdminClient::browse_target_paths",
                            Validate,
                            Some("options")
                        ),
                    });
                }
            }
            let style = self.0.folder_path_style()?;
            let current = options
                .current
                .as_ref()
                .map(|path| {
                    if path.style() != style {
                        return Err(Error::InvalidInput {
                            reason: "native browse prefix must use the target path syntax",
                            issue: crate::InputIssue::Format,
                            context: crate::error::context!(
                                "AdminClient::browse_target_paths",
                                Validate,
                                Some("options")
                            ),
                        });
                    }
                    path.to_protocol().map_err(|error| {
                        crate::core::validation_at(
                            error,
                            crate::error::context!(
                                "AdminClient::browse_target_paths",
                                Validate,
                                Some("options")
                            ),
                        )
                    })
                })
                .transpose()?;
            self.0.system_status().await?;
            let mut query = Vec::new();
            if let Some(current) = current {
                query.push(("current", current));
            }
            if let Some(filesystem) = options.filesystem.as_deref() {
                query.push(("filesystem", filesystem));
            }
            let operation = "browse native target path completions";
            let (status, bytes) = self
                .0
                .connection
                .request_bytes(
                    operation,
                    reqwest::Method::GET,
                    self.0
                        .connection
                        .management_url("rest/system/browse", &query)?,
                    None,
                    false,
                )
                .await?;
            let invalid = || Error::InvalidResponse {
                operation,
                response: Some(ResponseDiagnostic::new(status, &bytes)),
                issue: crate::ResponseIssue::Decode,
                source: None,
                context: crate::error::context!("AdminClient::browse_target_paths", Receive),
            };
            let paths: Vec<String> = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
            let paths = paths
                .into_iter()
                .map(|path| TargetPath::remote(style, path).map_err(|_| invalid()))
                .collect::<Result<_>>()?;
            Ok(crate::TargetPathCompletions { paths })
        })
        .await
    }

    /// Read native directory-picker starting locations (`system/storeages`,
    /// retaining the engine's spelling). This reads no controller directories.
    /// Titles can be localized; paths use the connected target's syntax.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn target_directory_locations(self) -> Result<Vec<TargetDirectoryLocation>> {
        crate::error::at_entry!("AdminClient::target_directory_locations", async move {
            #[derive(Deserialize)]
            struct Location {
                path: String,
                title: String,
                #[serde(flatten)]
                extra: BTreeMap<String, serde_json::Value>,
            }
            let operation = "read target directory locations";
            self.0.system_status().await?;
            let style = self.0.folder_path_style()?;
            let (status, bytes) = self
                .0
                .connection
                .request_bytes(
                    operation,
                    reqwest::Method::GET,
                    self.0
                        .connection
                        .management_url("rest/system/storeages", &[])?,
                    None,
                    false,
                )
                .await?;
            let invalid = || Error::InvalidResponse {
                operation,
                response: Some(ResponseDiagnostic::new(status, &bytes)),
                issue: crate::ResponseIssue::Decode,
                source: None,
                context: crate::error::context!("AdminClient::target_directory_locations", Receive),
            };
            let locations: Vec<Location> = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
            locations
                .into_iter()
                .map(|l| {
                    Ok(TargetDirectoryLocation {
                        path: TargetPath::remote(style, l.path).map_err(|_| invalid())?,
                        title: l.title,
                        extra: l.extra,
                    })
                })
                .collect()
        })
        .await
    }

    /// List native child directories using the verified `d` picker filter.
    /// File-manager resources are a separate namespace. A missing/unreadable
    /// path or native error status is an error, never a successful empty list.
    /// The engine interprets target paths; the SDK does no local filesystem I/O.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn target_directories(self, path: &TargetPath) -> Result<Vec<TargetDirectoryEntry>> {
        crate::error::at_entry!("AdminClient::target_directories", async move {
            let value = self.0.auxiliary_path(
                path,
                crate::error::context!("AdminClient::target_directories", Validate, Some("path")),
            )?;
            let operation = "list target directories";
            self.0.system_status().await?;
            let (status, bytes) = self
                .0
                .connection
                .request_bytes(
                    operation,
                    reqwest::Method::GET,
                    self.0.connection.management_url(
                        "rest/system/getdir",
                        &[("current", value), ("filter", "d")],
                    )?,
                    None,
                    false,
                )
                .await?;
            #[derive(Deserialize)]
            struct Listing {
                status: String,
                #[serde(default)]
                data: Option<Vec<TargetDirectoryEntry>>,
            }
            let invalid = || Error::InvalidResponse {
                operation,
                response: Some(ResponseDiagnostic::new(status, &bytes)),
                issue: crate::ResponseIssue::Decode,
                source: None,
                context: crate::error::context!("AdminClient::target_directories", Receive),
            };
            let listing: Listing = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
            if listing.status == "error" {
                return Err(Error::Api {
                    operation,
                    response: ResponseDiagnostic::new(status, bytes),
                    context: crate::error::context!("AdminClient::target_directories", Receive),
                });
            }
            if listing.status != "ok" {
                return Err(invalid());
            }
            listing.data.ok_or_else(invalid)
        })
        .await
    }

    /// Explicitly create a native target directory and read the requested path
    /// back as a directory. Existing directories are accepted by the native
    /// handler. Existing files are not overwritten. This neither registers a
    /// sync folder nor opens an OS window. Native path canonicalization is
    /// retained in the result, without applying the controller's path rules.
    ///
    /// Identity is checked and one POST is sent under the mutation lock. There
    /// is no retry or rollback. Any uncertain receipt, native error or failed
    /// readback after the POST is an unknown outcome: inspect the target before
    /// retrying, since native directory creation can have partial effects.
    ///
    /// # Errors
    ///
    /// Preflight failures and explicit access refusals can return directly. If dispatch leaves the
    /// outcome uncertain, keep [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown)
    /// and check the affected state before retrying.
    pub async fn create_target_directory(
        self,
        path: &TargetPath,
    ) -> Result<TargetDirectoryCreation> {
        crate::error::at_entry!("AdminClient::create_target_directory", async move {
            let value = self.0.auxiliary_path(
                path,
                crate::error::context!(
                    "AdminClient::create_target_directory",
                    Validate,
                    Some("path")
                ),
            )?;
            let operation = "create target directory";
            let _guard = self.0.connection.mutation_lock.lock().await;
            self.0.system_status().await?;
            let (status, bytes) = self
                .0
                .connection
                .request_bytes(
                    operation,
                    reqwest::Method::POST,
                    self.0
                        .connection
                        .management_url("rest/system/adddir", &[])?,
                    Some(&serde_json::json!({"path": value})),
                    true,
                )
                .await?;
            let receipt = decode_target_directory_creation(
                operation,
                status,
                bytes,
                self.0.folder_path_style()?,
            )?;
            self.target_directories(path)
                .await
                .map_err(|e| mutation_error(operation, true, e))?;
            Ok(receipt)
        })
        .await
    }
}

pub(super) fn decode_target_directory_creation(
    operation: &'static str,
    status: u16,
    bytes: Vec<u8>,
    style: crate::PathStyle,
) -> Result<TargetDirectoryCreation> {
    #[derive(Deserialize)]
    struct Receipt {
        error: String,
        success: String,
        path: String,
        #[serde(flatten)]
        extra: BTreeMap<String, serde_json::Value>,
    }
    let invalid = || {
        mutation_error(
            operation,
            true,
            Error::InvalidResponse {
                operation,
                response: Some(ResponseDiagnostic::new(status, &bytes)),
                issue: crate::ResponseIssue::Decode,
                source: None,
                context: crate::error::context!("AdminClient::create_target_directory", Receive),
            },
        )
    };
    let receipt: Receipt = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
    if !receipt.error.is_empty() {
        return Err(mutation_error(
            operation,
            true,
            Error::Api {
                operation,
                response: ResponseDiagnostic::new(status, bytes),
                context: crate::error::context!("AdminClient::create_target_directory", Receive),
            },
        ));
    }
    if receipt.success.is_empty() {
        return Err(invalid());
    }
    let returned = TargetPath::remote(style, receipt.path).map_err(|_| invalid())?;
    Ok(TargetDirectoryCreation {
        path: returned,
        native_message: receipt.success,
        extra: receipt.extra,
    })
}
