//! Licensed native configuration proxy routes with guarded readbacks.
use super::LocalApiClient;
use crate::internal::limits::{MAX_RAW_BODY_BYTES, MAX_REPLACE_FOLDER_CONFIGURATIONS};
use crate::internal::validate::BoundedBuffer;
use crate::{
    CreateFolderOptions, Error, FolderConfig, FolderDefaults, FolderId, FolderPatch, FolderRemoval,
    FolderUpdate, RawMethod, RawRequest, RequestEffect, Result,
};
use serde::ser::{SerializeMap, SerializeSeq, Serializer};
use std::collections::{BTreeMap, BTreeSet};
const REPLACEMENT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);

/// Readback after explicitly replacing the complete native folder collection.
/// Separate requests are not an atomic transaction with independent writers.
#[derive(Debug)]
pub struct LocalApiFolderCollectionUpdate {
    /// Full configurations read individually after the collection PUT.
    pub configurations: Vec<FolderConfig>,
    /// Whether the observed exact ID set matches the requested collection.
    pub configuration_ids_match: bool,
    /// Whether all full observed bodies match the explicitly requested bodies.
    pub requested_fields_match: bool,
}

impl LocalApiClient {
    /// Read a full native configuration through the licensed item proxy. This
    /// differs from the free Local-API folder projection returned by `folder`.
    /// The returned configuration must identify the exact requested folder.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn folder_configuration(&self, id: &FolderId) -> Result<FolderConfig> {
        crate::error::at_entry!("LocalApiClient::folder_configuration", async move {
            self.read_configuration(id, None).await
        })
        .await
    }

    async fn read_configuration(
        &self,
        id: &FolderId,
        remaining: Option<&mut usize>,
    ) -> Result<FolderConfig> {
        let style = self.path_style()?;
        const OPERATION: &str = "read Local-API full folder configuration";
        let wire: crate::folders::WireFolder = self
            .control_json_with_budget(
                item(RawMethod::Get, id, RequestEffect::ReadOnly)?,
                OPERATION,
                remaining,
            )
            .await?;
        if wire.id != *id {
            return Err(Error::FolderIdentityMismatch {
                expected: id.clone(),
                actual: wire.id,
                context: crate::error::context!("LocalApiClient::folder_configuration", Verify),
            });
        }
        wire.into_response_config(style, OPERATION)
    }

    /// Create one guarded folder using an explicit complete native template.
    /// Local-API registers no defaults route, so no defaults are fabricated or
    /// fetched through another authentication channel. Obtain this template
    /// explicitly from the selected core or supply its complete native values.
    /// Independent writers must coordinate: native POST remains an upsert.
    ///
    /// ```no_run
    /// # async fn example(client: &verysync_sidecar::local_api::LocalApiClient,
    /// # template: &verysync_sidecar::admin::FolderDefaults,
    /// # id: verysync_sidecar::FolderId, path: verysync_sidecar::TargetPath)
    /// # -> verysync_sidecar::Result<()> {
    /// let options = verysync_sidecar::folders::CreateFolderOptions::new(id, path);
    /// let actual = client.create_folder(template, &options).await?;
    /// // This is configuration readback; observe files and synchronization separately.
    /// # let _ = actual;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns `FolderAlreadyExists` for a duplicate ID or `FolderPathAlreadyConfigured` for an
    /// occupied path. Validate the template before submitting a new registration.
    pub async fn create_folder(
        &self,
        template: &FolderDefaults,
        options: &CreateFolderOptions,
    ) -> Result<FolderConfig> {
        crate::error::at_entry!("LocalApiClient::create_folder", async move {
            let style = self.path_style()?;
            let invalid_options = |error| {
                crate::core::validation_at(
                    error,
                    crate::error::context!(
                        "LocalApiClient::create_folder",
                        Validate,
                        Some("options")
                    ),
                )
            };
            options
                .validate_for_target(style)
                .map_err(invalid_options)?;
            item(RawMethod::Get, &options.id, RequestEffect::ReadOnly).map_err(invalid_options)?;
            let path = options.path.to_protocol().map_err(invalid_options)?;
            let advanced = options
                .advanced
                .as_ref()
                .map(crate::FolderAdvancedPatch::body)
                .transpose()
                .map_err(invalid_options)?;
            let mut body = template
                .extra
                .clone()
                .into_iter()
                .collect::<serde_json::Map<_, _>>();
            body.insert("label".into(), serde_json::json!(template.label));
            body.insert("paused".into(), serde_json::json!(template.paused));
            body.insert(
                "rescanIntervalS".into(),
                serde_json::json!(template.rescan_interval_seconds),
            );
            body.insert(
                "fsWatcherEnabled".into(),
                serde_json::json!(template.watcher_enabled),
            );
            body.insert("id".into(), serde_json::json!(options.id.as_str()));
            body.insert("path".into(), serde_json::json!(path));
            if let Some(advanced) = advanced {
                body.extend(
                    advanced
                        .as_object()
                        .ok_or(Error::InvalidInput {
                            reason: "initial folder settings must be an object",
                            issue: crate::InputIssue::Format,
                            context: crate::error::context!(
                                "LocalApiClient::create_folder",
                                Validate,
                                Some("template")
                            ),
                        })?
                        .clone(),
                );
            }
            if let Some(label) = &options.label {
                body.insert("label".into(), serde_json::json!(label));
            }
            if let Some(paused) = options.paused {
                body.insert("paused".into(), serde_json::json!(paused));
            }
            let body = serde_json::Value::Object(body);
            options.validate_merged(&body, style).map_err(|error| {
                crate::core::validation_at(
                    error,
                    crate::error::context!(
                        "LocalApiClient::create_folder",
                        Validate,
                        Some("template")
                    ),
                )
            })?;
            let request = RawRequest::new(
                RawMethod::Post,
                ["config", "folders"],
                RequestEffect::MayModify,
            )?
            .json_body(&body)
            .map_err(|error| {
                crate::core::validation_at(
                    error,
                    crate::error::context!(
                        "LocalApiClient::create_folder",
                        Validate,
                        Some("template")
                    ),
                )
            })?;
            let guard = self.connection.mutation_lock.lock().await;
            let current = self.folders().await?;
            if current.iter().any(|f| f.id == options.id) {
                return Err(Error::FolderAlreadyExists {
                    id: options.id.clone(),
                    context: crate::error::context!("LocalApiClient::create_folder", Preflight),
                });
            }
            if !options.allow_shared_path {
                if let Some(folder) = current
                    .iter()
                    .find(|f| f.path.to_protocol().is_ok_and(|value| value == path))
                {
                    return Err(Error::FolderPathAlreadyConfigured {
                        id: folder.id.clone(),
                        context: crate::error::context!("LocalApiClient::create_folder", Preflight),
                    });
                }
            }
            self.control_response_locked(request, "create Local-API folder", &guard)
                .await?;
            self.folder_configuration(&options.id)
                .await
                .map_err(|e| unknown("read back created Local-API folder", e))
        })
        .await
    }

    /// Patch only the selected label/pause fields, preserving other native
    /// settings. An acknowledgement is separate from matching configuration.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for incompatible settings before dispatch. If the request may have
    /// taken effect, `MutationOutcomeUnknown` requires readback before another write.
    pub async fn update_folder(&self, id: &FolderId, patch: &FolderPatch) -> Result<FolderUpdate> {
        crate::error::at_entry!("LocalApiClient::update_folder", async move {
            crate::folders::validate_write_id(
                id,
                crate::error::context!("LocalApiClient::update_folder", Validate, Some("id")),
            )?;
            patch.validate_for_write().map_err(|error| {
                crate::core::validation_at(
                    error,
                    crate::error::context!(
                        "LocalApiClient::update_folder",
                        Validate,
                        Some("patch")
                    ),
                )
            })?;
            let request = item(RawMethod::Patch, id, RequestEffect::MayModify)?.json_body(
                &serde_json::to_value(patch).map_err(|source| crate::Error::EncodingFailed {
                    source: crate::OpaqueError::new(source, crate::ErrorCategory::LocalSystem),
                    context: crate::error::context!(
                        "LocalApiClient::update_folder",
                        Validate,
                        Some("patch")
                    ),
                })?,
            )?;
            let guard = self.connection.mutation_lock.lock().await;
            self.folder_configuration(id).await?;
            self.control_response_locked(request, "patch Local-API folder", &guard)
                .await?;
            let configuration = self
                .folder_configuration(id)
                .await
                .map_err(|e| unknown("read back patched Local-API folder", e))?;
            Ok(FolderUpdate {
                requested_fields_match: patch.matches(&configuration),
                configuration,
            })
        })
        .await
    }

    /// Replace one full native configuration within a single 120-second deadline.
    /// Unknown fields are preserved from that supplied snapshot. No restart,
    /// path discovery, key generation, retry or implicit template merge occurs.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for incompatible settings before dispatch. If the request may have
    /// taken effect, `MutationOutcomeUnknown` requires readback before another write.
    pub async fn replace_folder_configuration(
        &self,
        replacement: &crate::FolderReplacement,
    ) -> Result<FolderUpdate> {
        crate::error::at_entry!("LocalApiClient::replace_folder_configuration", async move {
            let operation = "replace Local-API folder configuration";
            let deadline = tokio::time::Instant::now() + REPLACEMENT_TIMEOUT;
            within_replacement_deadline(deadline, operation, async |may_have_written| {
                let style = self.path_style()?;
                let location = || {
                    crate::error::context!(
                        "LocalApiClient::replace_folder_configuration",
                        Validate,
                        Some("replacement")
                    )
                };
                let invalid = |error| crate::core::validation_at(error, location());
                item(RawMethod::Get, replacement.id(), RequestEffect::ReadOnly).map_err(invalid)?;
                let guard = self.connection.mutation_lock.lock().await;
                let current = self.folder_configuration(replacement.id()).await?;
                let configuration = replacement.project(&current, style).map_err(invalid)?;
                let body = folder_body(&configuration, style, location)?;
                let request = item(RawMethod::Put, &configuration.id, RequestEffect::MayModify)?
                    .json_body(&body)
                    .map_err(invalid)?;
                self.replace_locked(request, operation, &guard, may_have_written, deadline)
                    .await?;
                let observed = self
                    .folder_configuration(&configuration.id)
                    .await
                    .map_err(|e| unknown("read back replaced Local-API folder", e))?;
                let matches = folder_body(&observed, style, location)
                    .map_err(|e| unknown("compare replaced Local-API folder", e))?
                    == body;
                Ok(FolderUpdate {
                    configuration: observed,
                    requested_fields_match: matches,
                })
            })
            .await
        })
        .await
    }

    /// Explicitly replace the whole folder collection, including removing IDs
    /// omitted by the caller. This sends one native PUT and reads full items
    /// afterward. One 120-second deadline covers up to 1024 folders. The encoded
    /// PUT and cumulative collection readback each have a 16 MiB budget. File
    /// retention and runtime effects require separate observation.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for an invalid replacement set or `LimitExceeded` above 1,024
    /// folders. Reconcile uncertain writes against the entire collection.
    pub async fn replace_folder_configurations(
        &self,
        replacements: &crate::FolderReplacements,
    ) -> Result<LocalApiFolderCollectionUpdate> {
        crate::error::at_entry!(
            "LocalApiClient::replace_folder_configurations",
            async move {
                let operation = "replace Local-API folder collection";
                let deadline = tokio::time::Instant::now() + REPLACEMENT_TIMEOUT;
                within_replacement_deadline(deadline, operation, async |may_have_written| {
                    let style = self.path_style()?;
                    let location = || {
                        crate::error::context!(
                            "LocalApiClient::replace_folder_configurations",
                            Validate,
                            Some("replacements")
                        )
                    };
                    let invalid = |error| crate::core::validation_at(error, location());
                    for replacement in replacements.items() {
                        item(RawMethod::Get, replacement.id(), RequestEffect::ReadOnly)
                            .map_err(invalid)?;
                    }
                    let guard = self.connection.mutation_lock.lock().await;
                    let mut desired = BTreeMap::new();
                    let mut encoder =
                        serde_json::Serializer::new(BoundedBuffer(Vec::new(), MAX_RAW_BODY_BYTES));
                    let encoding_error = |source: serde_json::Error| {
                        if source.is_io() {
                            Error::LimitExceeded {
                                resource: crate::LimitResource::RawBodyBytes,
                                limit: MAX_RAW_BODY_BYTES,
                                context: location(),
                            }
                        } else {
                            Error::EncodingFailed {
                                source: crate::OpaqueError::new(
                                    source,
                                    crate::ErrorCategory::LocalSystem,
                                ),
                                context: location(),
                            }
                        }
                    };
                    let mut sequence = encoder
                        .serialize_seq(Some(replacements.items().len()))
                        .map_err(encoding_error)?;
                    for replacement in replacements.items() {
                        let current = self.folder_configuration(replacement.id()).await?;
                        let config = replacement.project(&current, style).map_err(invalid)?;
                        sequence
                            .serialize_element(&FolderBody(&config))
                            .map_err(encoding_error)?;
                        desired.insert(replacement.id(), replacement);
                    }
                    SerializeSeq::end(sequence).map_err(encoding_error)?;
                    let request = RawRequest::new(
                        RawMethod::Put,
                        ["config", "folders"],
                        RequestEffect::MayModify,
                    )?
                    .header("Content-Type", "application/json")?
                    .body(encoder.into_inner().0)
                    .map_err(invalid)?;
                    self.folders().await?;
                    self.replace_locked(request, operation, &guard, may_have_written, deadline)
                        .await?;
                    let mut remaining = MAX_RAW_BODY_BYTES;
                    let projected = self
                        .folder_projections(Some(&mut remaining))
                        .await
                        .map_err(|e| unknown("read back Local-API folder collection", e))?;
                    if projected.len() > MAX_REPLACE_FOLDER_CONFIGURATIONS {
                        return Err(unknown(
                            "read back Local-API folder collection",
                            Error::LimitExceeded {
                                resource: crate::LimitResource::InputItems,
                                limit: MAX_REPLACE_FOLDER_CONFIGURATIONS,
                                context: crate::error::context!(
                                    "LocalApiClient::replace_folder_configurations",
                                    Receive
                                ),
                            },
                        ));
                    }
                    let ids: BTreeSet<_> = projected.iter().map(|f| &f.id).collect();
                    let configuration_ids_match =
                        ids.len() == projected.len() && ids.iter().eq(desired.keys());
                    let mut configurations = Vec::with_capacity(ids.len());
                    let mut requested_fields_match = configuration_ids_match;
                    for projection in projected {
                        let id = projection.id;
                        let config = self
                            .read_configuration(&id, Some(&mut remaining))
                            .await
                            .map_err(|e| {
                                unknown("read back replaced Local-API collection item", e)
                            })?;
                        let observed_path = folder_path(&config, style, location())
                            .map_err(|e| unknown("compare Local-API collection item", e))?;
                        let expected = desired
                            .get(&id)
                            .map(|replacement| replacement.desired())
                            .transpose()
                            .map_err(|e| unknown("compare Local-API collection item", e))?;
                        requested_fields_match &= expected.is_some_and(|expected| {
                            expected.label == config.label
                                && expected.paused == config.paused
                                && expected
                                    .path
                                    .to_protocol()
                                    .is_ok_and(|path| path == observed_path)
                                && extra_fields(&expected).eq(extra_fields(&config))
                        });
                        configurations.push(config);
                    }
                    Ok(LocalApiFolderCollectionUpdate {
                        configurations,
                        configuration_ids_match,
                        requested_fields_match,
                    })
                })
                .await
            }
        )
        .await
    }

    // Recheck identity inside the same total deadline. Only a timeout after
    // handing off the PUT can leave the replacement outcome unknown.
    async fn replace_locked(
        &self,
        request: RawRequest,
        operation: &'static str,
        _guard: &tokio::sync::MutexGuard<'_, ()>,
        may_have_written: &mut bool,
        deadline: tokio::time::Instant,
    ) -> Result<()> {
        self.system_status().await?;
        if tokio::time::Instant::now() >= deadline {
            return Err(replacement_timeout(operation));
        }
        *may_have_written = true;
        super::control::checked_control_response(operation, self.send_raw(request).await?, true)?;
        Ok(())
    }

    /// Unregister one exact folder through native DELETE, with no file-deletion
    /// flag or body. Configuration absence is not a filesystem deletion receipt.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if communication fails. If dispatch leaves the effect
    /// uncertain, inspect `MutationOutcomeUnknown` and read back the affected state before
    /// another write.
    pub async fn remove_folder_keep_files(&self, id: &FolderId) -> Result<FolderRemoval> {
        crate::error::at_entry!("LocalApiClient::remove_folder_keep_files", async move {
            crate::folders::validate_write_id(
                id,
                crate::error::context!(
                    "LocalApiClient::remove_folder_keep_files",
                    Validate,
                    Some("id")
                ),
            )?;
            let request = item(RawMethod::Delete, id, RequestEffect::MayModify)?;
            let guard = self.connection.mutation_lock.lock().await;
            let previous_configuration = self.folder_configuration(id).await?;
            self.control_response_locked(request, "unregister Local-API folder", &guard)
                .await?;
            let observed = self
                .folders()
                .await
                .map_err(|e| unknown("read back unregistered Local-API folder", e))?;
            Ok(FolderRemoval {
                previous_configuration,
                configuration_absent: !observed.iter().any(|f| f.id == *id),
            })
        })
        .await
    }
}

fn replacement_timeout(operation: &'static str) -> Error {
    Error::Timeout {
        operation,
        source: None,
        context: crate::error::context!("LocalApiClient::replace_folder_configurations", Receive),
    }
}

async fn within_replacement_deadline<T>(
    deadline: tokio::time::Instant,
    operation: &'static str,
    work: impl AsyncFnOnce(&mut bool) -> Result<T>,
) -> Result<T> {
    let mut may_have_written = false;
    crate::internal::http::observed_wait(async {
        tokio::time::timeout_at(deadline, work(&mut may_have_written))
            .await
            .map_err(|_| {
                crate::client::mutation_error(
                    operation,
                    may_have_written,
                    replacement_timeout(operation),
                )
            })?
    })
    .await
}

fn item(method: RawMethod, id: &FolderId, effect: RequestEffect) -> Result<RawRequest> {
    RawRequest::new(method, ["config", "folders", id.as_str()], effect)
}
fn folder_body(
    config: &FolderConfig,
    style: crate::PathStyle,
    location: impl Fn() -> crate::ErrorContext,
) -> Result<serde_json::Value> {
    folder_path(config, style, location())?;
    serde_json::to_value(FolderBody(config)).map_err(|source| crate::Error::EncodingFailed {
        source: crate::OpaqueError::new(source, crate::ErrorCategory::LocalSystem),
        context: location(),
    })
}
fn folder_path(
    config: &FolderConfig,
    style: crate::PathStyle,
    context: crate::ErrorContext,
) -> Result<&str> {
    if config.path.style() != style {
        return Err(Error::InvalidInput {
            reason: "folder configuration path syntax differs from the target",
            issue: crate::InputIssue::Format,
            context,
        });
    }
    config
        .path
        .to_protocol()
        .map_err(|error| crate::core::validation_at(error, context))
}
fn unknown(operation: &'static str, error: Error) -> Error {
    crate::client::mutation_error(operation, true, error)
}

fn extra_fields(config: &FolderConfig) -> impl Iterator<Item = (&String, &serde_json::Value)> {
    config
        .extra
        .iter()
        .filter(|(key, _)| !matches!(key.as_str(), "id" | "path" | "label" | "paused"))
}

struct FolderBody<'a>(&'a FolderConfig);

impl serde::Serialize for FolderBody<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let config = self.0;
        let mut map = serializer.serialize_map(None)?;
        for (key, value) in extra_fields(config) {
            map.serialize_entry(key, value)?;
        }
        map.serialize_entry("id", &config.id)?;
        map.serialize_entry(
            "path",
            config
                .path
                .to_protocol()
                .map_err(serde::ser::Error::custom)?,
        )?;
        map.serialize_entry("label", &config.label)?;
        map.serialize_entry("paused", &config.paused)?;
        map.end()
    }
}

#[test]
fn replacement_preflight_rejects_oversize_and_unaddressable_items() -> Result<()> {
    let style = crate::PathStyle::Unix;
    let mut config = FolderConfig {
        id: FolderId::parse("..")?,
        path: crate::TargetPath::remote(style, "/folder")?,
        label: String::new(),
        paused: false,
        extra: BTreeMap::new(),
    };
    assert!(item(RawMethod::Get, &config.id, RequestEffect::ReadOnly).is_err());
    config.id = FolderId::parse("folder")?;
    let replacement = crate::FolderReplacement::from_snapshot(&config)?;
    assert!(crate::FolderReplacements::new(vec![replacement.clone(); 1025]).is_err());
    assert!(crate::FolderReplacements::new(vec![replacement.clone(); 2]).is_err());
    let replacements = crate::FolderReplacements::new(vec![replacement])?;
    assert_eq!(replacements.items()[0].id(), &config.id);
    assert_eq!(REPLACEMENT_TIMEOUT, std::time::Duration::from_secs(120));
    Ok(())
}

#[tokio::test]
async fn replacement_deadline_preserves_write_uncertainty() {
    for dispatched in [false, true] {
        let result: Result<()> = within_replacement_deadline(
            tokio::time::Instant::now(),
            "replace test folders",
            async |sent| {
                *sent = dispatched;
                std::future::pending().await
            },
        )
        .await;
        if dispatched {
            assert!(matches!(result, Err(Error::MutationOutcomeUnknown { .. })));
        } else {
            assert!(matches!(result, Err(Error::Timeout { .. })));
        }
    }
}
