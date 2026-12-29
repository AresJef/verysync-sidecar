//! Scoped advanced folder configuration, separate from filesystem effects.
use crate::{
    ConfigurationSectionUpdate, Error, FolderAdvancedConfig, FolderAdvancedPatch, FolderId, Result,
};

impl crate::folders::FoldersClient<'_> {
    /// Read actual advanced selections after rechecking the authenticated identity.
    /// Missing fields remain absent; the SDK does not inspect local files.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn advanced_configuration(self, folder: &FolderId) -> Result<FolderAdvancedConfig> {
        crate::error::at_entry!("FoldersClient::advanced_configuration", async move {
            self.0.system_status().await?;
            self.get(folder).await?.advanced_configuration()
        })
        .await
    }

    /// Change only the selected advanced settings on one existing folder.
    /// Check `requested_fields_match` against the returned configuration.
    /// A matching readback establishes configuration only. Native changes may
    /// affect subsequent writes, deletes, metadata and durability. No restart,
    /// rollback, file operation or mutation retry is performed implicitly.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for incompatible settings.
    /// Preflight failures and explicit access refusals can return directly. If dispatch leaves the
    /// outcome uncertain, keep [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown)
    /// and check the affected state before retrying.
    pub async fn update_advanced_configuration(
        self,
        folder: &FolderId,
        patch: &FolderAdvancedPatch,
    ) -> Result<ConfigurationSectionUpdate<FolderAdvancedConfig>> {
        crate::error::at_entry!("FoldersClient::update_advanced_configuration", async move {
            crate::folders::validate_write_id(
                folder,
                crate::error::context!(
                    "FoldersClient::update_advanced_configuration",
                    Validate,
                    Some("folder")
                ),
            )?;
            let at_patch = |error| {
                crate::core::validation_at(
                    error,
                    crate::error::context!(
                        "FoldersClient::update_advanced_configuration",
                        Validate,
                        Some("patch")
                    ),
                )
            };
            let body = patch.body().map_err(at_patch)?;
            let url = self.0.connection.folder_url(folder)?;
            let _guard = self.0.connection.mutation_lock.lock().await;
            self.0.system_status().await?;
            patch
                .validate_existing(&self.get(folder).await?)
                .map_err(at_patch)?;
            self.0
                .connection
                .request_bytes(
                    "update advanced folder configuration",
                    reqwest::Method::PATCH,
                    url,
                    Some(&body),
                    true,
                )
                .await?;
            let observed = async {
                let configuration = self.get(folder).await?;
                let requested_fields_match = body.as_object().is_some_and(|fields| {
                    fields
                        .iter()
                        .all(|(key, value)| configuration.extra.get(key) == Some(value))
                });
                Ok::<_, Error>(ConfigurationSectionUpdate {
                    configuration: configuration.advanced_configuration()?,
                    requested_fields_match,
                })
            }
            .await;
            observed.map_err(|source| Error::MutationOutcomeUnknown {
                operation: "read back advanced folder configuration",
                source: Box::new(source),
                context: crate::error::context!(
                    "FoldersClient::update_advanced_configuration",
                    Dispatch
                ),
            })
        })
        .await
    }
}

impl crate::folders::FoldersClient<'_> {
    /// Query native status for a historical dot identifier. The identifier
    /// appears only in the query string and cannot select a write endpoint.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn legacy_status(self, id: &crate::LegacyDotFolderId) -> Result<crate::FolderStatus> {
        crate::error::at_entry!("FoldersClient::legacy_status", async move {
            self.0
                .connection
                .get_json_with_query(
                    "read historical folder status",
                    "rest/db/status",
                    &[("folder", id.as_str())],
                )
                .await
        })
        .await
    }

    /// Replace one registration after comparing its native fields with a fresh
    /// snapshot under the mutation lock. Coordinate all independent writers.
    /// A matching readback covers configuration only.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for incompatible settings.
    /// Preflight failures and explicit access refusals can return directly. If dispatch leaves the
    /// outcome uncertain, keep [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown)
    /// and check the affected state before retrying.
    pub async fn replace_folder_configuration(
        self,
        replacement: &crate::FolderReplacement,
    ) -> Result<crate::FolderUpdate> {
        crate::error::at_entry!("FoldersClient::replace_folder_configuration", async move {
            let id = replacement.id();
            let style = self.0.folder_path_style()?;
            let url = self.0.connection.folder_url(id)?;
            let _guard = self.0.connection.mutation_lock.lock().await;
            self.0.system_status().await?;
            let current = self.get(id).await?;
            let desired = replacement.for_target(&current, style).map_err(|error| {
                crate::core::validation_at(
                    error,
                    crate::error::context!(
                        "FoldersClient::replace_folder_configuration",
                        Validate,
                        Some("replacement")
                    ),
                )
            })?;
            let mut fields: serde_json::Map<_, _> = desired.extra.clone().into_iter().collect();
            fields.insert("id".into(), desired.id.as_str().into());
            fields.insert("label".into(), desired.label.clone().into());
            fields.insert("path".into(), desired.path.to_protocol()?.into());
            fields.insert("paused".into(), desired.paused.into());
            let body = serde_json::Value::Object(fields);
            self.0
                .connection
                .request_bytes(
                    "replace folder configuration",
                    reqwest::Method::PUT,
                    url,
                    Some(&body),
                    true,
                )
                .await?;
            let configuration = self.get(id).await.map_err(|error| {
                super::mutation_error("read back replaced folder configuration", true, error)
            })?;
            let requested_fields_match = configuration.id == desired.id
                && configuration.label == desired.label
                && configuration.path == desired.path
                && configuration.paused == desired.paused
                && configuration.extra == desired.extra;
            Ok(crate::FolderUpdate {
                configuration,
                requested_fields_match,
            })
        })
        .await
    }
}
