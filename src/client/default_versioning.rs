//! Default versioner selections, reusing native policies and archive paths.
use super::Client;
use crate::{
    Error, FolderVersioningConfiguration, FolderVersioningPolicy, FolderVersioningUpdate, Result,
    VersionArchiveLocation,
};

impl Client {
    async fn read_default_versioning(&self) -> Result<FolderVersioningConfiguration> {
        self.admin()
            .folder_defaults()
            .await?
            .versioning_configuration()
    }
    async fn write_default_versioning(
        &self,
        expected: FolderVersioningConfiguration,
    ) -> Result<FolderVersioningUpdate> {
        expected.validate_for_target(self.folder_path_style()?)?;
        let url = self
            .connection
            .management_url("rest/config/defaults/folder", &[])?;
        self.connection
            .request_bytes(
                "update default versioning",
                reqwest::Method::PATCH,
                url,
                Some(&serde_json::json!({"versioning":expected})),
                true,
            )
            .await?;
        let configuration = self.read_default_versioning().await.map_err(|source| {
            Error::MutationOutcomeUnknown {
                operation: "read back default versioning",
                source: Box::new(source),
                context: crate::error::context!("FoldersClient::default_versioning", Dispatch),
            }
        })?;
        Ok(FolderVersioningUpdate {
            requested_fields_match: configuration == expected,
            configuration,
        })
    }
}
impl crate::folders::FoldersClient<'_> {
    /// Read the version policy and archive location in the folder creation template.
    /// Existing folders and archived bytes are not changed.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn default_versioning(self) -> Result<FolderVersioningConfiguration> {
        crate::error::at_entry!("FoldersClient::default_versioning", async move {
            self.0.system_status().await?;
            self.0.read_default_versioning().await
        })
        .await
    }

    /// Select a future-folder version policy, retaining archive location and
    /// unknown/inactive parameters. Existing folders remain independent. No
    /// cleanup, command, migration, restart, rollback or retry is run by the SDK.
    /// An external policy can execute its explicit command on future native archives.
    ///
    /// Check `requested_fields_match` against the returned template.
    ///
    /// # Errors
    ///
    /// Validation and access failures can return directly. A failed readback
    /// after PATCH returns [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown).
    /// Read `default_versioning` before deciding whether another change is needed.
    pub async fn set_default_versioning(
        self,
        policy: FolderVersioningPolicy,
    ) -> Result<FolderVersioningUpdate> {
        crate::error::at_entry!("FoldersClient::set_default_versioning", async move {
            policy.validate().map_err(|error| {
                crate::core::validation_at(
                    error,
                    crate::error::context!(
                        "FoldersClient::set_default_versioning",
                        Validate,
                        Some("policy")
                    ),
                )
            })?;
            let _guard = self.0.connection.mutation_lock.lock().await;
            self.0.system_status().await?;
            let mut expected = self.0.read_default_versioning().await?;
            policy.apply(&mut expected)?;
            self.0.write_default_versioning(expected).await
        })
        .await
    }

    /// Select a target archive location inherited by future folders. Existing
    /// archives are not moved or deleted. The SDK does not open target paths.
    ///
    /// Check `requested_fields_match` against the returned template.
    ///
    /// # Errors
    ///
    /// Validation and access failures can return directly. A failed readback
    /// after PATCH returns [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown).
    /// Read `default_versioning` before deciding whether another change is needed.
    pub async fn set_default_archive_location(
        self,
        location: &VersionArchiveLocation,
    ) -> Result<FolderVersioningUpdate> {
        crate::error::at_entry!("FoldersClient::set_default_archive_location", async move {
            let path = location
                .protocol(self.0.folder_path_style()?)
                .map_err(|error| {
                    crate::core::validation_at(
                        error,
                        crate::error::context!(
                            "FoldersClient::set_default_archive_location",
                            Validate,
                            Some("location")
                        ),
                    )
                })?;
            let _guard = self.0.connection.mutation_lock.lock().await;
            self.0.system_status().await?;
            let mut expected = self.0.read_default_versioning().await?;
            expected.filesystem_path = path.to_owned();
            expected.filesystem_type = location.filesystem_type().to_owned();
            self.0.write_default_versioning(expected).await
        })
        .await
    }
}
