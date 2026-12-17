//! Explicit target-side paths and native temporary-file maintenance.
use super::mutation_error;
use crate::{
    Error, FolderId, FolderTemporaryCleanup, NativeSystemPaths, ResponseDiagnostic, Result,
    TargetPath,
};
use std::collections::BTreeMap;

impl crate::admin::AdminClient<'_> {
    /// Explicitly ask the target to open a registered folder or its trash
    /// location using the target's desktop opener. Nothing opens on the
    /// controller. The SDK neither builds target filesystem paths nor launches
    /// a controller application.
    ///
    /// The fixed core returns an empty HTTP 200 even if opener startup fails
    /// or its locality check ignores the request. This is an acknowledgement,
    /// never proof of an opened window. No retry, fallback or error repair is
    /// implicit. Identity and configured-folder checks precede the state-changing
    /// GET under the mutation lock; failed receipts retain unknown outcomes.
    pub async fn request_native_folder_open(
        self,
        folder: &FolderId,
        location: crate::NativeFolderOpenLocation,
    ) -> Result<crate::NativeFolderOpenReceipt> {
        let operation = "request native target folder open";
        let _guard = self.0.connection.mutation_lock.lock().await;
        self.0.system_status().await?;
        self.0.folders().get(folder).await?;
        let category = match location {
            crate::NativeFolderOpenLocation::Folder => "normal",
            crate::NativeFolderOpenLocation::Trash => "trash",
        };
        let (status, bytes) = self
            .0
            .connection
            .request_bytes(
                operation,
                reqwest::Method::GET,
                self.0.connection.management_url(
                    "rest/svc/folder/openFolder",
                    &[("folder", folder.as_str()), ("category", category)],
                )?,
                None,
                true,
            )
            .await?;
        if status != 200 || !bytes.is_empty() {
            return Err(mutation_error(
                operation,
                true,
                Error::InvalidResponse {
                    operation,
                    response: ResponseDiagnostic::new(status, bytes),
                },
            ));
        }
        Ok(crate::NativeFolderOpenReceipt {
            folder: folder.clone(),
            location,
        })
    }

    /// Read the target program's actual configuration/data locations. Known
    /// filesystem locations use target path syntax without controller I/O.
    /// Other native values retain special markers and filename templates.
    pub async fn native_system_paths(self) -> Result<NativeSystemPaths> {
        let operation = "read native system paths";
        self.0.system_status().await?;
        let style = self.0.folder_path_style()?;
        let (status, bytes) = self
            .0
            .connection
            .request_bytes(
                operation,
                reqwest::Method::GET,
                self.0.connection.management_url("rest/system/paths", &[])?,
                None,
                false,
            )
            .await?;
        let invalid = || Error::InvalidResponse {
            operation,
            response: ResponseDiagnostic::new(status, bytes.clone()),
        };
        let mut values: BTreeMap<String, String> =
            serde_json::from_slice(&bytes).map_err(|_| invalid())?;
        let mut location = |name| {
            let value = values.remove(name).ok_or_else(invalid)?;
            if value == "-" || value.contains("%{") {
                return Err(invalid());
            }
            TargetPath::remote(style, value).map_err(|_| invalid())
        };
        Ok(NativeSystemPaths {
            configuration_directory: location("baseDir-config")?,
            data_directory: location("baseDir-data")?,
            user_home_directory: location("baseDir-userHome")?,
            configuration_file: location("config")?,
            database_directory: location("database")?,
            extra: values,
        })
    }

    /// Explicitly ask the native folder runner to remove its temporary/session
    /// files. The fixed core targets `.verysync/*.tmp` and `.verysync/*.sess`;
    /// matching directories and their contents can be removed recursively.
    /// Other directories and controller paths are outside this request's scope.
    ///
    /// This state-changing GET is serialized and never retried. A configured
    /// folder must exist, but that read is not an atomic guard against other
    /// controllers. A native empty-error receipt is only an acknowledgement:
    /// native per-file failures can be logged without reaching this response.
    /// Verify required file effects independently. Cancellation/uncertain
    /// responses remain unknown outcomes, with no implicit rollback or rescan.
    pub async fn request_folder_temporary_cleanup(
        self,
        folder: &FolderId,
    ) -> Result<FolderTemporaryCleanup> {
        #[derive(serde::Deserialize)]
        struct Receipt {
            error: String,
            #[serde(flatten)]
            extra: BTreeMap<String, serde_json::Value>,
        }
        let operation = "request native folder temporary cleanup";
        let _guard = self.0.connection.mutation_lock.lock().await;
        self.0.system_status().await?;
        self.0.folders().get(folder).await?;
        let (status, bytes) = self
            .0
            .connection
            .request_bytes(
                operation,
                reqwest::Method::GET,
                self.0.connection.management_url(
                    "rest/svc/folder/cleantempfiles",
                    &[("folder", folder.as_str())],
                )?,
                None,
                true,
            )
            .await?;
        let receipt: Receipt = serde_json::from_slice(&bytes).map_err(|_| {
            mutation_error(
                operation,
                true,
                Error::InvalidResponse {
                    operation,
                    response: ResponseDiagnostic::new(status, bytes.clone()),
                },
            )
        })?;
        if !receipt.error.is_empty() {
            return Err(mutation_error(
                operation,
                true,
                Error::Api {
                    operation,
                    response: ResponseDiagnostic::new(status, bytes),
                },
            ));
        }
        Ok(FolderTemporaryCleanup {
            folder: folder.clone(),
            extra: receipt.extra,
        })
    }
}
