//! Fresh typed observations. Multiple calls are not one atomic snapshot.
use super::Client;
use crate::{
    CompletionSnapshot, DeviceId, DeviceStatistics, Error, FolderErrorPage, FolderId,
    FolderStatistics, FolderStatus, ListPage, NeedPage, Result, SyncFilePage,
};
use std::collections::BTreeMap;
impl Client {
    pub(crate) fn event_version_diagnostic(&self, version: &str) -> crate::VersionDiagnostic {
        self.connection
            .transport
            .version_diagnostic(&self.connection.key.redact(version))
    }

    pub(crate) async fn read_batch_folder_status(
        &self,
    ) -> Result<BTreeMap<FolderId, FolderStatus>> {
        self.connection
            .get_json("read batch folder status", "rest/batch/db/status")
            .await
    }

    pub(crate) async fn folder_completion_snapshot(
        &self,
        folder: &FolderId,
        device: &DeviceId,
    ) -> Result<CompletionSnapshot> {
        self.connection
            .get_json_with_query(
                "read folder peer completion",
                "rest/db/completion",
                &[("folder", folder.as_str()), ("device", device.as_str())],
            )
            .await
    }
}
impl crate::sync::SyncClient<'_> {
    /// Read the independent native per-file download-progress map once.
    /// Fresh identity and configured-folder checks precede a single GET.
    /// No scan, transfer, retry, polling, filesystem read or completion inference
    /// occurs. Native missing progress state and paused folders can return HTTP
    /// 500 even while the folder remains configured; these remain errors.
    /// An empty map means no records in this snapshot, not completed work.
    /// Byte estimates are retained and need not equal the source file length.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn folder_download_progress(
        self,
        folder: &FolderId,
    ) -> Result<crate::FolderDownloadProgress> {
        crate::error::at_entry!("SyncClient::folder_download_progress", async move {
            self.0.system_status().await?;
            self.0.folders().get(folder).await?;
            self.0
                .connection
                .get_json_with_query(
                    "read native folder download progress",
                    "rest/folder/downloadprogress",
                    &[("folder", folder.as_str())],
                )
                .await
        })
        .await
    }

    /// Read one full native index FileInfo observation for a strictly relative
    /// target path. Fresh identity and configured-folder checks precede one GET.
    /// Missing index objects remain native HTTP errors, not zero-file successes.
    /// Native zero local records and advertised availability do not establish
    /// filesystem existence, peer reachability or a completed transfer. No scan,
    /// retry, filesystem I/O or peer contact is performed by this method.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn index_file_info(
        self,
        folder: &FolderId,
        path: &crate::TargetPath,
    ) -> Result<crate::IndexFileInfo> {
        crate::error::at_entry!("SyncClient::index_file_info", async move {
            let file = crate::scans::validate_subpath(path, self.0.folder_path_style()?)?;
            self.0.system_status().await?;
            self.0.folders().get(folder).await?;
            self.0
                .connection
                .get_json_with_query(
                    "read native indexed file metadata",
                    "rest/db/file",
                    &[("folder", folder.as_str()), ("file", file)],
                )
                .await
        })
        .await
    }

    /// Read the independent native debug-file index observation once.
    ///
    /// Reuses the complete native [`crate::IndexFileInfo`] schema, but the
    /// endpoint differs from [`Self::index_file_info`]: an absent file can return
    /// HTTP success with both global/local zero records (empty names and version
    /// vectors). These are not existing empty files or completed downloads.
    /// Identity, configured folder and strict target-relative path checks apply.
    /// No scan, filesystem read, transfer, normalization or retry is implicit.
    ///
    /// ```rust,no_run
    /// # async fn example(client: &verysync_sidecar::Client, folder: &verysync_sidecar::FolderId) -> verysync_sidecar::Result<()> {
    /// let path = verysync_sidecar::TargetPath::remote(verysync_sidecar::PathStyle::Unix, "sample.bin")?;
    /// let native = client.sync().index_file_diagnostics(folder, &path).await?;
    /// // Inspect records explicitly; an empty name is a native zero placeholder.
    /// let _local_name = native.local.name;
    /// # Ok(()) }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn index_file_diagnostics(
        self,
        folder: &FolderId,
        path: &crate::TargetPath,
    ) -> Result<crate::IndexFileInfo> {
        crate::error::at_entry!("SyncClient::index_file_diagnostics", async move {
            let file = crate::scans::validate_subpath(path, self.0.folder_path_style()?)?;
            self.0.system_status().await?;
            self.0.folders().get(folder).await?;
            self.0
                .connection
                .get_json_with_query(
                    "read native index file diagnostics",
                    "rest/debug/file",
                    &[("folder", folder.as_str()), ("file", file)],
                )
                .await
        })
        .await
    }

    /// Read the selected folder's native index tree once. This differs from
    /// selective-mode browsing and file-manager resources. The default returns
    /// root entries at level zero; explicit None depth retains native unlimited
    /// depth subject to response/deadline/JSON bounds. Paths use target syntax.
    /// Fresh identity and folder checks precede the read. No scan, transfer,
    /// retry, cursor traversal, local filesystem access or mutation occurs.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn browse_index(
        self,
        folder: &FolderId,
        options: &crate::IndexBrowseOptions,
    ) -> Result<crate::IndexTree> {
        crate::error::at_entry!("SyncClient::browse_index", async move {
            let style = self.0.folder_path_style()?;
            let prefix = options
                .prefix
                .as_ref()
                .map(|path| crate::scans::validate_subpath(path, style))
                .transpose()?;
            self.0.system_status().await?;
            self.0.folders().get(folder).await?;
            let levels = options.levels.map(|value| value.to_string());
            let mut query = vec![("folder", folder.as_str())];
            if let Some(prefix) = prefix {
                query.push(("prefix", prefix));
            }
            if let Some(levels) = levels.as_deref() {
                query.push(("levels", levels));
            }
            if options.directories_only {
                query.push(("dirsonly", "true"));
            }
            self.0
                .connection
                .get_json_with_query("browse native index", "rest/db/browse", &query)
                .await
        })
        .await
    }

    /// Read one reported folder/peer completion value. Even 100 with unknown
    /// remote state does not certify peer presence or a caller's file batch.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn folder_completion(
        self,
        folder: &FolderId,
        device: &DeviceId,
    ) -> Result<CompletionSnapshot> {
        crate::error::at_entry!("SyncClient::folder_completion", async move {
            self.0.system_status().await?;
            self.0.folders().get(folder).await?;
            self.0.folder_completion_snapshot(folder, device).await
        })
        .await
    }

    /// Read all completion records returned for this exact folder. An omitted
    /// peer is not given a fabricated record or completion percentage.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn folder_completions(
        self,
        folder: &FolderId,
    ) -> Result<BTreeMap<DeviceId, CompletionSnapshot>> {
        crate::error::at_entry!("SyncClient::folder_completions", async move {
            self.0.system_status().await?;
            self.0.folders().get(folder).await?;
            self.0
                .connection
                .get_json_with_query(
                    "read folder completion batch",
                    "rest/batch/db/completion",
                    &[("folder", folder.as_str())],
                )
                .await
        })
        .await
    }

    /// Read the engine's current batch folder-status map, without inventing a
    /// coherent snapshot across subsequent requests or a batch transaction ID.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn batch_folder_status(self) -> Result<BTreeMap<FolderId, FolderStatus>> {
        crate::error::at_entry!("SyncClient::batch_folder_status", async move {
            self.0.system_status().await?;
            self.0.read_batch_folder_status().await
        })
        .await
    }

    /// Read one explicit page of local need. This does not launch a transfer.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn folder_need(self, folder: &FolderId, page: ListPage) -> Result<NeedPage> {
        crate::error::at_entry!("SyncClient::folder_need", async move {
            self.0.system_status().await?;
            self.0.folders().get(folder).await?;
            let number = page.number.to_string();
            let limit = page.per_page.to_string();
            self.0
                .connection
                .get_json_with_query(
                    "read folder need",
                    "rest/db/need",
                    &[
                        ("folder", folder.as_str()),
                        ("page", &number),
                        ("perpage", &limit),
                    ],
                )
                .await
        })
        .await
    }

    /// Read one actual remote-need page. Index knowledge and live peer presence
    /// are distinct; this call does not start discovery or send files.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn remote_need(
        self,
        folder: &FolderId,
        device: &DeviceId,
        page: ListPage,
    ) -> Result<SyncFilePage> {
        crate::error::at_entry!("SyncClient::remote_need", async move {
            self.0.system_status().await?;
            self.0.folders().get(folder).await?;
            let number = page.number.to_string();
            let limit = page.per_page.to_string();
            self.0
                .connection
                .get_json_with_query(
                    "read remote need",
                    "rest/db/remoteneed",
                    &[
                        ("folder", folder.as_str()),
                        ("device", device.as_str()),
                        ("page", &number),
                        ("perpage", &limit),
                    ],
                )
                .await
        })
        .await
    }

    /// Read one actual local-change page. No scan or filesystem mutation occurs.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn local_changes(self, folder: &FolderId, page: ListPage) -> Result<SyncFilePage> {
        crate::error::at_entry!("SyncClient::local_changes", async move {
            self.0.system_status().await?;
            self.0.folders().get(folder).await?;
            let number = page.number.to_string();
            let limit = page.per_page.to_string();
            self.0
                .connection
                .get_json_with_query(
                    "read local changes",
                    "rest/db/localchanged",
                    &[
                        ("folder", folder.as_str()),
                        ("page", &number),
                        ("perpage", &limit),
                    ],
                )
                .await
        })
        .await
    }

    /// Read a folder error page, retaining null rather than inventing an empty
    /// list. The exact folder in the response is checked against the request.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn folder_errors(self, folder: &FolderId, page: ListPage) -> Result<FolderErrorPage> {
        crate::error::at_entry!("SyncClient::folder_errors", async move {
            self.0.system_status().await?;
            self.0.folders().get(folder).await?;
            let number = page.number.to_string();
            let limit = page.per_page.to_string();
            let actual: FolderErrorPage = self
                .0
                .connection
                .get_json_with_query(
                    "read folder errors",
                    "rest/folder/errors",
                    &[
                        ("folder", folder.as_str()),
                        ("page", &number),
                        ("perpage", &limit),
                    ],
                )
                .await?;
            if actual.folder != *folder {
                return Err(Error::FolderIdentityMismatch {
                    expected: folder.clone(),
                    actual: actual.folder,
                    context: crate::error::context!("SyncClient::folder_errors", Verify),
                });
            }
            Ok(actual)
        })
        .await
    }

    /// Read actual per-device statistics without probing those peers.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn device_statistics(self) -> Result<BTreeMap<DeviceId, DeviceStatistics>> {
        crate::error::at_entry!("SyncClient::device_statistics", async move {
            self.0.system_status().await?;
            self.0
                .connection
                .get_json("read device statistics", "rest/stats/device")
                .await
        })
        .await
    }

    /// Read actual folder statistics without starting scans or transfers.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn folder_statistics(self) -> Result<BTreeMap<FolderId, FolderStatistics>> {
        crate::error::at_entry!("SyncClient::folder_statistics", async move {
            self.0.system_status().await?;
            self.0
                .connection
                .get_json("read folder statistics", "rest/stats/folder")
                .await
        })
        .await
    }
}

impl Client {
    pub(crate) async fn local_event_body(&self, after: u64, wait: u8) -> Result<(u16, Vec<u8>)> {
        // Preserve the authenticated read inside the subscription's generation checks.
        self.system_status().await?;
        let url = self.local_sync_url(
            &["events"],
            &[("after", &after.to_string()), ("wait", &wait.to_string())],
        )?;
        self.connection
            .request_bytes(
                "read native Local Sync events",
                reqwest::Method::GET,
                url,
                None,
                false,
            )
            .await
    }
}
