//! Remote file-manager reads, separate from native controller filesystem I/O.
use super::{verified_download::decode_sha256, Client};
use crate::{
    Error, ResourceChecksum, ResourceFileState, ResourceInfo, ResourcePath, ResourceVolume,
    ResponseDiagnostic, Result,
};
impl Client {
    pub(super) async fn read_resource_metadata(
        &self,
        path: &ResourcePath,
        algorithm: Option<ResourceChecksum>,
    ) -> Result<(ResourceInfo, u16, Vec<u8>)> {
        self.system_status().await?;
        self.fetch_resource_metadata(path, algorithm, None).await
    }

    // The caller authenticates the target before choosing the request budget.
    pub(super) async fn fetch_resource_metadata(
        &self,
        path: &ResourcePath,
        algorithm: Option<ResourceChecksum>,
        budget: Option<std::time::Duration>,
    ) -> Result<(ResourceInfo, u16, Vec<u8>)> {
        let operation = "read resource metadata";
        let mut url = self.resource_url("rest/f/api/resources", path)?;
        if let Some(algorithm) = algorithm {
            url.query_pairs_mut()
                .append_pair("checksum", algorithm.name());
        }
        let mut request = self
            .connection
            .authorized_request(reqwest::Method::GET, url, None);
        if let Some(budget) = budget {
            request = request.timeout(budget);
        }
        let (status, body) = self
            .connection
            .request_prepared(operation, request, false)
            .await?;
        let value = serde_json::from_slice(&body).map_err(|_| Error::InvalidResponse {
            operation,
            response: ResponseDiagnostic::new(status, body.clone()),
        })?;
        Ok((value, status, body))
    }
    pub(super) fn resource_url(&self, route: &str, path: &ResourcePath) -> Result<url::Url> {
        if path.style != self.folder_path_style()? {
            return Err(Error::InvalidPath {
                reason: "resource path syntax differs from the connected target",
            });
        }
        let mut url = self.connection.management_url(route, &[])?;
        // URL path setters discard literal ASCII tabs/newlines during parsing.
        // Serialize each logical component first, retaining C0 filenames and
        // encoding literal '%' exactly once. This constructs a URL path only;
        // native filesystem paths are never assembled here.
        const SEGMENT: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
            .remove(b'-')
            .remove(b'_')
            .remove(b'.')
            .remove(b'~');
        let mut encoded = url.path().trim_end_matches('/').to_owned();
        for component in
            std::iter::once(path.volume.as_str()).chain(path.components.iter().map(String::as_str))
        {
            encoded.push('/');
            encoded.extend(percent_encoding::utf8_percent_encode(component, SEGMENT));
        }
        if path.components.is_empty() {
            encoded.push('/');
        }
        url.set_path(&encoded);
        Ok(url)
    }
}
impl crate::files::FilesClient<'_> {
    /// Fetch the engine's thumbnail for an explicit resource with inline=true.
    /// The response must be nonempty image content within the configured byte
    /// limit. It can populate the engine's own cache; the SDK opens no local
    /// image and makes no promise about a fixed thumbnail size or encoding.
    pub async fn resource_thumbnail(self, path: &ResourcePath) -> Result<crate::ResourcePreview> {
        self.0.system_status().await?;
        let operation = "read resource thumbnail";
        let mut url = self.0.resource_url("rest/f/api/preview/thumb", path)?;
        url.query_pairs_mut().append_pair("inline", "true");
        let request = self
            .0
            .connection
            .http
            .get(url)
            .header("X-API-Key", self.0.connection.key.header());
        let response = self
            .0
            .connection
            .request_prepared_response(operation, request, false)
            .await?;
        let media_type = response
            .headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
            .and_then(|(_, value)| std::str::from_utf8(value).ok())
            .filter(|value| value.to_ascii_lowercase().starts_with("image/"))
            .map(str::to_owned);
        let Some(media_type) = media_type else {
            return Err(Error::InvalidResponse {
                operation,
                response: ResponseDiagnostic::new(response.status, response.body),
            });
        };
        if response.body.is_empty() {
            return Err(Error::InvalidResponse {
                operation,
                response: ResponseDiagnostic::new(response.status, response.body),
            });
        }
        Ok(crate::ResourcePreview {
            media_type,
            bytes: response.body,
        })
    }

    /// Read actual file-manager mounts. An unknown/denied response is an error,
    /// never a successful empty list. This reads no local controller directory.
    pub async fn resource_volumes(self) -> Result<Vec<ResourceVolume>> {
        self.0.system_status().await?;
        self.0
            .connection
            .get_json("read file-manager volumes", "rest/f/api/volumes")
            .await
    }

    /// Read one resource or directory tree page within the management response
    /// byte limit. File responses can contain inline text; responses above that
    /// bound return ResponseTooLarge. Nothing is opened on the controller.
    pub async fn resource_info(self, path: &ResourcePath) -> Result<ResourceInfo> {
        self.0
            .read_resource_metadata(path, None)
            .await
            .map(|(value, _, _)| value)
    }

    /// Ask the engine to hash the actual remote file. A missing/malformed digest
    /// is an error, not a zero/empty digest or evidence that a transfer completed.
    pub async fn resource_checksum(
        self,
        path: &ResourcePath,
        algorithm: ResourceChecksum,
    ) -> Result<String> {
        let (value, status, body) = self.0.read_resource_metadata(path, Some(algorithm)).await?;
        value
            .checksums
            .get(algorithm.name())
            .filter(|s| s.len() == algorithm.hex_len() && s.bytes().all(|b| b.is_ascii_hexdigit()))
            .cloned()
            .ok_or(Error::InvalidResponse {
                operation: "read resource checksum",
                response: ResponseDiagnostic::new(status, body),
            })
    }

    /// Read the selected regular file's length and native full SHA-256 in one
    /// resource snapshot. Only a native 404 counts as absence. Refusals or
    /// malformed digests remain errors. This reads no controller filesystem.
    pub async fn resource_file_state(self, path: &ResourcePath) -> Result<ResourceFileState> {
        let algorithm = ResourceChecksum::Sha256;
        let (metadata, status, body) =
            match self.0.read_resource_metadata(path, Some(algorithm)).await {
                Ok(result) => result,
                Err(Error::Http { response }) if response.status() == 404 => {
                    return Ok(ResourceFileState::Missing);
                }
                Err(error) => return Err(error),
            };
        if !metadata.is_regular_file() {
            return Ok(ResourceFileState::OtherKind);
        }
        let sha256 = metadata
            .checksums
            .get(algorithm.name())
            .and_then(|text| decode_sha256(text))
            .ok_or(Error::InvalidResponse {
                operation: "read the selected file's SHA-256",
                response: ResponseDiagnostic::new(status, body),
            })?;
        Ok(ResourceFileState::Present {
            bytes: metadata.size,
            sha256,
        })
    }
}
