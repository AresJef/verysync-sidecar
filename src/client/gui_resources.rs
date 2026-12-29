//! Selected native GUI resources, without implementing or evaluating the GUI.
use crate::{Error, NativeGuiMetadata, NativeQrCode, ResponseDiagnostic, Result};

impl crate::admin::AdminClient<'_> {
    /// Explicitly retrieve the native wallpaper resource. The target contacts
    /// Bing; the SDK contacts only the authenticated management endpoint.
    /// This never sets a system wallpaper, saves an image, opens a desktop
    /// application, persists a cache or retries a request.
    /// Pass `None` to omit the validator or `Some(tag)` to reuse a saved ETag.
    ///
    /// An optional nonempty ETag value (at most 1024 bytes, no controls) is sent
    /// exactly as If-None-Match. The fixed target still fetches upstream data
    /// before it can return HTTP 304. Native image bytes and all headers remain
    /// opaque, private and untrusted; media headers do not prove image validity.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn native_wallpaper(
        self,
        if_none_match: Option<&str>,
    ) -> Result<crate::NativeWallpaperResponse> {
        crate::error::at_entry!("AdminClient::native_wallpaper", async move {
            let invalid_header = || Error::InvalidInput {
                reason: "native wallpaper cache tag must be nonempty, bounded and control-free",
                issue: crate::InputIssue::Missing,
                context: crate::error::context!(
                    "AdminClient::native_wallpaper",
                    Validate,
                    Some("if_none_match")
                ),
            };
            let header = if_none_match
                .map(|value| {
                    crate::admin::preferences::check_text(
                        value,
                        1024,
                        crate::error::context!(
                            "AdminClient::native_wallpaper",
                            Validate,
                            Some("if_none_match")
                        ),
                    )?;
                    if value.is_empty() || value.chars().any(char::is_control) {
                        return Err(invalid_header());
                    }
                    let mut header = reqwest::header::HeaderValue::from_str(value)
                        .map_err(|_| invalid_header())?;
                    header.set_sensitive(true);
                    Ok(header)
                })
                .transpose()?;
            self.0.system_status().await?;
            let operation = "read native wallpaper resource";
            let mut outgoing = self
                .0
                .connection
                .http
                .get(
                    self.0
                        .connection
                        .management_url("verysync/wallpaper", &[])?,
                )
                .header("X-API-Key", self.0.connection.key.header());
            if let Some(header) = header {
                outgoing = outgoing.header("If-None-Match", header);
            }
            let response = self
                .0
                .connection
                .receive_response(operation, outgoing, false)
                .await?;
            let invalid = |r: &crate::RawResponse| Error::InvalidResponse {
                operation,
                response: Some(ResponseDiagnostic::new(r.status(), r.body_bytes())),
                issue: crate::ResponseIssue::Decode,
                source: None,
                context: crate::error::context!("AdminClient::native_wallpaper", Receive),
            };
            if response.status() == 304 {
                if !response.body_bytes().is_empty() {
                    return Err(invalid(&response));
                }
                return Ok(crate::NativeWallpaperResponse {
                    status: crate::NativeWallpaperStatus::NotModified,
                    response,
                });
            }
            let response = super::checked_response(operation, response, false)?;
            let media: Vec<_> = response
                .headers()
                .filter(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                .collect();
            let image_media = media.len() == 1
                && std::str::from_utf8(media[0].1)
                    .ok()
                    .and_then(|v| v.split(';').next())
                    .map(str::trim)
                    .is_some_and(|v| {
                        v.len() > 6 && v.get(..6).is_some_and(|p| p.eq_ignore_ascii_case("image/"))
                    });
            if response.status() != 200 || response.body_bytes().is_empty() || !image_media {
                return Err(invalid(&response));
            }
            Ok(crate::NativeWallpaperResponse {
                status: crate::NativeWallpaperStatus::Image,
                response,
            })
        })
        .await
    }

    /// Read the native language preferences for one explicit Accept-Language
    /// header. This is request-header negotiation, not changing the engine or
    /// a browser's selected language. Native order, casing and empty entries
    /// remain intact; no host locale or browser storage is inspected.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn native_preferred_languages(self, accept_language: &str) -> Result<Vec<String>> {
        crate::error::at_entry!("AdminClient::native_preferred_languages", async move {
            let invalid = || Error::InvalidInput {
                reason: "language header must be bounded and free of controls",
                issue: crate::InputIssue::Format,
                context: crate::error::context!(
                    "AdminClient::native_preferred_languages",
                    Validate,
                    Some("accept_language")
                ),
            };
            crate::admin::preferences::check_text(
                accept_language,
                8192,
                crate::error::context!(
                    "AdminClient::native_preferred_languages",
                    Validate,
                    Some("accept_language")
                ),
            )?;
            if accept_language.chars().any(char::is_control) {
                return Err(invalid());
            }
            let header =
                reqwest::header::HeaderValue::from_str(accept_language).map_err(|_| invalid())?;
            let operation = "read native language preferences";
            self.0.system_status().await?;
            let outgoing = self
                .0
                .connection
                .http
                .get(self.0.connection.management_url("rest/svc/lang", &[])?)
                .header("X-API-Key", self.0.connection.key.header())
                .header("Accept-Language", header);
            let r = self
                .0
                .connection
                .request_selected_response(operation, outgoing, false, super::HeaderSelection::None)
                .await?;
            serde_json::from_slice(r.body_bytes()).map_err(|source| Error::InvalidResponse {
                operation,
                response: Some(ResponseDiagnostic::new(r.status(), r.body_bytes())),
                issue: crate::ResponseIssue::Decode,
                source: Some(crate::OpaqueError::new(
                    source,
                    crate::ErrorCategory::Transport,
                )),
                context: crate::error::context!("AdminClient::native_preferred_languages", Receive),
            })
        })
        .await
    }

    /// Read the fixed `var metadata = <JSON>;` resource without executing code.
    /// Unexpected wrappers, schema or identity are errors. The same authenticated
    /// connection, prefix, response bound and deadline apply to this root resource.
    ///
    /// # Errors
    ///
    /// Returns `IdentityMismatch` if the responding device differs from the connected device.
    /// Transport and response decoding errors also propagate.
    pub async fn native_gui_metadata(self) -> Result<NativeGuiMetadata> {
        crate::error::at_entry!("AdminClient::native_gui_metadata", async move {
            let operation = "read native GUI metadata";
            self.0.system_status().await?;
            let (status, bytes) = self
                .0
                .connection
                .request_bytes(
                    operation,
                    reqwest::Method::GET,
                    self.0.connection.management_url("meta.js", &[])?,
                    None,
                    false,
                )
                .await?;
            let invalid = || Error::InvalidResponse {
                operation,
                response: Some(ResponseDiagnostic::new(status, &bytes)),
                issue: crate::ResponseIssue::Decode,
                source: None,
                context: crate::error::context!("AdminClient::native_gui_metadata", Receive),
            };
            let json = std::str::from_utf8(&bytes)
                .ok()
                .and_then(|s| s.trim().strip_prefix("var metadata = "))
                .and_then(|s| s.strip_suffix(';'))
                .ok_or_else(invalid)?;
            let metadata: NativeGuiMetadata = serde_json::from_str(json).map_err(|_| invalid())?;
            if metadata.device_id != self.0.instance.device_id {
                return Err(Error::IdentityMismatch {
                    expected: self.0.instance.device_id.clone(),
                    actual: metadata.device_id,
                    context: crate::error::context!("AdminClient::native_gui_metadata", Verify),
                });
            }
            if metadata.device_id.as_str().split('-').next()
                != Some(metadata.short_device_id.as_str())
            {
                return Err(invalid());
            }
            Ok(metadata)
        })
        .await
    }

    /// Explicitly ask the native program to encode text as a PNG QR code.
    /// The resource is `qr/` with a real trailing slash; text is query-encoded
    /// exactly once. Text over 4096 bytes is refused before I/O; the native QR
    /// capacity can be lower and native rejection is retained. Nothing is saved,
    /// decoded, opened or registered on the caller's behalf.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn native_qr_code(self, text: &str) -> Result<NativeQrCode> {
        crate::error::at_entry!("AdminClient::native_qr_code", async move {
            crate::admin::preferences::check_text(
                text,
                4096,
                crate::error::context!("AdminClient::native_qr_code", Validate, Some("text")),
            )?;
            let operation = "read native QR code";
            self.0.system_status().await?;
            let outgoing = self
                .0
                .connection
                .http
                .get(self.0.connection.management_url("qr/", &[("text", text)])?)
                .header("X-API-Key", self.0.connection.key.header());
            let r = self
                .0
                .connection
                .request_selected_response(
                    operation,
                    outgoing,
                    false,
                    super::HeaderSelection::ContentType,
                )
                .await?;
            let invalid = || Error::InvalidResponse {
                operation,
                response: Some(ResponseDiagnostic::new(r.status(), r.body_bytes())),
                issue: crate::ResponseIssue::Decode,
                source: None,
                context: crate::error::context!("AdminClient::native_qr_code", Receive),
            };
            let media = r
                .headers()
                .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
                .and_then(|(_, value)| std::str::from_utf8(value).ok())
                .and_then(|s| s.split(';').next());
            let b = r.body_bytes();
            if media
                .map(str::trim)
                .is_none_or(|s| !s.eq_ignore_ascii_case("image/png"))
                || b.len() < 33
                || !b.starts_with(b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR")
            {
                return Err(invalid());
            }
            let width = u32::from_be_bytes(b[16..20].try_into().map_err(|_| invalid())?);
            let height = u32::from_be_bytes(b[20..24].try_into().map_err(|_| invalid())?);
            if width == 0 || height == 0 {
                return Err(invalid());
            }
            Ok(NativeQrCode {
                bytes: b.to_vec(),
                width,
                height,
            })
        })
        .await
    }
}
