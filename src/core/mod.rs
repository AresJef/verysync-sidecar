pub(crate) mod auth;
pub mod capabilities;
pub(crate) mod control_observation;
pub(crate) mod control_operation;
pub(crate) mod endpoint;
pub(crate) mod engine_source;
pub(crate) mod management_transport;
pub(crate) mod operation_diagnostics;
pub(crate) mod operation_options;
pub(crate) mod operation_summary;
pub(crate) mod operations;
pub(crate) mod path;
pub mod raw;
pub(crate) mod status;

pub use endpoint::NonZeroPort;
pub use operation_options::{ByteLimit, NonZeroTimeout, ResponseLimit};
pub use path::{LocalAbsolutePath, RelativeSubpath};
pub use status::{ListPage, PageSize};

// Keep the root types usable by asynchronous callers across threads.
const _: () = {
    const fn owned<T: Send + Sync + 'static>() {}
    const fn scalar<T: Copy + Send + Sync>() {}
    owned::<LocalAbsolutePath>();
    owned::<RelativeSubpath>();
    scalar::<NonZeroPort>();
    scalar::<NonZeroTimeout>();
    scalar::<ByteLimit>();
    scalar::<ResponseLimit>();
    scalar::<PageSize>();
    scalar::<ListPage>();
};

use crate::internal::validate::ValidationFailure;
use crate::{Error, ErrorContext, InputIssue, LimitResource};

fn out_of_range(failure: ValidationFailure, context: ErrorContext) -> Error {
    Error::InvalidInput {
        reason: failure.detail,
        issue: InputIssue::OutOfRange,
        context,
    }
}

pub(crate) fn bounded_input(
    failure: ValidationFailure,
    resource: LimitResource,
    issue: InputIssue,
    context: ErrorContext,
) -> Error {
    match failure.limit {
        Some(limit) => Error::LimitExceeded {
            resource,
            limit: limit as usize,
            context,
        },
        None => Error::InvalidInput {
            reason: failure.detail,
            issue,
            context,
        },
    }
}

pub(crate) fn validated_url(
    value: &str,
    schemes: &[&str],
    context: ErrorContext,
) -> crate::Result<url::Url> {
    use crate::internal::{limits, validate};
    let url = match validate::authority(value, schemes) {
        Ok(url) => url,
        Err(failure) => {
            // The shared authority validator rejects both malformed and out-of-range ports.
            // Only classify an explicit decimal port after the input size check.
            let issue = if failure.limit.is_none() && decimal_port_out_of_range(value, schemes) {
                InputIssue::OutOfRange
            } else {
                InputIssue::Format
            };
            return Err(bounded_input(
                failure,
                LimitResource::UrlBytes,
                issue,
                context,
            ));
        }
    };
    validate::bounded(
        url.as_str().len(),
        limits::MAX_URL_BYTES,
        "encoded URL exceeds the byte limit",
    )
    .map_err(|failure| {
        bounded_input(
            failure,
            LimitResource::UrlBytes,
            InputIssue::Format,
            context,
        )
    })?;
    Ok(url)
}

fn decimal_port_out_of_range(value: &str, schemes: &[&str]) -> bool {
    let Some((_, rest)) = value.split_once("://") else {
        return false;
    };
    let Some(authority) = rest.split(['/', '?', '#']).next() else {
        return false;
    };
    let Some((host, port)) = authority.rsplit_once(':') else {
        return false;
    };
    !host.is_empty()
        && !host.contains('@')
        && (!host.contains(':') || host.ends_with(']'))
        && !port.is_empty()
        && port.bytes().all(|byte| byte.is_ascii_digit())
        && port.parse::<std::num::NonZeroU16>().is_err()
        && {
            let start = value.len() - rest.len() + host.len() + 1;
            let mut checked = value.to_owned();
            checked.replace_range(start..start + port.len(), "1");
            crate::internal::validate::authority(&checked, schemes).is_ok()
        }
}

/// Attribute nested, synchronous validation to the public argument being checked.
pub(crate) fn validation_at(mut error: Error, location: ErrorContext) -> Error {
    let field = error.location().field();
    let index = error.location().index();
    let location = if field.is_some() || index.is_some() {
        location.detail(field, index)
    } else {
        location
    };
    match &mut error {
        Error::InvalidInput { context, .. }
        | Error::LimitExceeded { context, .. }
        | Error::EncodingFailed { context, .. }
        | Error::InvalidArtifact { context, .. }
        | Error::SafetyRejected { context, .. } => *context = location,
        _ => {}
    }
    error
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::folders::{FolderConfig, FolderReplacement};
    use crate::sync::{
        NativeTimeoutOverride, SftpPrivateKey, StorageBackend, StorageProtocol, StorageRemoteUri,
        StorageTarget,
    };
    use crate::{FolderId, Result, TargetPath};

    use crate::{
        files::StagingQuota, folders::LegacyDotFolderId, managed::InventoryLimit,
        releases::DownloadSourceUrl,
    };
    use std::time::Duration;

    fn check_input(error: Error, entry: &str, parameter: &str, expected: InputIssue) {
        assert_eq!(error.location().entry(), entry);
        assert_eq!(error.location().parameter(), Some(parameter));
        assert_eq!(error.stage(), crate::ErrorStage::Validate);
        assert!(matches!(error, Error::InvalidInput { issue, .. } if issue == expected));
    }

    #[test]
    fn root_values_report_the_public_argument() {
        use InputIssue::{Forbidden, Format, Missing, OutOfRange, Overflow};
        check_input(
            LocalAbsolutePath::parse("relative").unwrap_err(),
            "LocalAbsolutePath::parse",
            "value",
            Format,
        );
        check_input(
            "".parse::<RelativeSubpath>().unwrap_err(),
            "RelativeSubpath::parse",
            "value",
            Missing,
        );
        check_input(
            RelativeSubpath::parse("a\0b").unwrap_err(),
            "RelativeSubpath::parse",
            "value",
            Forbidden,
        );
        check_input(
            NonZeroPort::new(0).unwrap_err(),
            "NonZeroPort::new",
            "port",
            OutOfRange,
        );
        check_input(
            NonZeroTimeout::new(Duration::ZERO).unwrap_err(),
            "NonZeroTimeout::new",
            "duration",
            OutOfRange,
        );
        check_input(
            ByteLimit::new(0).unwrap_err(),
            "ByteLimit::new",
            "bytes",
            OutOfRange,
        );
        check_input(
            ResponseLimit::new(0).unwrap_err(),
            "ResponseLimit::new",
            "bytes",
            OutOfRange,
        );
        check_input(
            PageSize::new(0).unwrap_err(),
            "PageSize::new",
            "size",
            OutOfRange,
        );
        check_input(
            crate::sync::ListPage::new(1, 1001).unwrap_err(),
            "ListPage::new",
            "per_page",
            OutOfRange,
        );
        check_input(
            ListPage::new(0, 1).unwrap_err(),
            "ListPage::new",
            "number",
            OutOfRange,
        );
        check_input(
            ListPage::new(u32::MAX, 1).unwrap_err(),
            "ListPage::new",
            "number",
            Overflow,
        );
    }

    #[test]
    fn size_failures_retain_the_resource_and_ceiling() {
        use crate::internal::limits::{MAX_RESPONSE_LIMIT_BYTES, MAX_TARGET_PATH_BYTES};
        let oversized = "x".repeat(MAX_TARGET_PATH_BYTES + 1);
        for (error, entry, resource, ceiling) in [
            (
                LocalAbsolutePath::parse(&oversized).unwrap_err(),
                "LocalAbsolutePath::parse",
                LimitResource::PathBytes,
                MAX_TARGET_PATH_BYTES,
            ),
            (
                RelativeSubpath::parse(&oversized).unwrap_err(),
                "RelativeSubpath::parse",
                LimitResource::PathBytes,
                MAX_TARGET_PATH_BYTES,
            ),
            (
                ResponseLimit::new(usize::MAX).unwrap_err(),
                "ResponseLimit::new",
                LimitResource::ResponseBodyBytes,
                MAX_RESPONSE_LIMIT_BYTES,
            ),
        ] {
            assert_eq!(error.location().entry(), entry);
            assert!(
                matches!(error, Error::LimitExceeded { resource: actual, limit, .. } if actual == resource && limit == ceiling)
            );
        }
    }

    #[test]
    fn bridge_validation_identifies_the_caller() {
        check_input(
            StorageRemoteUri::parse(StorageProtocol::Ftp, "ftp://host:0").unwrap_err(),
            "StorageRemoteUri::parse",
            "value",
            InputIssue::OutOfRange,
        );
        check_input(
            DownloadSourceUrl::parse("http://example.invalid").unwrap_err(),
            "DownloadSourceUrl::parse",
            "value",
            InputIssue::Forbidden,
        );
        check_input(
            LegacyDotFolderId::parse("ordinary").unwrap_err(),
            "LegacyDotFolderId::parse",
            "value",
            InputIssue::Format,
        );
        check_input(
            StagingQuota::new(None, Some(0)).unwrap_err(),
            "StagingQuota::new",
            "max_entries",
            InputIssue::OutOfRange,
        );
        check_input(
            InventoryLimit::new(0).unwrap_err(),
            "InventoryLimit::new",
            "limit",
            InputIssue::OutOfRange,
        );
        #[cfg(feature = "download")]
        {
            use crate::managed::{CachePruneOptions, CacheQuota};
            check_input(
                CacheQuota::new(Some(0), None).unwrap_err(),
                "CacheQuota::new",
                "max_total_bytes",
                InputIssue::OutOfRange,
            );
            check_input(
                CachePruneOptions::new(false, InventoryLimit::default(), vec![]).unwrap_err(),
                "CachePruneOptions::new",
                "exclusive_use_confirmed",
                InputIssue::Forbidden,
            );
        }
    }
    fn check_limit(
        error: Error,
        entry: &str,
        parameter: &str,
        resource: LimitResource,
        ceiling: usize,
    ) {
        assert_eq!(error.category(), crate::ErrorCategory::Limit);
        assert_eq!(error.stage(), crate::ErrorStage::Validate);
        assert_eq!(error.location().entry(), entry);
        assert_eq!(error.location().parameter(), Some(parameter));
        assert!(
            matches!(error, Error::LimitExceeded { resource: actual, limit, .. }
            if actual == resource && limit == ceiling)
        );
    }

    fn check_bytes<T: std::fmt::Debug>(
        entry: &str,
        parameter: &str,
        resource: LimitResource,
        ceiling: usize,
        invalid: &str,
        issue: InputIssue,
        build: impl Fn(&str) -> Result<T>,
    ) -> Result<()> {
        build(&"x".repeat(ceiling))?;
        check_limit(
            build(&"x".repeat(ceiling + 1)).unwrap_err(),
            entry,
            parameter,
            resource,
            ceiling,
        );
        check_input(build(invalid).unwrap_err(), entry, parameter, issue);
        Ok(())
    }

    fn replacement(id: &str, path: &str, label: &str) -> Result<FolderReplacement> {
        FolderReplacement::from_snapshot(&FolderConfig {
            id: FolderId::parse(id)?,
            path: TargetPath::stored_path(path),
            label: label.to_owned(),
            paused: false,
            extra: Default::default(),
        })
    }

    #[test]
    fn replacement_path_bound() -> Result<()> {
        check_bytes(
            "FolderReplacement::from_snapshot",
            "snapshot",
            LimitResource::PathBytes,
            32768,
            "a\0b",
            InputIssue::Forbidden,
            |path| replacement("id", path, ""),
        )
    }

    #[test]
    fn replacement_identifier_bound() -> Result<()> {
        check_bytes(
            "FolderReplacement::from_snapshot",
            "snapshot",
            LimitResource::IdentifierBytes,
            256,
            ".",
            InputIssue::Format,
            |id| replacement(id, "/data", ""),
        )
    }

    #[test]
    fn replacement_label_bound() -> Result<()> {
        check_bytes(
            "FolderReplacement::from_snapshot",
            "snapshot",
            LimitResource::InputBytes,
            1024,
            "a\0b",
            InputIssue::Format,
            |label| replacement("id", "/data", label),
        )
    }

    fn target(backend: StorageBackend) -> Result<StorageTarget> {
        StorageTarget::new(backend, 1, NativeTimeoutOverride::NativeDefault)
    }

    fn sftp(key: Option<SftpPrivateKey>, channels: Option<u16>) -> Result<StorageBackend> {
        Ok(StorageBackend::Sftp {
            uri: StorageRemoteUri::parse(StorageProtocol::Sftp, "sftp://host/data")?,
            key,
            channels,
            compression: None,
            insecure_tls: None,
        })
    }

    #[test]
    fn basic_path_bound() -> Result<()> {
        check_bytes(
            "StorageTarget::new",
            "backend",
            LimitResource::PathBytes,
            32768,
            "a\0b",
            InputIssue::Forbidden,
            |path| target(StorageBackend::Basic(TargetPath::stored_path(path))),
        )
    }

    #[test]
    fn sftp_key_path_bound() -> Result<()> {
        check_bytes(
            "StorageTarget::new",
            "backend",
            LimitResource::PathBytes,
            32768,
            "a\0b",
            InputIssue::Forbidden,
            |path| {
                target(sftp(
                    Some(SftpPrivateKey::File(TargetPath::stored_path(path))),
                    None,
                )?)
            },
        )
    }

    #[test]
    fn inline_pem_bound() -> Result<()> {
        let build = |pem: &str| target(sftp(Some(SftpPrivateKey::InlinePem(pem.into())), None)?);
        check_bytes(
            "StorageTarget::new",
            "backend",
            LimitResource::CredentialBytes,
            65536,
            "a\0b",
            InputIssue::Format,
            build,
        )?;
        check_limit(
            build(&"\n".repeat(32769)).unwrap_err(),
            "StorageTarget::new",
            "backend",
            LimitResource::CredentialBytes,
            65536,
        );
        Ok(())
    }

    #[test]
    fn storage_username_bound() -> Result<()> {
        let remote = target(sftp(None, None)?)?;
        check_bytes(
            "StorageTarget::credentials",
            "user",
            LimitResource::CredentialBytes,
            4096,
            "a\0b",
            InputIssue::Format,
            |user| remote.clone().credentials(user, "password"),
        )
    }

    #[test]
    fn storage_password_bound() -> Result<()> {
        let remote = target(sftp(None, None)?)?;
        check_bytes(
            "StorageTarget::credentials",
            "password",
            LimitResource::CredentialBytes,
            65536,
            "a\0b",
            InputIssue::Format,
            |password| remote.clone().credentials("user", password),
        )
    }

    #[test]
    fn smb_domain_bound() -> Result<()> {
        check_bytes(
            "StorageTarget::new",
            "backend",
            LimitResource::InputBytes,
            4096,
            "a\0b",
            InputIssue::Format,
            |domain| {
                target(StorageBackend::Smb {
                    uri: StorageRemoteUri::parse(StorageProtocol::Smb, "smb://host/data")?,
                    domain: Some(domain.into()),
                    guest: None,
                })
            },
        )
    }

    #[test]
    fn sftp_channel_range() -> Result<()> {
        for count in [1, 256] {
            target(sftp(None, Some(count))?)?;
        }
        for count in [0, 257] {
            check_input(
                target(sftp(None, Some(count))?).unwrap_err(),
                "StorageTarget::new",
                "backend",
                InputIssue::OutOfRange,
            );
        }
        Ok(())
    }

    #[test]
    fn storage_transfer_range_and_redaction() -> Result<()> {
        let key = SftpPrivateKey::InlinePem("private".into());
        assert_eq!(format!("{key:?}"), "SftpPrivateKey([REDACTED])");
        let backend = sftp(Some(key), None)?;
        assert_eq!(format!("{backend:?}"), "StorageBackend([REDACTED])");
        if let StorageBackend::Sftp { uri, .. } = &backend {
            assert_eq!(format!("{uri:?}"), "StorageRemoteUri([REDACTED])");
        }
        for count in [0, 33] {
            let error =
                StorageTarget::new(backend.clone(), count, NativeTimeoutOverride::NativeDefault)
                    .unwrap_err();
            check_input(
                error,
                "StorageTarget::new",
                "transfers",
                InputIssue::OutOfRange,
            );
        }
        let remote = target(backend)?.credentials("user", "password")?;
        assert_eq!(format!("{remote:?}"), "StorageTarget([REDACTED])");
        Ok(())
    }

    #[test]
    fn url_bytes_and_destination_ports() -> Result<()> {
        let parse = |value: &str| StorageRemoteUri::parse(StorageProtocol::WebDav, value);
        let prefix = "https://host/";
        let exact = format!("{prefix}{}", "x".repeat(4096 - prefix.len()));
        parse(&exact)?;
        DownloadSourceUrl::parse(&exact)?;
        for value in [
            format!("{exact}x"),
            format!("{prefix}{}", "\u{754c}".repeat(500)),
        ] {
            check_limit(
                parse(&value).unwrap_err(),
                "StorageRemoteUri::parse",
                "value",
                LimitResource::UrlBytes,
                4096,
            );
            check_limit(
                DownloadSourceUrl::parse(&value).unwrap_err(),
                "DownloadSourceUrl::parse",
                "value",
                LimitResource::UrlBytes,
                4096,
            );
        }
        for (port, issue) in [
            ("0", InputIssue::OutOfRange),
            ("65536", InputIssue::OutOfRange),
            ("abc", InputIssue::Format),
        ] {
            let value = format!("https://[::1]:{port}/");
            check_input(
                parse(&value).unwrap_err(),
                "StorageRemoteUri::parse",
                "value",
                issue,
            );
            check_input(
                DownloadSourceUrl::parse(&value).unwrap_err(),
                "DownloadSourceUrl::parse",
                "value",
                issue,
            );
        }
        Ok(())
    }

    #[test]
    fn nested_folder_bounds() -> Result<()> {
        let mut folder = FolderConfig {
            id: FolderId::parse("id")?,
            path: TargetPath::remote(crate::PathStyle::Unix, "/data")?,
            label: String::new(),
            paused: false,
            extra: Default::default(),
        };
        for (key, value, resource, limit) in [
            (
                "tags",
                serde_json::json!(vec!["x"; 65]),
                LimitResource::InputItems,
                64,
            ),
            (
                "tags",
                serde_json::json!(["x".repeat(1025)]),
                LimitResource::InputBytes,
                1024,
            ),
            (
                "xattrFilter",
                serde_json::json!({"entries": vec![serde_json::json!({"match":"x","permit":true}); 65],
                "maxSingleEntrySize":0,"maxTotalSize":0}),
                LimitResource::InputItems,
                64,
            ),
            (
                "versioning",
                serde_json::json!({"type":"","fsType":"basic","fsPath":"x".repeat(32769),
                "params":{},"cleanupIntervalS":0}),
                LimitResource::PathBytes,
                32768,
            ),
        ] {
            folder.extra.clear();
            folder.extra.insert(key.into(), value);
            check_limit(
                FolderReplacement::from_snapshot(&folder).unwrap_err(),
                "FolderReplacement::from_snapshot",
                "snapshot",
                resource,
                limit,
            );
        }
        folder.extra.clear();
        let patch = crate::FolderAdvancedPatch::default().tags(vec!["x".to_owned(); 65]);
        let error = FolderReplacement::from_snapshot(&folder)?
            .advanced(patch)
            .for_target(&folder, folder.path.style())
            .unwrap_err();
        assert_eq!(error.location().entry(), "FolderReplacement::for_target");
        assert!(matches!(
            error,
            Error::LimitExceeded {
                resource: LimitResource::InputItems,
                limit: 64,
                ..
            }
        ));
        check_limit(
            LegacyDotFolderId::parse(&"x".repeat(257)).unwrap_err(),
            "LegacyDotFolderId::parse",
            "value",
            LimitResource::IdentifierBytes,
            256,
        );
        folder.extra.insert("copiers".into(), u32::MAX.into());
        check_input(
            FolderReplacement::from_snapshot(&folder).unwrap_err(),
            "FolderReplacement::from_snapshot",
            "snapshot",
            InputIssue::OutOfRange,
        );
        Ok(())
    }

    #[test]
    fn snapshot_storage_bounds() -> Result<()> {
        use crate::sync::StorageEndpoint;
        let snapshot = |key: &str, value: serde_json::Value| {
            let endpoint: StorageEndpoint = serde_json::from_value(serde_json::json!({
                "fsType":"sftp", "uri":"sftp://host/data", "transfers":1, (key):value
            }))
            .expect("synthetic storage snapshot");
            StorageTarget::from_snapshot(&endpoint, crate::PathStyle::Unix).unwrap_err()
        };
        for (key, limit) in [("user", 4096), ("password", 65536), ("privateKey", 65536)] {
            check_limit(
                snapshot(key, "x".repeat(limit + 1).into()),
                "StorageTarget::from_snapshot",
                "snapshot",
                LimitResource::CredentialBytes,
                limit,
            );
        }
        for (key, value) in [
            ("sftpChannels", 257),
            ("connectTimeoutSec", 65536),
            ("transfers", 33),
        ] {
            check_input(
                snapshot(key, value.into()),
                "StorageTarget::from_snapshot",
                "snapshot",
                InputIssue::OutOfRange,
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod integration_bounds {
    use super::raw::{RawMethod, RawRequest, RequestEffect};
    use crate::{
        ApiKey, Error, InputIssue, LimitResource, ManagementEndpoint, PathStyle, Result, TargetPath,
    };

    #[test]
    fn endpoint_spelling_and_validation_precedence() -> Result<()> {
        for address in [
            "http://127.0.0.1:8384",
            "https://host/proxy",
            "https://host/proxy/",
        ] {
            assert_eq!(
                ManagementEndpoint::http(address)?.http_address(),
                Some(address)
            );
        }
        for (url, expected) in [
            ("http://bad host:0", InputIssue::Format),
            ("http://host:0?query", InputIssue::Format),
            ("http://host:0", InputIssue::OutOfRange),
        ] {
            let error = ManagementEndpoint::http(url).unwrap_err();
            assert_eq!(error.location().parameter(), Some("value"));
            assert!(matches!(error,Error::InvalidInput {issue,..} if issue==expected));
        }
        assert!(matches!(
            ManagementEndpoint::http(&"a".repeat(4097)),
            Err(Error::LimitExceeded {
                resource: LimitResource::UrlBytes,
                limit: 4096,
                ..
            })
        ));
        ApiKey::new(&"a".repeat(4096))?;
        assert!(matches!(
            ApiKey::new(&"a".repeat(4097)),
            Err(Error::LimitExceeded {
                resource: LimitResource::CredentialBytes,
                limit: 4096,
                ..
            })
        ));
        assert!(matches!(
            TargetPath::remote(PathStyle::Unix, "a".repeat(32769)),
            Err(Error::LimitExceeded {
                resource: LimitResource::PathBytes,
                limit: 32768,
                ..
            })
        ));
        Ok(())
    }

    #[test]
    fn credential_and_certificate_limits_keep_the_public_argument() -> Result<()> {
        let proxy = crate::ManagementProxy::new("http://synthetic.invalid")?;
        for parameter in ["username", "password"] {
            let large = "a".repeat(4097);
            let error = if parameter == "username" {
                proxy.clone().basic_auth(&large, "password")
            } else {
                proxy.clone().basic_auth("user", &large)
            }
            .unwrap_err();
            assert_eq!(error.location().entry(), "ManagementProxy::basic_auth");
            assert_eq!(error.location().parameter(), Some(parameter));
            assert!(matches!(
                error,
                Error::LimitExceeded {
                    resource: LimitResource::CredentialBytes,
                    limit: 4096,
                    ..
                }
            ));
        }
        let large = vec![0; 1_048_577];
        for result in [
            crate::ManagementTransport::default().trusted_certificate_der(&large),
            crate::ManagementTransport::default().trusted_certificates_pem(&large),
        ] {
            let error = result.unwrap_err();
            assert_eq!(error.location().parameter(), Some("bytes"));
            assert!(matches!(
                error,
                Error::LimitExceeded {
                    resource: LimitResource::InputBytes,
                    limit: 1_048_576,
                    ..
                }
            ));
        }
        Ok(())
    }

    #[test]
    fn raw_request_limits_apply_before_submission() -> Result<()> {
        let request = |n| {
            RawRequest::new(
                RawMethod::Post,
                std::iter::repeat_n("x", n),
                RequestEffect::MayModify,
            )
        };
        assert!(matches!(
            request(65),
            Err(Error::LimitExceeded {
                resource: LimitResource::RawComponents,
                limit: 64,
                ..
            })
        ));
        let mut raw = request(64)?;
        for _ in 0..128 {
            raw = raw.query("a", "b")?;
        }
        assert!(matches!(
            raw.clone().query("a", "b"),
            Err(Error::LimitExceeded {
                resource: LimitResource::InputItems,
                limit: 128,
                ..
            })
        ));
        for i in 0..64 {
            raw = raw.header(&format!("x-{i}"), "value")?;
        }
        raw = raw.header("X-0", "replacement")?;
        assert!(matches!(
            raw.clone().header("extra", "value"),
            Err(Error::LimitExceeded {
                resource: LimitResource::InputItems,
                limit: 64,
                ..
            })
        ));
        let error = raw.body(vec![0; 16 * 1024 * 1024 + 1]).unwrap_err();
        assert_eq!(error.location().entry(), "RawRequest::body");
        assert!(matches!(
            error,
            Error::LimitExceeded {
                resource: LimitResource::RawBodyBytes,
                ..
            }
        ));
        Ok(())
    }

    #[cfg(feature = "tls")]
    #[test]
    fn trust_roots_count_encoded_bytes_across_calls() -> Result<()> {
        let mut transport = crate::ManagementTransport::default();
        for _ in 0..16 {
            transport = transport.trusted_certificate_der(&vec![1; 1024 * 1024])?;
        }
        let error = transport.trusted_certificates_pem(b"x").unwrap_err();
        assert_eq!(
            error.location().entry(),
            "ManagementTransport::trusted_certificates_pem"
        );
        assert!(matches!(
            error,
            Error::LimitExceeded {
                resource: LimitResource::InputBytes,
                limit: 16777216,
                ..
            }
        ));
        Ok(())
    }

    #[test]
    fn strong_ids_only_expose_values_explicitly() -> Result<()> {
        use crate::{
            files::ResourceVolumeId,
            managed::DownloadStagingId,
            sync::{LocalSyncJobId, LocalSyncOperationId, LocalSyncPreviewId, LocalSyncRunId},
            DeviceId, FolderId,
        };
        macro_rules! check {
            ($id:ident,$value:expr) => {{
                let value = $value;
                let id = $id::parse(value)?;
                assert_eq!(id.as_str(), value);
                assert_eq!(format!("{id:?}"), concat!(stringify!($id), "([REDACTED])"));
                // Adding Display makes this inference ambiguous.
                trait WithoutDisplay<T> {
                    fn check() {}
                }
                impl<T> WithoutDisplay<()> for T {}
                impl<T: std::fmt::Display> WithoutDisplay<u8> for T {}
                <$id as WithoutDisplay<_>>::check();
            }};
        }
        check!(DeviceId, &["AAAAAAA"; 8].join("-"));
        check!(FolderId, "private");
        check!(ResourceVolumeId, "private");
        check!(LocalSyncJobId, "private");
        check!(LocalSyncOperationId, "private");
        check!(LocalSyncPreviewId, "private");
        check!(LocalSyncRunId, "private");
        check!(DownloadStagingId, &"a".repeat(32));
        Ok(())
    }
}
