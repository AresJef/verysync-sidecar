//! Native Local Sync jobs and observations, distinct from P2P registrations.
use crate::{internal::limits, Error, InputIssue, LimitResource, PathStyle, Result, TargetPath};
use serde::{Deserialize, Deserializer, Serialize};
use std::{collections::BTreeMap, fmt};

const MAX_STORAGE_TEXT_BYTES: usize = 4096;
const MAX_SECRET_BYTES: usize = 65536;
const MAX_SFTP_CHANNELS: u16 = 256;
const MAX_TRANSFERS: u16 = 32;

fn storage_bound(
    value: &str,
    limit: usize,
    resource: LimitResource,
    context: crate::ErrorContext,
) -> Result<()> {
    if value.len() > limit {
        return Err(Error::LimitExceeded {
            resource,
            limit,
            context,
        });
    }
    Ok(())
}

type Extra = BTreeMap<String, serde_json::Value>;

/// Explicit native remote backend; a URI does not prove data-effect acceptance.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StorageProtocol {
    /// Native SSH File Transfer Protocol backend.
    Sftp,
    /// Native FTP backend.
    Ftp,
    /// Native SMB backend.
    Smb,
    /// Native HTTP or HTTPS WebDAV backend.
    WebDav,
}

macro_rules! identifier {
    ($name:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Eq, PartialEq, Hash, Serialize)]
        #[serde(transparent)]
        pub struct $name(String);
        impl $name {
            /// Preserve one opaque, bounded native identifier; Debug omits it.
            ///
            /// # Errors
            ///
            /// Returns `InvalidInput` for empty, dot or control-bearing identifiers, or
            /// `LimitExceeded` above 1,024 bytes.
            pub fn parse(value: &str) -> Result<Self> {
                let context = || {
                    crate::ErrorContext::new(
                        &const {
                            crate::ErrorLocation::new(
                                concat!(stringify!($name), "::parse"),
                                Some("value"),
                            )
                        },
                        crate::ErrorStage::Validate,
                    )
                };
                storage_bound(value, 1024, LimitResource::IdentifierBytes, context())?;
                if value.is_empty()
                    || matches!(value, "." | "..")
                    || value.chars().any(char::is_control)
                {
                    return Err(Error::invalid_input(
                        "Local Sync identifier must be bounded and non-dot",
                        context(),
                    ));
                }
                Ok(Self(value.to_owned()))
            }
            /// Explicit access to the exact potentially private native value.
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }
        impl std::str::FromStr for $name {
            type Err = Error;
            fn from_str(value: &str) -> Result<Self> {
                Self::parse(value)
            }
        }
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "([REDACTED])"))
            }
        }
        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
                Self::parse(&String::deserialize(d)?)
                    .map_err(|_| serde::de::Error::custom("invalid Local Sync identifier"))
            }
        }
    };
}
identifier!(
    LocalSyncJobId,
    "Opaque native Local Sync job identifier, distinct from a P2P folder."
);
identifier!(
    LocalSyncOperationId,
    "Native operation identity used to distinguish successive job actions."
);
identifier!(
    LocalSyncPreviewId,
    "One exact native preview; starting it does not execute its actions."
);
identifier!(
    LocalSyncRunId,
    "One exact native execution, separate from its operation and preview IDs."
);

/// A native storage endpoint. Basic paths use the target's filesystem syntax.
/// Credentials and unknown fields returned by the target remain private data.
/// Debug never prints the URI or backend options.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StorageEndpoint {
    fs_type: String,
    uri: String,
    transfers: u16,
    #[serde(flatten)]
    extra: Extra,
    #[serde(skip)]
    input_style: Option<PathStyle>,
}
impl StorageEndpoint {
    /// Select a remote URI without embedded credentials, query or fragment.
    /// This does not connect, download a client or start a server.
    fn remote(protocol: StorageProtocol, uri: &str) -> Result<Self> {
        if uri.len() > 32768 || uri.chars().any(char::is_control) {
            return Err(crate::Error::invalid_input(
                "storage URI exceeds its bound or contains controls",
                crate::error::context!("StorageRemoteUri::parse", Validate, Some("value")),
            ));
        }
        let url = url::Url::parse(uri).map_err(|_| {
            crate::Error::invalid_input(
                "invalid remote storage URI",
                crate::error::context!("StorageRemoteUri::parse", Validate, Some("value")),
            )
        })?;
        let (kind, schemes): (&str, &[&str]) = match protocol {
            StorageProtocol::Sftp => ("sftp", &["sftp"]),
            StorageProtocol::Ftp => ("ftp", &["ftp"]),
            StorageProtocol::Smb => ("smb", &["smb"]),
            StorageProtocol::WebDav => ("webdav", &["http", "https"]),
        };
        if !schemes.contains(&url.scheme())
            || url.host_str().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(crate::Error::invalid_input("storage URI scheme, authority or private selectors differ from its explicit protocol",crate::error::context!("StorageRemoteUri::parse",Validate,Some("value"))));
        }
        Ok(Self {
            fs_type: kind.to_owned(),
            uri: url.to_string(),
            transfers: 4,
            extra: Extra::new(),
            input_style: None,
        })
    }
    /// Select native username/password credentials without adding URI userinfo.
    /// Explicit serialization can expose them; default Debug omits all values.
    fn with_credentials(
        mut self,
        user: impl Into<String>,
        password: impl Into<String>,
    ) -> Result<Self> {
        if self.fs_type == "basic" {
            return Err(crate::Error::invalid_input(
                "basic endpoints do not take remote credentials",
                crate::error::context!("StorageTarget::credentials", Validate, Some("user")),
            ));
        }
        let (user, password) = (user.into(), password.into());
        for (value, limit, context) in [
            (
                &user,
                MAX_STORAGE_TEXT_BYTES,
                crate::error::context!("StorageTarget::credentials", Validate, Some("user")),
            ),
            (
                &password,
                MAX_SECRET_BYTES,
                crate::error::context!("StorageTarget::credentials", Validate, Some("password")),
            ),
        ] {
            if value.contains('\0') {
                return Err(Error::invalid_input(
                    "storage credentials are oversized or contain NUL",
                    context,
                ));
            }
            storage_bound(value, limit, LimitResource::CredentialBytes, context)?;
        }
        if user.is_empty() {
            return Err(Error::InvalidInput {
                reason: "storage username is empty",
                issue: crate::InputIssue::Missing,
                context: crate::error::context!(
                    "StorageTarget::credentials",
                    Validate,
                    Some("user")
                ),
            });
        }
        self.extra.insert("user".to_owned(), user.into());
        self.extra.insert("password".to_owned(), password.into());
        Ok(self)
    }
    /// Set native connection timeout seconds. Zero retains the native default;
    /// the management request still has its separately configured deadline.
    fn connection_timeout_seconds(mut self, seconds: u16) -> Self {
        self.extra
            .insert("connectTimeoutSec".to_owned(), seconds.into());
        self
    }
    /// Explicitly select the native insecureTls option for SFTP or WebDAV.
    /// This can disable target-side identity checks without changing controller
    /// trust stores. Its effects need separate per-protocol acceptance. False
    /// alone does not prove verified server identity. The fixed macOS ARM core
    /// accepted a probe despite a conflicting entry in its private-profile
    /// known_hosts. Static inspection of that exact core also finds an
    /// unconditional accept callback in its SFTP limits probe. This option
    /// must not be treated as a verified SSH host-key policy.
    /// Native job snapshots can omit the false default. Creation/update
    /// verification recognizes that omission only for these two endpoint types,
    /// while returning the original snapshot without inserting a field.
    fn insecure_tls(mut self, allow: bool) -> Result<Self> {
        if !matches!(self.fs_type.as_str(), "sftp" | "webdav") {
            return Err(crate::Error::invalid_input(
                "insecureTls is not a verified option for this storage protocol",
                crate::error::context!("StorageTarget::new", Validate, Some("backend")),
            ));
        }
        self.extra.insert("insecureTls".to_owned(), allow.into());
        Ok(self)
    }
    /// Select an explicit target-system SFTP private-key file. The SDK opens no
    /// key file or SSH configuration on the controller. This selects the bundled
    /// GUI's native path field, not proof of key authentication. The fixed
    /// v2.33.2 macOS ARM core rejected a valid synthetic RSA path before
    /// authentication. Its Local Sync backend passes this field to an inline
    /// PEM consumer, while its limits probe parses the unescaped field directly.
    /// Use inline PEM for backend key authentication. No common
    /// encoding for that backend and the native limits probe is verified;
    /// positive key-file and host-identity acceptance remain pending.
    fn checked_private_key_file(mut self, path: TargetPath) -> Result<Self> {
        if self.fs_type != "sftp" {
            return Err(crate::Error::invalid_input(
                "private key files require an SFTP endpoint",
                crate::error::context!("StorageTarget::new", Validate, Some("backend")),
            ));
        }
        let value = path.to_protocol()?;
        storage_bound(
            value,
            limits::MAX_TARGET_PATH_BYTES,
            LimitResource::PathBytes,
            crate::error::context!("StorageTarget::new", Validate, Some("backend")),
        )?;
        self.extra.insert("privateKey".to_owned(), value.into());
        self.input_style = Some(path.style());
        Ok(self)
    }
    /// Supply explicit inline SFTP private-key PEM for native backend operations.
    /// The SDK encodes the text for the fixed core's inline consumer; it opens
    /// no controller key files. Explicit serialization exposes private material,
    /// while ordinary Debug omits it. Native browsing and Local Sync operations
    /// use this encoding, but the fixed core's limits probe rejects it after
    /// successful backend authentication. This grants no host-key verification.
    fn checked_private_key_pem(mut self, pem: impl Into<String>) -> Result<Self> {
        let pem = pem.into();
        storage_bound(
            &pem,
            MAX_SECRET_BYTES,
            LimitResource::CredentialBytes,
            crate::error::context!("StorageTarget::new", Validate, Some("backend")),
        )?;
        if self.fs_type != "sftp" || pem.is_empty() || pem.contains('\0') {
            return Err(crate::Error::invalid_input(
                "inline SFTP private key must be bounded nonempty PEM text",
                crate::error::context!("StorageTarget::new", Validate, Some("backend")),
            ));
        }
        let quoted =
            serde_json::to_string(&pem).map_err(|source| crate::Error::EncodingFailed {
                source: crate::OpaqueError::new(source, crate::ErrorCategory::LocalSystem),
                context: crate::error::context!("StorageTarget::new", Validate, Some("backend")),
            })?;
        self.extra.insert(
            "privateKey".to_owned(),
            quoted[1..quoted.len() - 1].to_owned().into(),
        );
        Ok(self)
    }
    /// Explicit native SMB guest selection; actual server permissions and
    /// separate positive guest acceptance still apply.
    fn smb_guest(mut self, guest: bool) -> Result<Self> {
        if self.fs_type != "smb" {
            return Err(crate::Error::invalid_input(
                "guest authentication requires an SMB endpoint",
                crate::error::context!("StorageTarget::new", Validate, Some("backend")),
            ));
        }
        self.extra.insert("guest".to_owned(), guest.into());
        Ok(self)
    }
    /// Select an SMB domain/workgroup without consulting controller settings.
    fn checked_domain(mut self, domain: String) -> Result<Self> {
        if self.fs_type != "smb" {
            return Err(crate::Error::invalid_input(
                "domain selection requires an SMB endpoint",
                crate::error::context!("StorageTarget::new", Validate, Some("backend")),
            ));
        }
        checked_text(&domain)?;
        self.extra.insert("domain".to_owned(), domain.into());
        Ok(self)
    }
    /// Select one explicit basic filesystem path on the target. This performs
    /// no controller filesystem access or path expansion. The client verifies
    /// the supplied syntax against the selected core before writing.
    fn checked_local(path: TargetPath) -> Result<Self> {
        let uri = path.to_protocol()?;
        storage_bound(
            uri,
            limits::MAX_TARGET_PATH_BYTES,
            LimitResource::PathBytes,
            crate::error::context!("StorageTarget::new", Validate, Some("backend")),
        )?;
        Ok(Self {
            fs_type: "basic".to_owned(),
            uri: uri.to_owned(),
            transfers: 2,
            extra: Extra::new(),
            input_style: Some(path.style()),
        })
    }
    /// Select 1..=32 native parallel transfers. This configuration does not
    /// promise observed concurrency, compression or a throughput improvement.
    fn parallel_transfers(mut self, transfers: u16) -> Result<Self> {
        if !(1..=MAX_TRANSFERS).contains(&transfers) {
            return Err(crate::Error::invalid_input(
                "native endpoint transfers must be 1 through 32",
                crate::error::context!("StorageTarget::new", Validate, Some("backend")),
            ));
        }
        self.transfers = transfers;
        Ok(self)
    }
    /// Select 1..=256 native SFTP channels; actual transport behavior is separate.
    fn sftp_channels(mut self, channels: u16) -> Result<Self> {
        if self.fs_type != "sftp" || !(1..=MAX_SFTP_CHANNELS).contains(&channels) {
            return Err(crate::Error::invalid_input(
                "native SFTP channels require SFTP and 1 through 256",
                crate::error::context!("StorageTarget::new", Validate, Some("backend")),
            ));
        }
        self.extra
            .insert("sftpChannels".to_owned(), channels.into());
        Ok(self)
    }
    /// Explicit SFTP compression preference. Readback is not proof of negotiated
    /// wire compression, and the SDK starts no external SSH client. The fixed
    /// macOS ARM baseline returned a native unsupported-operation error during
    /// analysis when this preference was enabled; configuration is not support.
    fn sftp_compression(mut self, enabled: bool) -> Result<Self> {
        if self.fs_type != "sftp" {
            return Err(crate::Error::invalid_input(
                "native SSH compression requires an SFTP endpoint",
                crate::error::context!("StorageTarget::new", Validate, Some("backend")),
            ));
        }
        self.extra
            .insert("enableCompression".to_owned(), enabled.into());
        Ok(self)
    }
    /// Exact upstream backend category, including an unknown future value.
    pub fn filesystem_type(&self) -> &str {
        &self.fs_type
    }
    /// Explicit access to a private native target path or backend locator.
    pub fn uri(&self) -> &str {
        &self.uri
    }
    /// Native parallel-transfer setting, without an SDK performance promise.
    pub fn transfers(&self) -> u16 {
        self.transfers
    }
    /// Explicit access to private backend options, including possible credentials.
    pub fn extra(&self) -> &Extra {
        &self.extra
    }
    pub(crate) fn validate_target(&self, style: PathStyle) -> Result<()> {
        self.validate_style(style)?;
        if self.uri.is_empty() || self.uri.len() > 32768 || self.uri.contains('\0') {
            return Err(invalid(
                "storage locator is empty, oversized or contains NUL",
            ));
        }
        Ok(())
    }
    // Logical paths use slash separators. Only Basic uses the engine's
    // filesystem syntax, where a literal backslash could change the scope.
    pub(crate) fn validate_directory_path(
        &self,
        style: PathStyle,
        logical: &str,
        context: crate::ErrorContext,
    ) -> Result<()> {
        if self.filesystem_type() == "basic"
            && style == PathStyle::Windows
            && !logical.is_empty()
            && (logical.contains('\\')
                || crate::internal::validate::relative_subpath(logical, style).is_err())
        {
            return Err(Error::invalid_input(
                "invalid logical directory path for Windows storage",
                context,
            ));
        }
        Ok(())
    }

    fn validate_style(&self, style: PathStyle) -> Result<()> {
        if self.input_style.is_some_and(|supplied| supplied != style) {
            return Err(invalid(
                "storage filesystem path syntax differs from the selected core",
            ));
        }
        Ok(())
    }
}
impl fmt::Debug for StorageEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StorageEndpoint").finish_non_exhaustive()
    }
}

/// Direction and the settings valid for that direction.
#[derive(Clone, Copy)]
#[non_exhaustive]
pub enum LocalSyncMode {
    /// Mirror A to B with explicit destination deletion consent.
    MirrorAToB {
        /// Remove destination-only files.
        delete_extraneous: bool,
    },
    /// Mirror B to A with explicit destination deletion consent.
    MirrorBToA {
        /// Remove destination-only files.
        delete_extraneous: bool,
    },
    /// Synchronize both ways without mirror deletion.
    Bidirectional {
        /// Resolve simultaneous changes using this policy.
        conflict_policy: LocalSyncConflictPolicy,
    },
}
impl LocalSyncMode {
    fn fields(self) -> (&'static str, bool, Option<LocalSyncConflictPolicy>) {
        match self {
            Self::MirrorAToB { delete_extraneous } => ("mirror_a_to_b", delete_extraneous, None),
            Self::MirrorBToA { delete_extraneous } => ("mirror_b_to_a", delete_extraneous, None),
            Self::Bidirectional { conflict_policy } => ("bisync", false, Some(conflict_policy)),
        }
    }
}
/// Explicit native policy for simultaneous two-way changes.
#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalSyncConflictPolicy {
    /// Select the native newer modification-time policy.
    Newer,
    /// Select the native larger-file policy.
    Larger,
    /// Preserve conflicts for separately explicit manual resolution.
    Manual,
}

/// One inclusive native action-ID range; numeric action zero is valid.
#[derive(Clone, Debug, Serialize)]
#[serde(transparent)]
pub struct LocalSyncActionRange([u64; 2]);
impl LocalSyncActionRange {
    /// Select a non-reversed range whose inclusive length fits a u64.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the first and last actions do not form a valid inclusive range.
    pub fn new(first: u64, last: u64) -> Result<Self> {
        if last
            .checked_sub(first)
            .and_then(|n| n.checked_add(1))
            .is_none()
        {
            return Err(crate::Error::invalid_input(
                "Local Sync action range is reversed or overflows",
                crate::error::context!("LocalSyncActionRange::new", Validate, Some("first")),
            ));
        }
        Ok(Self([first, last]))
    }
    /// Select one exact action ID without expanding a range into a list.
    pub fn single(id: u64) -> Self {
        Self([id, id])
    }
    /// First inclusive action ID.
    pub fn first(&self) -> u64 {
        self.0[0]
    }
    /// Last inclusive action ID.
    pub fn last(&self) -> u64 {
        self.0[1]
    }
}

/// Explicit bounded selection within one separately identified preview.
/// Empty includes select none; executing an empty selection is refused.
#[derive(Clone, Debug, Serialize)]
pub struct LocalSyncSelection {
    all: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    include: Vec<LocalSyncActionRange>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    exclude: Vec<LocalSyncActionRange>,
}
impl LocalSyncSelection {
    /// Select every action in the exact preview supplied to a client method.
    pub fn all() -> Self {
        Self {
            all: true,
            include: Vec::new(),
            exclude: Vec::new(),
        }
    }
    /// Include only explicit ascending, disjoint inclusive ranges (at most 10000).
    /// No range is silently sorted, merged, expanded or clipped.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the action ranges do not form a valid selection.
    pub fn including(ranges: Vec<LocalSyncActionRange>) -> Result<Self> {
        Self::ranges(false, ranges)
    }
    /// Select all actions except these ascending, disjoint inclusive ranges.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the action ranges do not form a valid selection.
    pub fn all_except(ranges: Vec<LocalSyncActionRange>) -> Result<Self> {
        Self::ranges(true, ranges)
    }
    fn ranges(all: bool, ranges: Vec<LocalSyncActionRange>) -> Result<Self> {
        if ranges.len() > 10000 || ranges.windows(2).any(|w| w[0].last() >= w[1].first()) {
            return Err(invalid(
                "Local Sync ranges must be bounded, ascending and disjoint",
            ));
        }
        let (include, exclude) = if all {
            (Vec::new(), ranges)
        } else {
            (ranges, Vec::new())
        };
        Ok(Self {
            all,
            include,
            exclude,
        })
    }
    pub(crate) fn receipt_selection(&self) -> crate::local_sync_workflows::ReceiptSelection {
        let ranges = if self.all {
            &self.exclude
        } else {
            &self.include
        };
        crate::local_sync_workflows::ReceiptSelection {
            all: self.all,
            ranges: ranges.iter().map(|range| range.0).collect(),
        }
    }
    pub(crate) fn selected_count(&self, count: u64) -> Result<u64> {
        let ranges = if self.all {
            &self.exclude
        } else {
            &self.include
        };
        let mut covered = 0u64;
        for range in ranges {
            if range.last() >= count {
                return Err(invalid("Local Sync range is outside the exact preview"));
            }
            covered = covered
                .checked_add(range.last() - range.first() + 1)
                .ok_or_else(|| invalid("Local Sync selected count overflows"))?;
        }
        if self.all {
            count
                .checked_sub(covered)
                .ok_or_else(|| invalid("Local Sync excluded count exceeds preview"))
        } else {
            Ok(covered)
        }
    }
}

/// Actual native action totals for an exact preview selection, without execution.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalSyncSelectionSummary {
    /// Actual selected previously resolved conflicts.
    pub resolved_conflicts: u64,
    /// Actual selected file permission operations.
    pub permission_files: u64,
    /// Actual selected file copies.
    pub copy_files: u64,
    /// Actual selected file deletions.
    pub delete_files: u64,
    /// Actual selected directory creations.
    pub create_directories: u64,
    /// Actual selected directory deletions.
    pub delete_directories: u64,
    /// Actual selected unresolved conflicts.
    pub conflicts: u64,
    /// Native predicted copy bytes, separate from completed transfer bytes.
    pub copy_bytes: u64,
    /// Additional private native totals.
    #[serde(flatten)]
    pub extra: Extra,
}

/// Explicit winning side for a manual conflict. A missing winning object can
/// produce a native deletion action; resolving a preview executes no action.
#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LocalSyncConflictSide {
    /// Choose side A's actual current state, including an observed deletion.
    A,
    /// Choose side B's actual current state, including an observed deletion.
    B,
}
/// One explicit native preview conflict resolution, with private target paths.
#[derive(Clone, Serialize)]
pub struct LocalSyncConflictResolution {
    path: String,
    recursive: bool,
    side: LocalSyncConflictSide,
}
impl LocalSyncConflictResolution {
    /// Resolve exactly one nonempty logical path in a reviewed preview.
    ///
    /// # Errors
    ///
    /// Construction is infallible for a validated scope.
    pub fn at_path(path: &crate::RelativeSubpath, side: LocalSyncConflictSide) -> Result<Self> {
        Ok(Self {
            path: path.as_str().to_owned(),
            recursive: false,
            side,
        })
    }
    /// Resolve one explicit subtree; use FolderScope::Root to select every path.
    ///
    /// # Errors
    ///
    /// Construction is infallible for a validated scope.
    pub fn subtree(path: &crate::FolderScope, side: LocalSyncConflictSide) -> Result<Self> {
        Ok(Self {
            path: path.logical().to_owned(),
            recursive: true,
            side,
        })
    }

    pub(crate) fn selects(&self, path: &str) -> bool {
        self.path == path
            || (self.recursive
                && (self.path.is_empty()
                    || path
                        .strip_prefix(&self.path)
                        .is_some_and(|rest| rest.starts_with('/'))))
    }
}

crate::internal::redact::private_debug!(
    LocalSyncCalendarRule,
    LocalSyncSchedule,
    LocalSyncCalendarRuleInfo
);

/// One target-side calendar rule. Weekdays use ISO numbers, Monday=1 through
/// Sunday=7. Times are exact 24-hour `HH:MM` values, interpreted by the core.
#[derive(Clone, Serialize)]
pub struct LocalSyncCalendarRule {
    weekdays: Vec<u8>,
    times: Vec<String>,
}
impl LocalSyncCalendarRule {
    /// Select nonempty, unique weekdays and times without sorting, merging or
    /// interpreting them in the controller timezone.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the selected weekdays or clock times are invalid.
    pub fn new(weekdays: Vec<u8>, times: Vec<String>) -> Result<Self> {
        let unique_days: std::collections::BTreeSet<_> = weekdays.iter().collect();
        let unique_times: std::collections::BTreeSet<_> = times.iter().collect();
        if weekdays.is_empty()
            || weekdays.len() > 7
            || unique_days.len() != weekdays.len()
            || weekdays.iter().any(|d| !(1..=7).contains(d))
        {
            return Err(crate::Error::invalid_input(
                "calendar rules require unique ISO weekdays",
                crate::error::context!("LocalSyncCalendarRule::new", Validate, Some("weekdays")),
            ));
        }
        if times.is_empty()
            || times.len() > 1440
            || unique_times.len() != times.len()
            || times.iter().any(|t| !calendar_time(t))
        {
            return Err(crate::Error::invalid_input(
                "calendar rules require unique canonical HH:MM times",
                crate::error::context!("LocalSyncCalendarRule::new", Validate, Some("times")),
            ));
        }
        Ok(Self { weekdays, times })
    }
}
fn calendar_time(time: &str) -> bool {
    let b = time.as_bytes();
    b.len() == 5
        && b[2] == b':'
        && [b[0], b[1], b[3], b[4]].iter().all(u8::is_ascii_digit)
        && (b[0] - b'0') * 10 + (b[1] - b'0') < 24
        && (b[3] - b'0') * 10 + (b[4] - b'0') < 60
}
/// Explicit native automatic schedule. Setting it may enable unattended writes;
/// the core's actual entitlement and normalization still apply.
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalSyncSchedule {
    schedule_mode: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    schedule_interval_sec: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    schedule_timezone: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    schedule_calendar: Option<Vec<LocalSyncCalendarRule>>,
}
impl LocalSyncSchedule {
    /// Disable the separate native schedule. This does not disable watch or
    /// startup synchronization and does not cancel an operation already running.
    pub fn off() -> Self {
        Self {
            schedule_mode: "off",
            schedule_interval_sec: None,
            schedule_timezone: None,
            schedule_calendar: None,
        }
    }
    /// Request a positive interval in seconds. Successful configuration readback
    /// is separate from a licensed, actually observed automatic execution.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the interval or calendar selection is invalid.
    pub fn interval(seconds: u32) -> Result<Self> {
        if seconds == 0 {
            return Err(crate::Error::invalid_input(
                "native schedule interval must be positive",
                crate::error::context!("LocalSyncSchedule::interval", Validate, Some("seconds")),
            ));
        }
        Ok(Self {
            schedule_mode: "interval",
            schedule_interval_sec: Some(seconds),
            schedule_timezone: None,
            schedule_calendar: None,
        })
    }
    /// Request 1..=64 native rules. Empty timezone explicitly selects the target's
    /// local timezone; a bounded named timezone is validated by the target.
    /// The SDK performs no controller timezone lookup or conversion.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the interval or calendar selection is invalid. Returns
    /// `LimitExceeded` when input exceeds its size budget.
    pub fn calendar(rules: Vec<LocalSyncCalendarRule>, timezone: ScheduleTimezone) -> Result<Self> {
        let timezone = timezone.0;
        if rules.len() > 64 {
            return Err(Error::LimitExceeded {
                resource: LimitResource::InputItems,
                limit: 64,
                context: crate::error::context!(
                    "LocalSyncSchedule::calendar",
                    Validate,
                    Some("rules")
                ),
            });
        }
        if rules.is_empty() {
            return Err(crate::Error::invalid_input(
                "native calendar rules or timezone exceed their bounds",
                crate::error::context!("LocalSyncSchedule::calendar", Validate, Some("rules")),
            ));
        }
        Ok(Self {
            schedule_mode: "calendar",
            schedule_interval_sec: None,
            schedule_timezone: Some(timezone),
            schedule_calendar: Some(rules),
        })
    }
}
/// An observed native rule, retaining future weekday/time values and options.
#[derive(Clone, Serialize, Deserialize)]
pub struct LocalSyncCalendarRuleInfo {
    /// Exact native weekday numbers; future values are not normalized away.
    pub weekdays: Vec<u8>,
    /// Exact target-side native times.
    pub times: Vec<String>,
    /// Additional private native settings.
    #[serde(flatten)]
    pub extra: Extra,
}
/// Explicit job creation settings. Automatic startup, schedule and watch are
/// disabled by default. Explicitly enabling them can start native file changes.
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct CreateLocalSyncJob {
    side_a: StorageEndpoint,
    side_b: StorageEndpoint,
    mode: &'static str,
    label: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    group: Option<String>,
    enabled: bool,
    sync_on_startup: bool,
    delete_extraneous: bool,
    ignore_perms: bool,
    watch_changes: bool,
    #[serde(flatten)]
    schedule: LocalSyncSchedule,
    #[serde(skip_serializing_if = "Option::is_none")]
    watch_check_interval_min: Option<u32>,
    parallel_file_ops: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    ignore_lines: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    conflict_policy: Option<LocalSyncConflictPolicy>,
}
impl CreateLocalSyncJob {
    /// Select both storage targets and an explicit synchronization direction.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for an invalid job label or `LimitExceeded` for oversized text.
    pub fn new(
        label: impl Into<String>,
        side_a: StorageTarget,
        side_b: StorageTarget,
        mode: LocalSyncMode,
    ) -> Result<Self> {
        let (mode, delete_extraneous, conflict_policy) = mode.fields();
        let label = label.into();
        job_label(&label).map_err(|error| {
            crate::core::validation_at(
                error,
                crate::error::context!("CreateLocalSyncJob::new", Validate, Some("label")),
            )
        })?;
        Ok(Self {
            side_a: side_a.0,
            side_b: side_b.0,
            mode,
            label,
            group: None,
            enabled: true,
            sync_on_startup: false,
            delete_extraneous,
            ignore_perms: false,
            watch_changes: false,
            schedule: LocalSyncSchedule::off(),
            watch_check_interval_min: None,
            parallel_file_ops: 1,
            ignore_lines: None,
            conflict_policy,
        })
    }
    /// Select native execution enablement. Enabling an automatic job can start
    /// file changes immediately, independently of an explicit preview/run call.
    pub fn enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }
    /// Request a full native synchronization when enabled or at core startup.
    /// This is an explicit unattended-write choice, not a read-only setting.
    pub fn sync_on_startup(mut self, enabled: bool) -> Self {
        self.sync_on_startup = enabled;
        self
    }
    /// Request native local change watching and its periodic full-check interval
    /// in minutes (0..=525600); zero disables only those full checks. Licensed
    /// positive behavior must be verified separately from free normalization.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the periodic check interval exceeds 525,600 minutes.
    pub fn watch_policy(mut self, policy: LocalSyncWatchPolicy) -> Result<Self> {
        let (enabled, check_interval_minutes) = policy.fields();
        watch_interval(check_interval_minutes).map_err(|error| {
            crate::core::validation_at(
                error,
                crate::error::context!(
                    "CreateLocalSyncJob::watch_policy",
                    Validate,
                    Some("policy")
                ),
            )
        })?;
        self.watch_changes = enabled;
        self.watch_check_interval_min = Some(check_interval_minutes);
        Ok(self)
    }
    /// Explicitly request a native automatic schedule. No SDK timer is created.
    pub fn schedule(mut self, schedule: LocalSyncSchedule) -> Self {
        self.schedule = schedule;
        self
    }
    /// Select 1..=32 simultaneous native file operations, without a concurrency
    /// or performance guarantee.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` outside 1 through 32 operations.
    pub fn parallel_file_operations(mut self, operations: u8) -> Result<Self> {
        parallel_operations(operations).map_err(|error| {
            crate::core::validation_at(
                error,
                crate::error::context!(
                    "CreateLocalSyncJob::parallel_file_operations",
                    Validate,
                    Some("operations")
                ),
            )
        })?;
        self.parallel_file_ops = operations;
        Ok(self)
    }
    /// Select exact bounded native Local Sync ignore rules. No controller ignore
    /// file is opened, and include-file directives are not supported here.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for invalid rules or `LimitExceeded` above a line or byte limit.
    pub fn ignore_lines(mut self, lines: Vec<String>) -> Result<Self> {
        validate_ignore_lines(lines.iter().map(|line| Some(line.as_str()))).map_err(|error| {
            crate::core::validation_at(
                error,
                crate::error::context!("CreateLocalSyncJob::ignore_lines", Validate, Some("lines")),
            )
        })?;
        self.ignore_lines = Some(lines);
        Ok(self)
    }
    /// Set a nonempty group name. Omit this setting for an ungrouped job.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for empty or invalid names or `LimitExceeded` above 4,096 bytes.
    pub fn group(mut self, group: impl Into<String>) -> Result<Self> {
        let group = group.into();
        job_group(&group).map_err(|error| {
            crate::core::validation_at(
                error,
                crate::error::context!("CreateLocalSyncJob::group", Validate, Some("group")),
            )
        })?;
        self.group = Some(group);
        Ok(self)
    }
    /// Explicitly allow or disable native permission synchronization.
    pub fn ignore_permissions(mut self, ignore: bool) -> Self {
        self.ignore_perms = ignore;
        self
    }
    pub(crate) fn endpoints(&self) -> (&StorageEndpoint, &StorageEndpoint) {
        (&self.side_a, &self.side_b)
    }
}
impl fmt::Debug for CreateLocalSyncJob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateLocalSyncJob")
            .field("mode", &self.mode)
            .finish_non_exhaustive()
    }
}

/// Observed native Local Sync availability, independent of protocol acceptance.
#[derive(Deserialize)]
pub struct LocalSyncHealth {
    /// Actual target-reported availability, not an SDK support inference.
    pub available: bool,
    /// Additional private upstream conditions.
    #[serde(flatten)]
    pub extra: Extra,
}
/// A full native job. Unknown settings and private endpoint options are retained
/// so a scoped update need not reconstruct defaults or discard other fields.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalSyncJob {
    /// Exact registration identity.
    pub job_id: LocalSyncJobId,
    /// Private display label.
    pub label: String,
    /// Private group label when present. Native ungrouped jobs omit this field;
    /// absence is retained and full-object updates omit it again.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// First explicit storage endpoint.
    pub side_a: StorageEndpoint,
    /// Second explicit storage endpoint.
    pub side_b: StorageEndpoint,
    /// Native mode, preserving unknown future values.
    pub mode: String,
    /// Whether native job execution is enabled.
    pub enabled: bool,
    /// Whether target startup can trigger execution.
    pub sync_on_startup: bool,
    /// Observed local-change watching; missing remains unknown rather than false.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub watch_changes: Option<bool>,
    /// Observed native periodic full-check interval in minutes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub watch_check_interval_min: Option<u32>,
    /// Observed native mode, retaining unknown future values.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schedule_mode: Option<String>,
    /// Observed interval seconds, including a native disabled zero.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schedule_interval_sec: Option<u64>,
    /// Observed timezone; missing and explicit target-local empty are distinct.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schedule_timezone: Option<String>,
    /// Observed native calendar rules, if present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schedule_calendar: Option<Vec<LocalSyncCalendarRuleInfo>>,
    /// Native mirror deletion choice, separate from registration deletion.
    pub delete_extraneous: bool,
    /// Unknown settings, native timestamps and protocol-specific data.
    #[serde(flatten)]
    pub extra: Extra,
}
/// The complete native job configuration and its native schema version.
#[derive(Deserialize)]
pub struct LocalSyncConfiguration {
    /// Target-reported configuration schema version.
    pub version: u64,
    /// Actual observed job list, including a known empty list.
    pub jobs: Vec<LocalSyncJob>,
    /// Additional private native settings.
    #[serde(flatten)]
    pub extra: Extra,
}
#[derive(Clone, Default)]
pub(crate) enum GroupChange {
    #[default]
    Unchanged,
    Clear,
    Set(String),
}
impl GroupChange {
    pub(crate) fn selected(&self) -> Option<&str> {
        match self {
            Self::Unchanged => None,
            Self::Clear => Some(""),
            Self::Set(value) => Some(value),
        }
    }
}

/// A scoped job update. Fields not selected remain exactly as read from the core.
#[derive(Clone, Default)]
#[non_exhaustive]
pub struct LocalSyncJobPatch {
    pub(crate) label: Option<String>,
    pub(crate) group: GroupChange,
    pub(crate) enabled: Option<bool>,
    pub(crate) settings: Extra,
    pub(crate) side_a: Option<StorageEndpoint>,
    pub(crate) side_b: Option<StorageEndpoint>,
}
impl LocalSyncJobPatch {
    /// Select a direction and replace all associated settings.
    pub fn mode(mut self, mode: LocalSyncMode) -> Self {
        let (direction, delete, policy) = mode.fields();
        self.settings.insert("mode".into(), direction.into());
        self.settings
            .insert("deleteExtraneous".into(), delete.into());
        self.settings.remove("conflictPolicy");
        if let Some(policy) = policy {
            self = self.conflict_policy(policy);
        }
        self
    }
    /// Select a two-way conflict preference without resolving an existing plan.
    fn conflict_policy(mut self, policy: LocalSyncConflictPolicy) -> Self {
        self.settings.insert(
            "conflictPolicy".to_owned(),
            match policy {
                LocalSyncConflictPolicy::Newer => "newer",
                LocalSyncConflictPolicy::Larger => "larger",
                LocalSyncConflictPolicy::Manual => "manual",
            }
            .into(),
        );
        self
    }
    /// Select exact bounded Local Sync ignore rules; no include file is opened.
    pub fn ignore_lines(mut self, lines: Vec<String>) -> Self {
        self.settings.insert(
            "ignoreLines".to_owned(),
            serde_json::Value::Array(lines.into_iter().map(Into::into).collect()),
        );
        self
    }
    /// Select 1..=32 native file operations. This is configuration readback,
    /// separate from actual parallelism or a performance result.
    pub fn parallel_file_operations(mut self, operations: u8) -> Self {
        self.settings
            .insert("parallelFileOps".to_owned(), operations.into());
        self
    }

    /// Explicitly request startup synchronization. Enabling it can cause writes
    /// immediately or at a future core start; inspect actual readback separately.
    pub fn sync_on_startup(mut self, enabled: bool) -> Self {
        self.settings
            .insert("syncOnStartup".to_owned(), enabled.into());
        self
    }
    /// Request native watching and full-check minutes. No SDK watcher is started.
    pub fn watch_policy(mut self, policy: LocalSyncWatchPolicy) -> Self {
        let (enabled, check_interval_minutes) = policy.fields();
        self.settings
            .insert("watchChanges".to_owned(), enabled.into());
        self.settings.insert(
            "watchCheckIntervalMin".to_owned(),
            check_interval_minutes.into(),
        );
        self
    }
    /// Request a native schedule, preserving unrelated job fields.
    pub fn schedule(mut self, schedule: LocalSyncSchedule) -> Self {
        for key in [
            "scheduleMode",
            "scheduleIntervalSec",
            "scheduleTimezone",
            "scheduleCalendar",
        ] {
            self.settings.remove(key);
        }
        self.settings
            .insert("scheduleMode".to_owned(), schedule.schedule_mode.into());
        if let Some(v) = schedule.schedule_interval_sec {
            self.settings
                .insert("scheduleIntervalSec".to_owned(), v.into());
        }
        if let Some(v) = schedule.schedule_timezone {
            self.settings
                .insert("scheduleTimezone".to_owned(), v.into());
        }
        if let Some(v) = schedule.schedule_calendar {
            self.settings.insert(
                "scheduleCalendar".to_owned(),
                serde_json::Value::Array(
                    v.into_iter()
                        .map(
                            |rule| serde_json::json!({"weekdays":rule.weekdays,"times":rule.times}),
                        )
                        .collect(),
                ),
            );
        }
        self
    }
    /// Select native permission comparison/synchronization. For an established
    /// two-way job this can invalidate its baseline; recovery remains explicit.
    pub fn ignore_permissions(mut self, ignore: bool) -> Self {
        self.settings
            .insert("ignorePerms".to_owned(), ignore.into());
        self
    }
    /// Select an exact bounded label.
    pub fn label(mut self, value: impl Into<String>) -> Self {
        self.label = Some(value.into());
        self
    }
    /// Select a nonempty group. Use clear_group to remove the current group.
    pub fn group(mut self, value: impl Into<String>) -> Self {
        self.group = GroupChange::Set(value.into());
        self
    }
    /// Select native execution enablement. An automatic job can start writes
    /// when enabled; this does not cancel work already running.
    pub fn enabled(mut self, value: bool) -> Self {
        self.enabled = Some(value);
        self
    }
}
/// A scoped update and actual readback, rather than proof of future sync effects.
pub struct LocalSyncJobUpdate {
    /// Full observed configuration after the request.
    pub configuration: LocalSyncJob,
    /// Whether all explicitly selected fields match their requested values.
    pub requested_fields_match: bool,
}
/// Native registration deletion observed in the subsequent complete job list.
pub struct LocalSyncJobRemoval {
    /// Exact identity observed absent; source/target data are not deletion targets.
    pub job_id: LocalSyncJobId,
}
/// A known marker-rebuild acknowledgement and separate native status readback.
/// This is not proof of the remote filesystem effect or completed synchronization.
pub struct LocalSyncMarkerRepair {
    /// Exact job whose markers were requested for rebuilding.
    pub job_id: LocalSyncJobId,
    /// Actual subsequent native status, including any remaining error.
    pub observed: LocalSyncStatus,
}
/// Native task acknowledgement. Observe the exact operation before inferring completion.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalSyncOperation {
    /// Native operation identity, distinct from the later preview/run ID.
    pub id: LocalSyncOperationId,
    /// Exact job selected by the operation.
    pub job_id: LocalSyncJobId,
    /// Additional private native fields.
    #[serde(flatten)]
    pub extra: Extra,
}
/// An explicit control for the currently identified native job operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LocalSyncOperationControl {
    /// Request a pause; read actual state and in-flight effects separately.
    Pause,
    /// Request resumption of the same identified operation.
    Resume,
    /// Request cancellation; this is not rollback or proof of immediate I/O stop.
    Stop,
}
/// A known native control acknowledgement and a separately read status snapshot.
#[derive(Debug)]
#[must_use]
pub struct LocalSyncControlReceipt {
    /// Exact target registration.
    pub job_id: LocalSyncJobId,
    /// Operation checked before and after the command.
    pub operation_id: LocalSyncOperationId,
    /// Caller-selected control.
    pub control: LocalSyncOperationControl,
    /// Actual readback; acknowledgement alone does not promise a target state.
    pub observed: LocalSyncStatus,
}
/// Actual native transfer counters. Reported bytes are not durable file proof.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalSyncProgress {
    /// Reported start time, when present.
    pub started: Option<String>,
    /// Reported planned bytes, when known.
    pub planned_bytes: Option<u64>,
    /// Reported planned action count, when known.
    pub planned_actions: Option<u64>,
    /// Reported finished actions; not inferred from missing values.
    pub finished_actions: Option<u64>,
    /// Reported finished files.
    pub finished_files: Option<u64>,
    /// Native transfer counter; it may include work that is later cancelled.
    pub bytes_transferred: Option<u64>,
    /// Current private path and future native progress values.
    #[serde(flatten)]
    pub extra: Extra,
}

/// A point-in-time native job state. Unknown state/progress fields remain intact.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalSyncStatus {
    /// Exact native job identity.
    pub job_id: LocalSyncJobId,
    /// Actual native state; it is not normalized into an invented success.
    pub state: String,
    /// Native operation identity. Missing/null/empty native values mean that
    /// no operation identity has been assigned, not that work completed.
    #[serde(default, deserialize_with = "optional_operation")]
    pub operation_id: Option<LocalSyncOperationId>,
    /// Native error text, private and not printed by Debug.
    pub last_error: Option<String>,
    /// Actual native execution counters, when supplied.
    pub summary: Option<LocalSyncSummary>,
    /// Actual native progress without inferring transferred or durable bytes.
    pub progress: Option<LocalSyncProgress>,
    /// Whether the latest native run was cancelled, when reported.
    pub last_run_cancelled: Option<bool>,
    /// Native counts, watch state and future metadata.
    #[serde(flatten)]
    pub extra: Extra,
}
/// A completed native preview snapshot. Expiry and external writers can still
/// invalidate it; starting or reading it does not change source/target data.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalSyncPreview {
    /// Exact preview identity needed by a separately explicit run.
    pub id: LocalSyncPreviewId,
    /// Registration that was analyzed.
    pub job_id: LocalSyncJobId,
    /// Operation that produced this snapshot.
    pub operation_id: LocalSyncOperationId,
    /// Total native preview actions; zero is a known empty preview.
    pub count: u64,
    /// Native RFC3339 expiry text; no controller clock substitution occurs.
    pub expires_at: String,
    /// Native scan issue count, separate from action count.
    pub scan_issue_count: u64,
    /// Native per-action totals and future fields.
    #[serde(flatten)]
    pub extra: Extra,
}
/// One native preview action, preserving untrusted path/kind/direction metadata.
#[derive(Deserialize)]
pub struct LocalSyncAction {
    /// Exact numeric action ID; zero is valid.
    pub id: u64,
    /// Native volume-relative path, never opened on the controller.
    pub path: String,
    /// Native action kind, retaining future values.
    pub kind: String,
    /// Optional source side, such as `a` or `b`.
    pub from: Option<String>,
    /// Optional destination side.
    pub to: Option<String>,
    /// Private metadata, including source/target snapshots and conflict details.
    #[serde(flatten)]
    pub extra: Extra,
}
/// Actual native execution summary; successful HTTP does not imply zero failures.
#[derive(Clone, Debug, Deserialize)]
pub struct LocalSyncSummary {
    /// Actual completed native actions.
    pub completed: u64,
    /// Actual failed native actions.
    pub failed: u64,
    /// Actual skipped native actions.
    pub skipped: u64,
}
/// A run receipt or later snapshot. Check the native finished timestamp and
/// summary separately; acknowledgement is not a completed-data receipt.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalSyncRun {
    /// Exact execution identity used for paged results.
    pub id: LocalSyncRunId,
    /// Registration being executed.
    pub job_id: LocalSyncJobId,
    /// Native start timestamp.
    pub started: String,
    /// Native finish timestamp; the native zero time means unfinished.
    pub finished: String,
    /// Native action count, with no SDK assertion that every action succeeded.
    pub count: u64,
    /// Actual success/failure/skip counters.
    pub summary: LocalSyncSummary,
    /// Whether this native run was cancelled, when explicitly reported.
    pub cancelled: Option<bool>,
    /// Native execution error, when reported in a complete run record. This is
    /// data about failed work, not an API-request error or a success guarantee.
    /// Debug omits this private text; inspect it alongside summary/cancelled.
    pub error: Option<String>,
    /// Native error/stopped fields and future metadata.
    #[serde(flatten)]
    pub extra: Extra,
}
/// One native execution result; private errors and unmodeled fields remain intact.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalSyncActionResult {
    /// Exact action ID, including zero.
    pub action_id: u64,
    /// Native relative path; no controller filesystem access occurs.
    pub path: String,
    /// Native action kind.
    pub kind: String,
    /// Actual transferred byte count if reported; absent is not zero.
    pub bytes: Option<u64>,
    /// Direction, elapsed time, failure text and future metadata.
    #[serde(flatten)]
    pub extra: Extra,
}
/// One native storage-directory entry, distinct from a file-manager volume path.
#[derive(Deserialize)]
pub struct StorageEntry {
    /// Native logical slash-separated path.
    pub path: String,
    /// Actual directory classification.
    pub directory: bool,
    /// Native signed size. FTP directories can report -1 for unknown; this is
    /// preserved rather than changed to zero or an invented byte count.
    pub size: i64,
    /// Native modification timestamp text.
    pub modified: String,
    /// Future private metadata.
    #[serde(flatten)]
    pub extra: Extra,
}
/// One bounded native storage listing. No absent listing becomes an empty success.
#[derive(Deserialize)]
pub struct StorageDirectory {
    /// Exact native logical subpath.
    pub path: String,
    /// Actual entries returned for this listing.
    pub entries: Vec<StorageEntry>,
    /// Additional private native fields.
    #[serde(flatten)]
    pub extra: Extra,
}
/// Exact capabilities reported by one native endpoint probe. Protocol effect
/// acceptance is separate; these flags do not implement SDK fallback operations.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StorageProbe {
    /// Native permission support claim.
    pub file_permissions: bool,
    /// Native timestamp precision label, without SDK unit conversion.
    pub time_precision: String,
    /// Native move support claim.
    pub r#move: bool,
    /// Native atomic-replacement support claim, not an SDK transaction promise.
    pub atomic_replace: bool,
    /// Native modification-time preservation claim.
    pub preserves_mod_time: bool,
    /// Unknown private native fields.
    #[serde(flatten)]
    pub extra: Extra,
}
/// Actual native history page. Native action history is independent of file versions.
#[derive(Deserialize)]
pub struct LocalSyncHistory {
    /// Native total row count, not just this page's length.
    pub total: u64,
    /// Returned native history records.
    pub records: Vec<LocalSyncHistoryRecord>,
    /// Future private native fields.
    #[serde(flatten)]
    pub extra: Extra,
}
/// One native operation-history record, preserving its exact target path and time.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalSyncHistoryRecord {
    /// Job that produced this history row.
    pub job_id: LocalSyncJobId,
    /// Native relative path.
    pub path: String,
    /// Native affected side.
    pub side: String,
    /// Native action kind.
    pub action: String,
    /// Native timestamp text.
    pub time: String,
    /// Unknown private native fields.
    #[serde(flatten)]
    pub extra: Extra,
}

macro_rules! private_debug {
    ($($ty:ty),+ $(,)?) => { $(impl fmt::Debug for $ty {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct(stringify!($ty)).finish_non_exhaustive()
        }
    })+ };
}
private_debug!(
    LocalSyncHealth,
    LocalSyncJob,
    LocalSyncConfiguration,
    LocalSyncSelectionSummary,
    LocalSyncConflictResolution,
    LocalSyncJobPatch,
    LocalSyncJobUpdate,
    LocalSyncJobRemoval,
    LocalSyncMarkerRepair,
    LocalSyncOperation,
    LocalSyncStatus,
    LocalSyncProgress,
    LocalSyncPreview,
    LocalSyncAction,
    LocalSyncRun,
    LocalSyncActionResult,
    StorageEntry,
    StorageDirectory,
    StorageProbe,
    LocalSyncHistory,
    LocalSyncHistoryRecord
);

pub(crate) fn invalid(reason: &'static str) -> Error {
    Error::InvalidInput {
        reason,
        issue: crate::InputIssue::Format,
        context: crate::ErrorContext::request(
            "validate Local Sync input",
            crate::ErrorStage::Validate,
        ),
    }
}
fn optional_operation<'de, D: Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<LocalSyncOperationId>, D::Error> {
    let value = Option::<String>::deserialize(d)?;
    value
        .filter(|v| !v.is_empty())
        .as_deref()
        .map(LocalSyncOperationId::parse)
        .transpose()
        .map_err(|_| serde::de::Error::custom("invalid Local Sync operation identity"))
}
fn job_group(value: &str) -> Result<()> {
    if value.is_empty() {
        return Err(invalid("Local Sync requires a nonempty group name"));
    }
    checked_text(value)
}
fn checked_text(value: &str) -> Result<()> {
    storage_bound(
        value,
        MAX_STORAGE_TEXT_BYTES,
        LimitResource::InputBytes,
        StorageTarget::backend_context(),
    )?;
    if value.chars().any(char::is_control) {
        Err(invalid(
            "Local Sync label/group exceeds its bound or contains controls",
        ))
    } else {
        Ok(())
    }
}
fn job_label(value: &str) -> Result<()> {
    checked_text(value)?;
    if value.trim().is_empty() {
        return Err(invalid(
            "Local Sync requires an explicit nonempty job label",
        ));
    }
    Ok(())
}
fn watch_interval(minutes: u32) -> Result<()> {
    if minutes > 525600 {
        Err(invalid("native watch full-check minutes exceed 525600"))
    } else {
        Ok(())
    }
}

fn parallel_operations(operations: u8) -> Result<()> {
    if (1..=32).contains(&operations) {
        Ok(())
    } else {
        Err(invalid("native file operations must be 1 through 32"))
    }
}
fn validate_ignore_lines<'a>(lines: impl ExactSizeIterator<Item = Option<&'a str>>) -> Result<()> {
    let check = |size, limit, resource| {
        if size > limit {
            return Err(Error::LimitExceeded {
                resource,
                limit,
                context: crate::ErrorContext::request(
                    "validate Local Sync ignore lines",
                    crate::ErrorStage::Validate,
                ),
            });
        }
        Ok(())
    };
    check(lines.len(), 1024, LimitResource::InputItems)?;
    let mut total = 0;
    for line in lines {
        let line = line.ok_or_else(|| invalid("invalid ignore rule"))?;
        check(line.len(), 4096, LimitResource::InputBytes)?;
        total += line.len() + 1;
        check(total, 65536, LimitResource::InputBytes)?;
        if line.contains(['\0', '\r', '\n']) || line.split_whitespace().next() == Some("#include") {
            return Err(invalid(
                "Local Sync ignore rules contain invalid text or unsupported include files",
            ));
        }
    }
    Ok(())
}

impl LocalSyncJobPatch {
    /// Count selected native fields after expanding the policy choices.
    pub fn selected_field_count(&self) -> usize {
        usize::from(self.label.is_some())
            + usize::from(self.group.selected().is_some())
            + usize::from(self.enabled.is_some())
            + usize::from(self.side_a.is_some())
            + usize::from(self.side_b.is_some())
            + self.settings.len()
    }
    /// Return whether no field has been selected.
    pub fn is_empty(&self) -> bool {
        self.selected_field_count() == 0
    }
    /// Remove the current group.
    pub fn clear_group(mut self) -> Self {
        self.group = GroupChange::Clear;
        self
    }
}

/// A remote storage URI validated for one explicit protocol.
#[derive(Clone)]
pub struct StorageRemoteUri {
    protocol: StorageProtocol,
    uri: String,
}
impl std::fmt::Debug for StorageRemoteUri {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "StorageRemoteUri({})",
            crate::internal::redact::REDACTED_MARKER
        )
    }
}
impl StorageRemoteUri {
    /// Validate the authority, scheme and encoded length without contacting the host.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the URI is invalid for the selected storage protocol. Returns
    /// `LimitExceeded` when input exceeds its size budget.
    pub fn parse(protocol: StorageProtocol, value: &str) -> Result<Self> {
        let context = || crate::error::context!("StorageRemoteUri::parse", Validate, Some("value"));
        let schemes: &[&str] = match protocol {
            StorageProtocol::Sftp => &["sftp"],
            StorageProtocol::Ftp => &["ftp"],
            StorageProtocol::Smb => &["smb"],
            StorageProtocol::WebDav => &["http", "https"],
        };
        let url = crate::core::validated_url(value, schemes, context())?;
        if url.query().is_some() || url.fragment().is_some() {
            return Err(Error::InvalidInput {
                reason: "storage destinations cannot contain a query or fragment",
                issue: crate::InputIssue::Forbidden,
                context: context(),
            });
        }
        Ok(Self {
            protocol,
            uri: url.into(),
        })
    }
    /// Borrow the normalized URI, which may contain a private path.
    pub fn as_str(&self) -> &str {
        &self.uri
    }
}
/// Use the engine default or specify a positive connection timeout.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub enum NativeTimeoutOverride {
    /// Let the engine choose the timeout.
    NativeDefault,
    /// Override the timeout in whole seconds.
    Seconds(std::num::NonZeroU16),
}
impl NativeTimeoutOverride {
    /// Return the native timeout value, using zero for the engine default.
    pub fn wire(self) -> u16 {
        match self {
            Self::NativeDefault => 0,
            Self::Seconds(seconds) => seconds.get(),
        }
    }
}
/// Select exactly one source for an SFTP private key.
#[derive(Clone)]
#[non_exhaustive]
pub enum SftpPrivateKey {
    /// Read a key from a path on the target.
    File(TargetPath),
    /// Supply private PEM text directly.
    InlinePem(String),
}
impl std::fmt::Debug for SftpPrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "SftpPrivateKey({})",
            crate::internal::redact::REDACTED_MARKER
        )
    }
}
/// Backend settings checked when constructing a storage target.
#[derive(Clone)]
#[non_exhaustive]
pub enum StorageBackend {
    /// A filesystem path on the target.
    Basic(TargetPath),
    /// SFTP connection and key settings.
    Sftp {
        /// Destination for this protocol.
        uri: StorageRemoteUri,
        /// Optional private key source.
        key: Option<SftpPrivateKey>,
        /// Optional SFTP channel count from 1 through 256.
        channels: Option<u16>,
        /// Optional compression preference.
        compression: Option<bool>,
        /// Explicit native insecure TLS override.
        insecure_tls: Option<bool>,
    },
    /// An FTP destination.
    Ftp(StorageRemoteUri),
    /// SMB authentication settings.
    Smb {
        /// Destination for this protocol.
        uri: StorageRemoteUri,
        /// Optional guest access preference.
        guest: Option<bool>,
        /// Optional SMB domain.
        domain: Option<String>,
    },
    /// An HTTP or HTTPS WebDAV destination.
    WebDav {
        /// Destination for this protocol.
        uri: StorageRemoteUri,
        /// Explicit native insecure TLS override.
        insecure_tls: Option<bool>,
    },
}
/// Validated storage settings for a Local Sync operation.
#[derive(Clone)]
pub struct StorageTarget(StorageEndpoint);
impl std::fmt::Debug for StorageTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "StorageTarget({})",
            crate::internal::redact::REDACTED_MARKER
        )
    }
}
impl StorageTarget {
    /// Validate backend options and a transfer count from 1 through 32.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the backend settings are incompatible or the transfer count is
    /// outside 1 through 32.
    pub fn new(
        backend: StorageBackend,
        transfers: u16,
        timeout: NativeTimeoutOverride,
    ) -> Result<Self> {
        let invalid_backend = |error| crate::core::validation_at(error, Self::backend_context());
        let endpoint = Self::build_endpoint(backend)
            .map_err(invalid_backend)?
            .parallel_transfers(transfers)
            .map_err(|error| {
                let context =
                    crate::error::context!("StorageTarget::new", Validate, Some("transfers"));
                match error {
                    Error::InvalidInput { reason, .. } => Error::InvalidInput {
                        reason,
                        issue: crate::InputIssue::OutOfRange,
                        context,
                    },
                    other => crate::core::validation_at(other, context),
                }
            })?
            .connection_timeout_seconds(timeout.wire());
        Self::validate_fields(&endpoint).map_err(invalid_backend)?;
        Ok(Self(endpoint))
    }

    fn build_endpoint(backend: StorageBackend) -> Result<StorageEndpoint> {
        fn remote(uri: StorageRemoteUri, protocol: StorageProtocol) -> Result<StorageEndpoint> {
            if uri.protocol != protocol {
                return Err(Error::InvalidInput {
                    reason: "storage backend and URI protocol differ",
                    issue: crate::InputIssue::Incompatible,
                    context: StorageTarget::backend_context(),
                });
            }
            StorageEndpoint::remote(protocol, uri.as_str())
        }
        let endpoint = match backend {
            StorageBackend::Basic(path) => StorageEndpoint::checked_local(path)?,
            StorageBackend::Ftp(uri) => remote(uri, StorageProtocol::Ftp)?,
            StorageBackend::Smb { uri, guest, domain } => {
                let mut endpoint = remote(uri, StorageProtocol::Smb)?;
                if let Some(value) = guest {
                    endpoint = endpoint.smb_guest(value)?;
                }
                if let Some(value) = domain {
                    endpoint = endpoint.checked_domain(value)?;
                }
                endpoint
            }
            StorageBackend::WebDav { uri, insecure_tls } => {
                let mut endpoint = remote(uri, StorageProtocol::WebDav)?;
                if let Some(value) = insecure_tls {
                    endpoint = endpoint.insecure_tls(value)?;
                }
                endpoint
            }
            StorageBackend::Sftp {
                uri,
                key,
                channels,
                compression,
                insecure_tls,
            } => {
                let mut endpoint = remote(uri, StorageProtocol::Sftp)?;
                if let Some(value) = channels {
                    endpoint = endpoint.sftp_channels(value).map_err(|error| match error {
                        Error::InvalidInput { reason, .. } => Self::range_error(reason),
                        other => other,
                    })?;
                }
                if let Some(value) = compression {
                    endpoint = endpoint.sftp_compression(value)?;
                }
                if let Some(value) = insecure_tls {
                    endpoint = endpoint.insecure_tls(value)?;
                }
                match key {
                    Some(SftpPrivateKey::File(path)) => endpoint.checked_private_key_file(path)?,
                    Some(SftpPrivateKey::InlinePem(pem)) => {
                        endpoint.checked_private_key_pem(pem)?
                    }
                    None => endpoint,
                }
            }
        };
        Ok(endpoint)
    }
    /// Set remote credentials without including their values in diagnostics.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if these credentials are incompatible with the selected backend.
    pub fn credentials(self, user: &str, password: &str) -> Result<Self> {
        self.0
            .with_credentials(user, password)
            .map(Self)
            .map_err(|error| {
                let context = match error.location().parameter() {
                    Some("password") => crate::error::context!(
                        "StorageTarget::credentials",
                        Validate,
                        Some("password")
                    ),
                    _ => {
                        crate::error::context!("StorageTarget::credentials", Validate, Some("user"))
                    }
                };
                crate::core::validation_at(error, context)
            })
    }
    /// Borrow the endpoint, including any private options.
    pub fn endpoint(&self) -> &StorageEndpoint {
        &self.0
    }
    /// Validate and copy an observed endpoint for the selected path syntax.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` when the saved settings cannot be used as writable input for the
    /// selected target.
    pub fn from_snapshot(snapshot: &StorageEndpoint, style: PathStyle) -> Result<Self> {
        Self::validate_endpoint(snapshot, style).map_err(|error| {
            let context = if snapshot
                .input_style
                .is_some_and(|supplied| supplied != style)
            {
                crate::error::context!("StorageTarget::from_snapshot", Validate, Some("style"))
            } else {
                crate::error::context!("StorageTarget::from_snapshot", Validate, Some("snapshot"))
            };
            crate::core::validation_at(error, context)
        })?;
        let mut endpoint = snapshot.clone();
        if endpoint.filesystem_type() == "basic" {
            endpoint.input_style = Some(style);
        }
        Ok(Self(endpoint))
    }
    fn backend_context() -> crate::ErrorContext {
        crate::error::context!("StorageTarget::new", Validate, Some("backend"))
    }

    fn range_error(reason: &'static str) -> Error {
        Error::InvalidInput {
            reason,
            issue: InputIssue::OutOfRange,
            context: Self::backend_context(),
        }
    }

    fn validate_endpoint(snapshot: &StorageEndpoint, style: PathStyle) -> Result<()> {
        snapshot.validate_style(style)?;
        if !(1..=MAX_TRANSFERS).contains(&snapshot.transfers) {
            return Err(Self::range_error(
                "storage transfer count must be 1 through 32",
            ));
        }
        let kind = snapshot.filesystem_type();
        let protocol = match kind {
            "basic" => None,
            "sftp" => Some(StorageProtocol::Sftp),
            "ftp" => Some(StorageProtocol::Ftp),
            "smb" => Some(StorageProtocol::Smb),
            "webdav" => Some(StorageProtocol::WebDav),
            _ => return Err(invalid("unsupported storage protocol")),
        };
        if let Some(protocol) = protocol {
            StorageRemoteUri::parse(protocol, snapshot.uri())?;
        } else {
            storage_bound(
                snapshot.uri(),
                limits::MAX_TARGET_PATH_BYTES,
                LimitResource::PathBytes,
                Self::backend_context(),
            )?;
            TargetPath::remote(style, snapshot.uri())?;
        }
        Self::validate_fields(snapshot)
    }

    fn validate_fields(snapshot: &StorageEndpoint) -> Result<()> {
        let kind = snapshot.filesystem_type();
        for (key, value) in &snapshot.extra {
            let text = |limit, resource| -> Result<&str> {
                let text = value
                    .as_str()
                    .ok_or_else(|| invalid("expected a storage string"))?;
                storage_bound(text, limit, resource, Self::backend_context())?;
                if text.contains('\0') {
                    return Err(invalid("storage field contains NUL"));
                }
                Ok(text)
            };
            let number = |min: u16, max: u16| -> Result<bool> {
                if !value.is_i64() && !value.is_u64() {
                    return Ok(false);
                }
                if !value
                    .as_u64()
                    .is_some_and(|n| (u64::from(min)..=u64::from(max)).contains(&n))
                {
                    return Err(Self::range_error(
                        "storage backend number is outside its range",
                    ));
                }
                Ok(true)
            };
            let valid = match key.as_str() {
                "connectTimeoutSec" => number(0, u16::MAX)?,
                "user" if kind != "basic" => {
                    !text(MAX_STORAGE_TEXT_BYTES, LimitResource::CredentialBytes)?.is_empty()
                }
                "password" if kind != "basic" => {
                    text(MAX_SECRET_BYTES, LimitResource::CredentialBytes)?;
                    true
                }
                "insecureTls" if matches!(kind, "sftp" | "webdav") => value.is_boolean(),
                "sftpChannels" if kind == "sftp" => number(1, MAX_SFTP_CHANNELS)?,
                "enableCompression" if kind == "sftp" => value.is_boolean(),
                "privateKey" if kind == "sftp" => {
                    !text(MAX_SECRET_BYTES, LimitResource::CredentialBytes)?.is_empty()
                }
                "guest" if kind == "smb" => value.is_boolean(),
                "domain" if kind == "smb" => {
                    !text(MAX_STORAGE_TEXT_BYTES, LimitResource::InputBytes)?
                        .chars()
                        .any(char::is_control)
                }
                _ => false,
            };
            if !valid {
                return Err(invalid("invalid or unsupported storage backend field"));
            }
        }
        Ok(())
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SelectedJobFields<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    label: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    group: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    side_a: Option<&'a StorageEndpoint>,
    #[serde(skip_serializing_if = "Option::is_none")]
    side_b: Option<&'a StorageEndpoint>,
    #[serde(flatten)]
    settings: &'a Extra,
}

impl LocalSyncJobPatch {
    /// Replace side A.
    pub fn target_a(mut self, target: StorageTarget) -> Self {
        self.side_a = Some(target.0);
        self
    }
    /// Replace side B.
    pub fn target_b(mut self, target: StorageTarget) -> Self {
        self.side_b = Some(target.0);
        self
    }
    /// Select the timezone for the native schedule.
    pub fn schedule_timezone(mut self, timezone: ScheduleTimezone) -> Self {
        self.settings
            .insert("scheduleTimezone".into(), timezone.0.into());
        self
    }
    /// Check the selected fields before reading the target configuration.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for an invalid field selection or incompatible values.
    pub fn validate(&self) -> Result<()> {
        self.validate_fields().map_err(|error| {
            crate::core::validation_at(
                error,
                crate::error::context!("LocalSyncJobPatch::validate", Validate),
            )
        })
    }
    fn validate_fields(&self) -> Result<()> {
        if self.is_empty() {
            return Err(invalid("select at least one job field"));
        }
        let selected = SelectedJobFields {
            label: self.label.as_deref(),
            group: self.group.selected(),
            enabled: self.enabled,
            side_a: self.side_a.as_ref(),
            side_b: self.side_b.as_ref(),
            settings: &self.settings,
        };
        if let Some(label) = &self.label {
            job_label(label)?;
        }
        if let GroupChange::Set(group) = &self.group {
            job_group(group)?;
        }
        if let Some(lines) = self.settings.get("ignoreLines") {
            let lines = lines
                .as_array()
                .ok_or_else(|| invalid("invalid ignore rules"))?;
            validate_ignore_lines(lines.iter().map(serde_json::Value::as_str))?;
        }
        if let Some(operations) = self
            .settings
            .get("parallelFileOps")
            .and_then(serde_json::Value::as_u64)
        {
            parallel_operations(operations as u8)?;
        }
        if let Some(minutes) = self
            .settings
            .get("watchCheckIntervalMin")
            .and_then(serde_json::Value::as_u64)
        {
            watch_interval(minutes as u32)?;
        }
        if let Some(mode) = self
            .settings
            .get("mode")
            .and_then(serde_json::Value::as_str)
        {
            self.validate_mode(
                mode,
                self.settings
                    .get("deleteExtraneous")
                    .is_some_and(|value| value == true),
            )?;
        }
        crate::admin::preferences::validate_patch_budget(&selected)
    }
    pub(crate) fn validate_for_target(&self, style: PathStyle) -> Result<()> {
        self.validate()?;
        for endpoint in [&self.side_a, &self.side_b].into_iter().flatten() {
            StorageTarget::validate_endpoint(endpoint, style)?;
        }
        Ok(())
    }
    fn validate_mode(&self, mode: &str, delete: bool) -> Result<()> {
        match mode {
            "bisync" if !delete => Ok(()),
            "mirror_a_to_b" | "mirror_b_to_a" if !self.settings.contains_key("conflictPolicy") => {
                Ok(())
            }
            _ => Err(invalid(
                "incompatible Local Sync direction, deletion or conflict policy",
            )),
        }
    }
    // Both update paths can check the exact body after overlaying selected fields.
    pub(crate) fn validate_merged_body(
        &self,
        body: &serde_json::Value,
        style: PathStyle,
    ) -> Result<()> {
        let job = LocalSyncJob::deserialize(body)
            .map_err(|_| invalid("invalid merged Local Sync job"))?;
        self.validate_merged(&job, style)
    }
    // Run after merging into the fresh job under the mutation lock, before PUT.
    pub(crate) fn validate_merged(&self, job: &LocalSyncJob, style: PathStyle) -> Result<()> {
        for endpoint in [&job.side_a, &job.side_b] {
            StorageTarget::from_snapshot(endpoint, style)?;
        }
        if self.selects_mirror() && job.extra.contains_key("conflictPolicy") {
            return Err(invalid("mirror jobs cannot retain a conflict policy"));
        }
        self.validate_mode(&job.mode, job.delete_extraneous)
    }

    pub(crate) fn selects_mirror(&self) -> bool {
        matches!(
            self.settings
                .get("mode")
                .and_then(serde_json::Value::as_str),
            Some("mirror_a_to_b" | "mirror_b_to_a")
        )
    }
}
impl std::fmt::Debug for StorageBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "StorageBackend({})",
            crate::internal::redact::REDACTED_MARKER
        )
    }
}

/// A bounded page whose exclusive end fits a native offset.
#[derive(Clone, Copy)]
#[non_exhaustive]
pub struct OffsetPage {
    offset: u64,
    limit: crate::core::PageSize,
}
impl OffsetPage {
    /// Request up to `limit` rows starting at the zero-based `offset`.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the requested page exceeds the native offset range.
    pub fn new(offset: u64, limit: crate::core::PageSize) -> Result<Self> {
        offset
            .checked_add(u64::from(limit.get()))
            .ok_or_else(|| Error::InvalidInput {
                reason: "page end overflows the offset range",
                issue: crate::InputIssue::OutOfRange,
                context: crate::error::context!("OffsetPage::new", Validate, Some("offset")),
            })?;
        Ok(Self { offset, limit })
    }
    /// First record offset.
    pub fn offset(self) -> u64 {
        self.offset
    }
    /// Maximum records to return.
    pub fn limit(self) -> crate::core::PageSize {
        self.limit
    }
}

/// The queue to which an event budget applies.
#[derive(Clone, Copy, Eq, PartialEq)]
#[non_exhaustive]
pub enum EventBuffer {
    /// Management or Local-API index queue.
    Management,
    /// Shared folder observation ring.
    SharedRing,
    /// Local Sync batch buffer.
    LocalSync,
}
/// A validated byte limit for one event buffer.
#[derive(Clone, Copy)]
#[non_exhaustive]
pub struct EventByteBudget {
    buffer: EventBuffer,
    bytes: usize,
}
impl EventByteBudget {
    /// Set a byte limit for the chosen event buffer, independently of its item count.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` below 64 KiB or `LimitExceeded` above 32 MiB for a shared ring or
    /// 16 MiB for either stream.
    pub fn new(buffer: EventBuffer, bytes: usize) -> Result<Self> {
        let range = match buffer {
            EventBuffer::Management => {
                limits::MIN_EVENT_BYTE_BUDGET..=limits::MAX_EVENT_BYTE_BUDGET
            }
            EventBuffer::SharedRing => {
                limits::MIN_SHARED_RING_BYTES..=limits::MAX_SHARED_RING_BYTES
            }
            EventBuffer::LocalSync => {
                limits::MIN_LOCAL_SYNC_EVENT_BYTES..=limits::MAX_LOCAL_SYNC_EVENT_BYTES
            }
        };
        if bytes > *range.end() {
            return Err(Error::LimitExceeded {
                resource: LimitResource::EventBytes,
                limit: *range.end(),
                context: crate::error::context!("EventByteBudget::new", Validate, Some("bytes")),
            });
        }
        if !range.contains(&bytes) {
            return Err(Error::InvalidInput {
                reason: "event byte budget is below the minimum",
                issue: InputIssue::OutOfRange,
                context: crate::error::context!("EventByteBudget::new", Validate, Some("bytes")),
            });
        }
        Ok(Self { buffer, bytes })
    }
    /// Use 8 MiB for the shared ring or 4 MiB for either stream.
    pub fn default_for(buffer: EventBuffer) -> Self {
        let bytes = match buffer {
            EventBuffer::Management => limits::DEFAULT_EVENT_BYTE_BUDGET,
            EventBuffer::SharedRing => limits::DEFAULT_SHARED_RING_BYTES,
            EventBuffer::LocalSync => limits::DEFAULT_LOCAL_SYNC_EVENT_BYTES,
        };
        Self { buffer, bytes }
    }
    /// Return the byte count only for the intended buffer.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if this `EventByteBudget` belongs to a different buffer.
    pub fn bytes_for(self, buffer: EventBuffer) -> Result<usize> {
        if buffer != self.buffer {
            return Err(Error::invalid_input(
                "event budget belongs to a different buffer",
                crate::error::context!("EventByteBudget::bytes_for", Validate, Some("buffer")),
            ));
        }
        Ok(self.bytes)
    }
}

/// Queue, polling and recovery bounds independent of stream identity.
#[derive(Clone, Default)]
#[non_exhaustive]
pub struct EventStreamPolicy(crate::EventOptions);
impl EventStreamPolicy {
    /// Set the management or index queue byte budget.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if this `EventByteBudget` belongs to a different buffer.
    pub fn budget(self, budget: EventByteBudget) -> Result<Self> {
        self.0
            .max_queue_bytes(budget.bytes_for(EventBuffer::Management).map_err(|error| {
                crate::core::validation_at(
                    error,
                    crate::error::context!("EventStreamPolicy::budget", Validate, Some("budget")),
                )
            })?)
            .map(Self)
    }
    /// Allow 1 through 1024 queued items.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` outside 1 through 1,024 items.
    pub fn queue_capacity(self, capacity: usize) -> Result<Self> {
        self.0.queue_capacity(capacity).map(Self)
    }
    /// Request 1 through 256 events at once.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` outside 1 through 256 events.
    pub fn batch_limit(self, limit: usize) -> Result<Self> {
        self.0.batch_limit(limit).map(Self)
    }
    /// Poll every 10 ms through 60 seconds.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` outside 10 ms through 60 s.
    pub fn poll_interval(self, interval: crate::core::NonZeroTimeout) -> Result<Self> {
        self.0.poll_interval(interval.as_duration()).map(Self)
    }
    /// Allow at most 64 attempts. Zero disables recovery.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` outside 0 through 64 attempts.
    pub fn reconnect_attempts(self, attempts: u16) -> Result<Self> {
        self.0.reconnect_attempts(attempts).map(Self)
    }
    /// Delay recovery by 10 ms through 60 seconds.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` outside 10 ms through 60 s.
    pub fn reconnect_delay(self, delay: crate::core::NonZeroTimeout) -> Result<Self> {
        self.0.reconnect_delay(delay.as_duration()).map(Self)
    }
    pub(crate) fn into_options(self) -> crate::EventOptions {
        self.0
    }
}

/// A management buffer and its optional source-bound resume position.
#[derive(Clone)]
#[non_exhaustive]
pub struct ManagementEventSource {
    source: crate::EventSource,
    cursor: Option<crate::EventCursor>,
}
impl Default for ManagementEventSource {
    fn default() -> Self {
        Self {
            source: crate::EventSource::Standard,
            cursor: None,
        }
    }
}
impl ManagementEventSource {
    /// Start at the current head with `None` or resume a matching source with
    /// `Some(cursor)`. Subscription also checks the device identity.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the source selects the Local API or the cursor does not match
    /// the chosen source. Returns `LimitExceeded` when input exceeds its size budget.
    pub fn new(source: crate::EventSource, cursor: Option<crate::EventCursor>) -> Result<Self> {
        if matches!(source, crate::EventSource::LocalIndex(_)) {
            return Err(Error::invalid_input(
                "local index requires a Local API subscription",
                crate::error::context!("ManagementEventSource::new", Validate, Some("source")),
            ));
        }
        if let Some(cursor) = &cursor {
            crate::events::validate_cursor(cursor).map_err(|error| {
                crate::core::validation_at(
                    error,
                    crate::error::context!("ManagementEventSource::new", Validate, Some("cursor")),
                )
            })?;
            if cursor.source() != &source {
                return Err(Error::invalid_input(
                    "event cursor belongs to another source",
                    crate::error::context!("ManagementEventSource::new", Validate, Some("cursor")),
                ));
            }
        }
        Ok(Self { source, cursor })
    }
    /// Borrow the selected management buffer.
    pub fn source(&self) -> &crate::EventSource {
        &self.source
    }
    /// Borrow the saved position, if any.
    pub fn cursor(&self) -> Option<&crate::EventCursor> {
        self.cursor.as_ref()
    }
    pub(crate) fn options(self, policy: EventStreamPolicy) -> Result<crate::EventOptions> {
        let options = policy.into_options().source(self.source)?;
        match self.cursor {
            None => Ok(options),
            Some(cursor) => options.resume_from(cursor),
        }
    }
}

/// Native long-poll behavior for Local Sync events.
#[derive(Clone, Copy)]
#[non_exhaustive]
pub enum LocalSyncEventWait {
    /// Return immediately.
    ImmediateZero,
    /// Wait from 1 through 55 seconds.
    Seconds(u8),
}
impl LocalSyncEventWait {
    /// Validate and encode the native wait in seconds.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the wait cannot be encoded in the native range.
    pub fn wire(self) -> Result<u8> {
        match self {
            Self::ImmediateZero => Ok(0),
            Self::Seconds(seconds @ 1..=55) => Ok(seconds),
            Self::Seconds(_) => Err(Error::invalid_input(
                "event wait requires 1 through 55 seconds",
                crate::error::context!("LocalSyncEventWait::wire", Validate, None),
            )),
        }
    }
}
/// Native change watching and periodic full checks.
#[derive(Clone, Copy)]
#[non_exhaustive]
pub enum LocalSyncWatchPolicy {
    /// Disable watching.
    Disabled,
    /// Enable watching with a periodic check interval in minutes.
    Enabled {
        /// Zero disables periodic full checks.
        check_interval_minutes: u32,
    },
}
impl LocalSyncWatchPolicy {
    fn fields(self) -> (bool, u32) {
        match self {
            Self::Disabled => (false, 0),
            Self::Enabled {
                check_interval_minutes,
            } => (true, check_interval_minutes),
        }
    }
}
/// A target-local or explicitly named schedule timezone.
#[derive(Clone)]
#[non_exhaustive]
pub struct ScheduleTimezone(String);
impl ScheduleTimezone {
    /// Use the target engine timezone.
    pub fn target_local() -> Self {
        Self(String::new())
    }
    /// Select a nonempty ASCII timezone name up to 128 bytes.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the supplied timezone name fails validation.
    pub fn named(name: &str) -> Result<Self> {
        storage_bound(
            name,
            128,
            LimitResource::InputBytes,
            crate::error::context!("ScheduleTimezone::named", Validate, Some("name")),
        )?;
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(Error::invalid_input(
                "expected a bounded ASCII timezone name",
                crate::error::context!("ScheduleTimezone::named", Validate, Some("name")),
            ));
        }
        Ok(Self(name.to_owned()))
    }
    /// Borrow the native timezone spelling.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
crate::internal::redact::private_debug!(
    OffsetPage,
    EventBuffer,
    EventByteBudget,
    EventStreamPolicy,
    ManagementEventSource,
    LocalSyncMode,
    LocalSyncEventWait,
    LocalSyncWatchPolicy
);
impl std::fmt::Debug for ScheduleTimezone {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "ScheduleTimezone({})",
            crate::internal::redact::REDACTED_MARKER
        )
    }
}
#[derive(Deserialize)]
#[serde(remote = "crate::LocalSyncRunReceipt", deny_unknown_fields)]
struct WireRunReceipt {
    schema: u16,
    device: crate::DeviceId,
    version_sha256: [u8; 32],
    job: LocalSyncJobId,
    preview: LocalSyncPreviewId,
    run: LocalSyncRunId,
    started: String,
    selection_count: u64,
    preview_count: u64,
    #[serde(default)]
    selection: Option<crate::local_sync_workflows::ReceiptSelection>,
    #[serde(default)]
    generation_sha256: Option<[u8; 32]>,
}

impl crate::LocalSyncRunReceipt {
    fn check_frame(schema: u16, size: usize, context: crate::ErrorContext) -> Result<()> {
        let limit = match schema {
            1 => limits::MAX_LOCAL_SYNC_RECEIPT_V1_BYTES,
            2 => limits::MAX_LOCAL_SYNC_RECEIPT_V2_BYTES,
            _ => return Err(invalid("unknown Local Sync receipt version")),
        };
        crate::internal::validate::bounded(
            size,
            limit,
            "Local Sync receipt exceeds its version limit",
        )
        .map_err(|failure| {
            crate::core::bounded_input(
                failure,
                LimitResource::ReceiptBytes,
                crate::InputIssue::OutOfRange,
                context,
            )
        })
    }
    pub(crate) fn decode_bounded(bytes: &[u8]) -> Result<Self> {
        Self::check_frame(
            2,
            bytes.len(),
            crate::error::context!("LocalSyncRunReceipt::decode", Validate, Some("bytes")),
        )?;
        let mut decoder = serde_json::Deserializer::from_slice(bytes);
        let receipt = WireRunReceipt::deserialize(&mut decoder)
            .map_err(|_| invalid("invalid Local Sync receipt wire format"))?;
        decoder
            .end()
            .map_err(|_| invalid("unexpected data after Local Sync receipt"))?;
        Self::check_frame(
            receipt.schema,
            bytes.len(),
            crate::error::context!("LocalSyncRunReceipt::decode", Validate, Some("bytes")),
        )?;
        receipt.verify()?;
        Ok(receipt)
    }
    pub(crate) fn encode_bounded(&self) -> Result<Vec<u8>> {
        self.verify()?;
        let bytes = serde_json::to_vec(self).map_err(|source| crate::Error::EncodingFailed {
            source: crate::OpaqueError::new(source, crate::ErrorCategory::LocalSystem),
            context: crate::error::context!("LocalSyncRunReceipt::encode", Persist),
        })?;
        Self::check_frame(
            self.schema,
            bytes.len(),
            crate::error::context!("LocalSyncRunReceipt::encode", Persist),
        )?;
        Ok(bytes)
    }
}

#[test]
fn storage_projection_checks_the_complete_merged_job() -> Result<()> {
    let style = PathStyle::Unix;
    let mut job: LocalSyncJob = serde_json::from_value(serde_json::json!({
    "jobId":"job","label":"test","sideA":{"fsType":"basic","uri":"/a","transfers":2},
    "sideB":{"fsType":"sftp","uri":"sftp://host:0/path","transfers":4},
    "mode":"mirror_a_to_b","enabled":false,"syncOnStartup":false,"deleteExtraneous":true
    }))
    .unwrap();
    let patch = LocalSyncJobPatch::default().clear_group();
    assert_eq!(patch.selected_field_count(), 1);
    patch.validate_for_target(style)?;
    assert!(patch.validate_merged(&job, style).is_err());
    job.side_b.uri = "sftp://host/path".into();
    patch.validate_merged_body(&serde_json::to_value(&job).unwrap(), style)?;
    job.side_a.extra.insert("guest".into(), false.into());
    assert!(patch.validate_merged(&job, style).is_err());
    job.side_a.extra.clear();
    job.mode = "bisync".into();
    assert!(patch.validate_merged(&job, style).is_err());
    let patch = patch.mode(LocalSyncMode::Bidirectional {
        conflict_policy: LocalSyncConflictPolicy::Manual,
    });
    assert_eq!(patch.settings["deleteExtraneous"], false);
    job.delete_extraneous = false;
    patch.validate_merged(&job, style)?;
    let mirror = patch.mode(LocalSyncMode::MirrorAToB {
        delete_extraneous: true,
    });
    assert!(!mirror.settings.contains_key("conflictPolicy"));
    assert_eq!(mirror.settings["deleteExtraneous"], true);
    let two_way = mirror.mode(LocalSyncMode::Bidirectional {
        conflict_policy: LocalSyncConflictPolicy::Manual,
    });
    assert_eq!(two_way.settings["deleteExtraneous"], false);
    two_way.validate()?;
    Ok(())
}

#[test]
fn storage_backend_options_stay_protocol_specific() -> Result<()> {
    let style = PathStyle::Unix;
    let timeout = NativeTimeoutOverride::Seconds(std::num::NonZeroU16::MIN);
    let basic = StorageBackend::Basic(TargetPath::remote(style, "/data")?);
    for count in [0, 33] {
        assert!(StorageTarget::new(basic.clone(), count, timeout).is_err());
    }
    let target = StorageTarget::new(basic, 32, timeout)?;
    assert_eq!(target.endpoint().transfers(), 32);
    assert_eq!(target.endpoint().extra()["connectTimeoutSec"], 1);
    assert!(target.credentials("user", "password").is_err());
    for (protocol, scheme) in [
        (StorageProtocol::Sftp, "sftp"),
        (StorageProtocol::Ftp, "ftp"),
        (StorageProtocol::Smb, "smb"),
        (StorageProtocol::WebDav, "https"),
    ] {
        assert!(StorageRemoteUri::parse(protocol, &format!("{scheme}://host:0/a")).is_err());
        let uri = StorageRemoteUri::parse(protocol, &format!("{scheme}://host/a"))?;
        assert!(!format!("{uri:?}").contains("host"));
        let backend = match protocol {
            StorageProtocol::Ftp => StorageBackend::Ftp(uri),
            StorageProtocol::Sftp => StorageBackend::Sftp {
                uri,
                key: Some(SftpPrivateKey::InlinePem("private".into())),
                channels: Some(256),
                compression: Some(false),
                insecure_tls: Some(false),
            },
            StorageProtocol::Smb => StorageBackend::Smb {
                uri,
                guest: Some(false),
                domain: Some("domain".into()),
            },
            StorageProtocol::WebDav => StorageBackend::WebDav {
                uri,
                insecure_tls: Some(false),
            },
        };
        let target = StorageTarget::new(backend, 1, NativeTimeoutOverride::NativeDefault)?
            .credentials("user", "password")?;
        assert!(target.endpoint().input_style.is_none());
        assert!(StorageTarget::from_snapshot(target.endpoint(), style).is_ok());
        assert!(!format!("{target:?}").contains("password"));
    }
    Ok(())
}

#[test]
fn event_limits_and_aliases_are_checked_before_subscription() -> Result<()> {
    use crate::{EventFilter, EventKind, EventSource};
    let saved = EventKind::ConfigurationSaved;
    let alias = EventKind::Unknown("ConfigSaved".into());
    assert!(EventFilter::from_set([saved.clone(), alias.clone()]).is_err());
    assert!(EventFilter::from_set([alias, saved.clone()]).is_err());
    let filter = EventFilter::from_set([EventKind::StateChanged, saved.clone(), saved])?;
    assert_eq!(
        serde_json::to_string(&filter).unwrap(),
        r#""ConfigSaved,StateChanged""#
    );
    for (buffer, default, max) in [
        (EventBuffer::Management, 4, 16),
        (EventBuffer::SharedRing, 8, 32),
        (EventBuffer::LocalSync, 4, 16),
    ] {
        assert_eq!(
            EventByteBudget::default_for(buffer).bytes_for(buffer)?,
            default << 20
        );
        for bytes in [65536, max << 20] {
            assert_eq!(
                EventByteBudget::new(buffer, bytes)?.bytes_for(buffer)?,
                bytes
            );
        }
        for bytes in [65535, (max << 20) + 1] {
            assert!(EventByteBudget::new(buffer, bytes).is_err());
        }
    }
    assert!(EventStreamPolicy::default()
        .budget(EventByteBudget::default_for(EventBuffer::SharedRing))
        .is_err());
    let source = ManagementEventSource::new(EventSource::Filtered(filter), None)?;
    assert!(source.cursor().is_none());
    source.options(
        EventStreamPolicy::default()
            .budget(EventByteBudget::default_for(EventBuffer::Management))?,
    )?;
    assert!(ManagementEventSource::new(EventSource::LocalIndex(None), None).is_err());
    let cursor = crate::EventCursor::new(
        EventSource::Disk,
        crate::DeviceId::parse(&["AAAAAAA"; 8].join("-"))?,
        None,
        3,
    )?;
    assert!(ManagementEventSource::new(EventSource::Standard, Some(cursor.clone())).is_err());
    assert_eq!(
        ManagementEventSource::new(EventSource::Disk, Some(cursor))?
            .cursor()
            .unwrap()
            .last_id(),
        3
    );
    Ok(())
}
#[test]
fn native_choices_reject_out_of_range_values() -> Result<()> {
    let limit = crate::core::PageSize::new(1)?;
    assert!(OffsetPage::new(u64::MAX, limit).is_err());
    assert_eq!(OffsetPage::new(u64::MAX - 1, limit)?.limit().get(), 1);
    assert_eq!(LocalSyncEventWait::ImmediateZero.wire()?, 0);
    for n in [1, 55] {
        assert_eq!(LocalSyncEventWait::Seconds(n).wire()?, n);
    }
    for n in [0, 56] {
        assert!(LocalSyncEventWait::Seconds(n).wire().is_err());
    }
    assert_eq!(ScheduleTimezone::target_local().as_str(), "");
    assert_eq!(
        ScheduleTimezone::named("Asia/Shanghai")?.as_str(),
        "Asia/Shanghai"
    );
    assert!(ScheduleTimezone::named("").is_err());
    assert!(LocalSyncJobPatch::default()
        .watch_policy(LocalSyncWatchPolicy::Enabled {
            check_interval_minutes: 525601
        })
        .validate()
        .is_err());
    assert_eq!(
        LocalSyncJobPatch::default()
            .watch_policy(LocalSyncWatchPolicy::Disabled)
            .settings["watchChanges"],
        false
    );
    Ok(())
}

#[test]
fn receipt_limits_count_raw_bytes_and_preserve_legacy_evidence() -> Result<()> {
    use crate::LocalSyncRunReceipt;
    for (schema, limit) in [(1, 32 * 1024), (2, 448 * 1024)] {
        let mut wire = serde_json::json!({
            "schema": schema,
            "device": (["AAAAAAA"; 8].join("-")),
            "version_sha256": vec![0; 32],
            "job": "j", "preview": "p", "run": "r",
            "started": "2026-01-01T00:00:00Z",
            "selection_count": 1, "preview_count": 2
        });
        if schema == 2 {
            wire["selection"] = serde_json::json!({"all":false,"ranges":[[0,0]]});
        }
        let mut bytes = serde_json::to_vec(&wire).unwrap();
        bytes.resize(limit, b' ');
        let receipt = LocalSyncRunReceipt::decode(&bytes)?;
        assert_eq!(receipt.selection_known(), schema == 2);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&receipt.encode()?).unwrap(),
            wire
        );
        let mut trailing = receipt.encode()?;
        trailing.push(b'0');
        assert!(LocalSyncRunReceipt::decode(&trailing).is_err());
        bytes.push(b' ');
        assert!(
            matches!(LocalSyncRunReceipt::decode(&bytes),Err(Error::LimitExceeded {resource:LimitResource::ReceiptBytes,limit:actual,..}) if actual==limit)
        );
    }
    Ok(())
}

#[cfg(test)]
mod contract_tests {
    use super::*;
    #[test]
    fn inline_sftp_key_encoding_is_explicit_bounded_and_private_in_debug() {
        let endpoint =
            StorageEndpoint::remote(StorageProtocol::Sftp, "sftp://example.invalid/").unwrap();
        let pem =
            "-----BEGIN PRIVATE KEY-----\nsynthetic-private-bytes\n-----END PRIVATE KEY-----\n";
        let selected = endpoint.clone().checked_private_key_pem(pem).unwrap();
        let encoded = serde_json::to_value(&selected).unwrap();
        assert!(!encoded["privateKey"].as_str().unwrap().contains('\n'));
        assert_eq!(
            serde_json::from_str::<String>(&format!(
                "\"{}\"",
                encoded["privateKey"].as_str().unwrap()
            ))
            .unwrap(),
            pem
        );
        assert!(!format!("{selected:?}").contains("synthetic-private-bytes"));
        for invalid in [String::new(), "key\0material".to_owned(), "x".repeat(65537)] {
            assert!(endpoint.clone().checked_private_key_pem(invalid).is_err());
        }
        assert!(
            StorageEndpoint::remote(StorageProtocol::Ftp, "ftp://example.invalid/")
                .unwrap()
                .checked_private_key_pem(pem)
                .is_err()
        );
    }
    #[test]
    fn explicit_remote_protocol_rejects_ambiguous_secrets_and_selectors() {
        for (protocol, uri) in [
            (StorageProtocol::Ftp, "sftp://host/root"),
            (StorageProtocol::Sftp, "sftp://user:secret@host/root"),
            (StorageProtocol::Smb, "smb://host/share?password=secret"),
            (StorageProtocol::WebDav, "https://host/root#private"),
            (StorageProtocol::Ftp, "ftp://host/\nroot"),
        ] {
            assert!(StorageEndpoint::remote(protocol, uri).is_err());
        }
        let endpoint =
            StorageEndpoint::remote(StorageProtocol::Sftp, "sftp://example.invalid:2222/root")
                .unwrap()
                .with_credentials("synthetic-user", "synthetic-password")
                .unwrap();
        let encoded = serde_json::to_value(&endpoint).unwrap();
        assert_eq!(encoded["user"], "synthetic-user");
        assert_eq!(encoded["password"], "synthetic-password");
        assert!(!endpoint.uri().contains("synthetic"));
        let debug = format!("{endpoint:?}");
        for private in [
            "example.invalid",
            "synthetic-user",
            "synthetic-password",
            "root",
        ] {
            assert!(!debug.contains(private));
        }
        assert!(endpoint.clone().smb_guest(true).is_err());
        assert!(endpoint.with_credentials("", "password").is_err());
        assert!(
            StorageEndpoint::remote(StorageProtocol::Ftp, "ftp://example.invalid/")
                .unwrap()
                .insecure_tls(true)
                .is_err()
        );
    }

    #[test]
    fn job_and_storage_validation_report_the_public_argument() -> Result<()> {
        let mut endpoint = StorageEndpoint::remote(StorageProtocol::Ftp, "ftp://example.invalid/")?;
        let target = StorageTarget::from_snapshot(&endpoint, PathStyle::Unix)?;
        let error = CreateLocalSyncJob::new(
            "x".repeat(4097),
            target.clone(),
            target,
            LocalSyncMode::MirrorAToB {
                delete_extraneous: false,
            },
        )
        .unwrap_err();
        assert_eq!(error.location().entry(), "CreateLocalSyncJob::new");
        assert_eq!(error.location().parameter(), Some("label"));
        assert!(matches!(
            error,
            Error::LimitExceeded {
                resource: LimitResource::InputBytes,
                limit: 4096,
                ..
            }
        ));
        endpoint
            .extra
            .insert("connectTimeoutSec".into(), serde_json::json!(1.5));
        let error = StorageTarget::from_snapshot(&endpoint, PathStyle::Unix).unwrap_err();
        assert_eq!(error.location().parameter(), Some("snapshot"));
        assert!(matches!(
            error,
            Error::InvalidInput {
                issue: InputIssue::Format,
                ..
            }
        ));
        Ok(())
    }

    #[test]
    fn native_unknown_size_and_ungrouped_registration_are_retained() {
        let endpoint =
            StorageEndpoint::remote(StorageProtocol::Ftp, "ftp://example.invalid/").unwrap();
        let options = CreateLocalSyncJob::new(
            "explicit",
            StorageTarget::from_snapshot(&endpoint, PathStyle::Unix).unwrap(),
            StorageTarget::from_snapshot(&endpoint, PathStyle::Unix).unwrap(),
            LocalSyncMode::MirrorAToB {
                delete_extraneous: false,
            },
        )
        .unwrap();
        let mut value = serde_json::to_value(options).unwrap();
        assert!(value.get("group").is_none());
        value["jobId"] = "synthetic-job".into();
        let job: LocalSyncJob = serde_json::from_value(value).unwrap();
        assert!(job.group.is_none());
        assert!(serde_json::to_value(job).unwrap().get("group").is_none());
        let directory: StorageEntry = serde_json::from_value(serde_json::json!({
            "path":"directory", "directory":true,"size":-1,"modified":"native-time"}))
        .unwrap();
        assert_eq!(directory.size, -1);
        assert!(serde_json::from_value::<StorageEntry>(
            serde_json::json!({"path":"missing-size","directory":true,"modified":"native-time"})
        )
        .is_err());
    }
    #[test]
    fn native_calendar_guards_reject_ambiguous_or_unbounded_automatic_triggers() {
        for days in [vec![], vec![0], vec![8], vec![1, 1]] {
            assert!(LocalSyncCalendarRule::new(days, vec!["12:00".to_owned()]).is_err());
        }
        for time in [
            "24:00",
            "12:60",
            "1:00",
            "12:0",
            "\u{ff11}\u{ff12}:00",
            "12:00\n",
        ] {
            assert!(LocalSyncCalendarRule::new(vec![1], vec![time.to_owned()]).is_err());
        }
        assert!(LocalSyncCalendarRule::new(vec![7], vec![]).is_err());
        assert!(LocalSyncCalendarRule::new(vec![7], vec!["00:00".to_owned(); 2]).is_err());
        assert!(LocalSyncSchedule::interval(0).is_err());
        assert!(
            LocalSyncSchedule::calendar(Vec::new(), ScheduleTimezone::named("UTC").unwrap())
                .is_err()
        );
        let rule =
            LocalSyncCalendarRule::new(vec![1, 7], vec!["00:00".to_owned(), "23:59".to_owned()])
                .unwrap();
        let error = LocalSyncSchedule::calendar(
            vec![rule.clone(); 65],
            ScheduleTimezone::named("UTC").unwrap(),
        )
        .unwrap_err();
        assert_eq!(error.location().parameter(), Some("rules"));
        assert!(matches!(
            error,
            Error::LimitExceeded {
                resource: LimitResource::InputItems,
                limit: 64,
                ..
            }
        ));
        assert!(ScheduleTimezone::named("UTC\n").is_err());
        assert!(LocalSyncSchedule::calendar(vec![rule], ScheduleTimezone::target_local()).is_ok());
        assert!(LocalSyncJobPatch::default()
            .watch_policy(LocalSyncWatchPolicy::Enabled {
                check_interval_minutes: 525601
            })
            .validate()
            .is_err());
        assert!(LocalSyncJobPatch::default()
            .watch_policy(LocalSyncWatchPolicy::Enabled {
                check_interval_minutes: 0
            })
            .validate()
            .is_ok());
    }
    #[test]
    fn endpoint_and_job_configuration_bounds_preserve_explicit_scope() {
        let ftp = StorageEndpoint::remote(StorageProtocol::Ftp, "ftp://example.invalid/").unwrap();
        assert!(ftp.clone().parallel_transfers(0).is_err());
        assert!(ftp.clone().parallel_transfers(33).is_err());
        assert!(ftp.clone().sftp_channels(1).is_err());
        assert!(ftp.sftp_compression(true).is_err());
        let sftp =
            StorageEndpoint::remote(StorageProtocol::Sftp, "sftp://example.invalid/").unwrap();
        assert!(sftp.clone().sftp_channels(0).is_err());
        assert!(sftp.clone().sftp_channels(257).is_err());
        assert!(sftp.sftp_channels(256).is_ok());
        for n in [0, 33] {
            assert!(LocalSyncJobPatch::default()
                .parallel_file_operations(n)
                .validate()
                .is_err());
        }
        for lines in [
            vec!["#include secrets".to_owned()],
            vec!["line\nother".to_owned()],
            vec!["a".repeat(4097)],
            vec!["a".repeat(4096); 17],
            vec!["x".to_owned(); 1025],
        ] {
            assert!(LocalSyncJobPatch::default()
                .ignore_lines(lines)
                .validate()
                .is_err());
        }
        assert!(LocalSyncJobPatch::default()
            .ignore_lines(vec!["#includedummy comment".to_owned(), "*.tmp".to_owned()])
            .validate()
            .is_ok());
    }
    #[test]
    fn selection_ranges_keep_zero_and_refuse_overflow_overlap_and_outside_ids() {
        assert!(LocalSyncActionRange::new(2, 1).is_err());
        assert!(LocalSyncActionRange::new(0, u64::MAX).is_err());
        assert!(LocalSyncSelection::including(vec![
            LocalSyncActionRange::new(0, 2).unwrap(),
            LocalSyncActionRange::single(2)
        ])
        .is_err());
        assert!(LocalSyncSelection::including(vec![
            LocalSyncActionRange::single(2),
            LocalSyncActionRange::single(0)
        ])
        .is_err());
        assert!(
            LocalSyncSelection::including(vec![LocalSyncActionRange::single(0); 10001]).is_err()
        );
        let zero = LocalSyncSelection::including(vec![LocalSyncActionRange::single(0)]).unwrap();
        assert_eq!(zero.selected_count(1).unwrap(), 1);
        assert!(zero.selected_count(0).is_err());
        let excluded =
            LocalSyncSelection::all_except(vec![LocalSyncActionRange::single(0)]).unwrap();
        assert_eq!(excluded.selected_count(1).unwrap(), 0);
        assert_eq!(
            LocalSyncSelection::including(Vec::new())
                .unwrap()
                .selected_count(10)
                .unwrap(),
            0
        );
        let wide =
            LocalSyncSelection::including(vec![LocalSyncActionRange::new(0, 999999999).unwrap()])
                .unwrap();
        assert_eq!(wide.selected_count(1000000000).unwrap(), 1000000000);
    }
}

#[test]
fn storage_limits_measure_the_encoded_protocol_fields() -> Result<()> {
    let timeout = NativeTimeoutOverride::NativeDefault;
    let style = PathStyle::Unix;
    let ftp = StorageProtocol::Ftp;
    assert!(StorageRemoteUri::parse(ftp, "ftp://reader:p%40ss@host/").is_err());
    assert!(
        StorageRemoteUri::parse(ftp, &format!("ftp://host/{}", "\u{754c}".repeat(500))).is_err()
    );
    for bytes in [1024, 1025] {
        let raw = format!("ftp://host/{}", "a".repeat(bytes - "ftp://host/".len()));
        let uri = StorageRemoteUri::parse(ftp, &raw)?;
        let target = StorageTarget::new(StorageBackend::Ftp(uri), 1, timeout)?;
        let patch = LocalSyncJobPatch::default().target_a(target);
        patch.validate_for_target(style)?;
    }
    for bytes in [4095, 4096, 4097] {
        let raw = format!(
            "ftp://host/\u{754c}{}",
            "a".repeat(bytes - "ftp://host/".len() - 9)
        );
        let endpoint = StorageEndpoint::remote(ftp, &raw)?;
        assert_eq!(endpoint.uri().len(), bytes);
        let target = StorageRemoteUri::parse(ftp, &raw)
            .and_then(|uri| StorageTarget::new(StorageBackend::Ftp(uri), 1, timeout));
        assert_eq!(target.is_ok(), bytes <= 4096);
        assert_eq!(
            StorageTarget::from_snapshot(&endpoint, style).is_ok(),
            bytes <= 4096
        );
        if let Ok(target) = target {
            assert_eq!(target.endpoint().uri(), endpoint.uri());
            StorageTarget::from_snapshot(target.endpoint(), style)?;
        }
    }
    let sftp = StorageProtocol::Sftp;
    let address = "sftp://host/data";
    for bytes in [65535, 65536, 65537, 72000] {
        let pem = "a\n".repeat(bytes / 3) + &"a".repeat(bytes % 3);
        let endpoint = StorageEndpoint::remote(sftp, address)?.checked_private_key_pem(&pem)?;
        assert_eq!(
            endpoint.extra()["privateKey"].as_str().unwrap().len(),
            bytes
        );
        let backend = StorageBackend::Sftp {
            uri: StorageRemoteUri::parse(sftp, address)?,
            key: Some(SftpPrivateKey::InlinePem(pem)),
            channels: None,
            compression: None,
            insecure_tls: None,
        };
        let target = StorageTarget::new(backend, 1, timeout);
        assert_eq!(target.is_ok(), bytes <= 65536);
        assert_eq!(
            StorageTarget::from_snapshot(&endpoint, style).is_ok(),
            bytes <= 65536
        );
        if let Ok(target) = target {
            StorageTarget::from_snapshot(target.endpoint(), style)?;
        }
    }
    Ok(())
}
