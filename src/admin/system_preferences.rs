//! Native event-audit, thumbnail and proxy configuration with target-side paths.
use crate::{Error, PathStyle, Result, TargetPath};
use serde::Deserialize;
use serde_json::{Map, Value};
use std::{collections::BTreeMap, fmt};

/// Use the engine default or choose a path on the target system.
#[derive(Clone)]
pub enum NativePathSelection {
    /// The native empty/default selector; no host path is resolved.
    Default,
    /// A target-interpreted path, without controller filesystem access.
    Path(TargetPath),
}
impl NativePathSelection {
    fn from_native(style: PathStyle, value: String) -> Result<Self> {
        if value.is_empty() {
            Ok(Self::Default)
        } else {
            Ok(Self::Path(TargetPath::remote(style, value)?))
        }
    }
    fn protocol(&self) -> Result<&str> {
        match self {
            Self::Default => Ok(""),
            Self::Path(path) => path.to_protocol(),
        }
    }
}
impl fmt::Debug for NativePathSelection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Default => "NativePathSelection::Default",
            Self::Path(_) => "NativePathSelection::Path([REDACTED])",
        })
    }
}

/// Actual selections, separate from log records, cache artifacts or a verified
/// proxy connection. Engine event audit is distinct from licensed folder history.
#[derive(Clone)]
pub struct SystemPreferences {
    /// Native engine event logging selection.
    pub event_audit_enabled: bool,
    /// Native log output selection, independent of any caller-global logger.
    pub event_audit_file: NativePathSelection,
    /// Stored thumbnail selection; preview/cache effects are separate.
    pub thumbnail_enabled: bool,
    /// Native cache location; the SDK does not open or move this directory.
    pub thumbnail_cache_directory: NativePathSelection,
    /// Native proxy selection, independent of the SDK's management transport.
    pub proxy_enabled: bool,
    proxy_address: String,
    /// Other actual options, potentially including private endpoints/identities.
    pub extra: BTreeMap<String, Value>,
}
impl SystemPreferences {
    /// Explicitly inspect the native URI, which can contain proxy credentials.
    pub fn proxy_address(&self) -> &str {
        &self.proxy_address
    }
}
impl fmt::Debug for SystemPreferences {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SystemPreferences")
            .field("event_audit_enabled", &self.event_audit_enabled)
            .field("thumbnail_enabled", &self.thumbnail_enabled)
            .field("proxy_enabled", &self.proxy_enabled)
            .field("extra_field_count", &self.extra.len())
            .finish_non_exhaustive()
    }
}
#[derive(Deserialize)]
pub(crate) struct WireSystemPreferences {
    #[serde(rename = "auditEnabled")]
    audit_enabled: bool,
    #[serde(rename = "auditFile")]
    audit_file: String,
    #[serde(rename = "thumnailEnabled")]
    thumbnail_enabled: bool,
    #[serde(rename = "thumnailCacheDir")]
    thumbnail_cache_directory: String,
    #[serde(rename = "userProxyEnabled")]
    proxy_enabled: bool,
    #[serde(rename = "userProxyAddress")]
    proxy_address: String,
    #[serde(flatten)]
    extra: BTreeMap<String, Value>,
}
impl WireSystemPreferences {
    pub(crate) fn into_public(self, style: PathStyle) -> Result<SystemPreferences> {
        Ok(SystemPreferences {
            event_audit_enabled: self.audit_enabled,
            event_audit_file: NativePathSelection::from_native(style, self.audit_file)?,
            thumbnail_enabled: self.thumbnail_enabled,
            thumbnail_cache_directory: NativePathSelection::from_native(
                style,
                self.thumbnail_cache_directory,
            )?,
            proxy_enabled: self.proxy_enabled,
            proxy_address: self.proxy_address,
            extra: self.extra,
        })
    }
}

/// Explicit partial preferences. Paths are converted only at the protocol boundary.
#[derive(Clone, Default)]
pub struct SystemPreferencesPatch {
    audit_enabled: Option<bool>,
    audit_file: Option<NativePathSelection>,
    thumbnail_enabled: Option<bool>,
    thumbnail_cache_directory: Option<NativePathSelection>,
    proxy_enabled: Option<bool>,
    proxy_address: Option<String>,
}
impl SystemPreferencesPatch {
    /// Select native event logging, separately from folder-history licensing.
    pub fn event_audit_enabled(mut self, value: bool) -> Self {
        self.audit_enabled = Some(value);
        self
    }
    /// Select a target log path or the native default.
    pub fn event_audit_file(mut self, value: NativePathSelection) -> Self {
        self.audit_file = Some(value);
        self
    }
    /// Select the stored native thumbnail preference.
    pub fn thumbnail_enabled(mut self, value: bool) -> Self {
        self.thumbnail_enabled = Some(value);
        self
    }
    /// Select a target cache directory or native default, without moving old data.
    pub fn thumbnail_cache_directory(mut self, value: NativePathSelection) -> Self {
        self.thumbnail_cache_directory = Some(value);
        self
    }
    /// Explicitly select the official program's proxy preference.
    pub fn proxy_enabled(mut self, value: bool) -> Self {
        self.proxy_enabled = Some(value);
        self
    }
    /// Select a SOCKS5 authority such as `127.0.0.1:1080` or
    /// `user:password@proxy.example:1080`, without a URI scheme or path.
    /// Percent-encode reserved credential characters. Use clear_proxy_address to
    /// clear the selection. Applying it to native dialers requires restart.
    pub fn proxy_address(mut self, value: Socks5ProxyAuthority) -> Self {
        self.proxy_address = Some(value.0);
        self
    }
    pub(crate) fn body(&self, style: PathStyle) -> Result<Value> {
        let incompatible = [&self.audit_file, &self.thumbnail_cache_directory]
            .into_iter()
            .any(|field| matches!(field, Some(NativePathSelection::Path(path)) if path.style() != style));
        if incompatible {
            return Err(Error::InvalidInput {
                reason: "preference path syntax differs from target",
                issue: crate::InputIssue::Format,
                context: crate::error::context!(
                    "SystemPreferencesPatch::validate_for_target",
                    Validate,
                    Some("style")
                )
                .current(),
            });
        }
        self.encode_fields().map_err(|error| {
            crate::core::validation_at(
                error,
                crate::error::context!("SystemPreferencesPatch::validate_for_target", Validate),
            )
        })
    }

    fn encode_fields(&self) -> Result<Value> {
        let mut fields = Map::new();
        for (key, value) in [
            ("auditEnabled", self.audit_enabled),
            ("thumnailEnabled", self.thumbnail_enabled),
            ("userProxyEnabled", self.proxy_enabled),
        ] {
            if let Some(value) = value {
                fields.insert(key.into(), value.into());
            }
        }
        for (key, value) in [
            ("auditFile", &self.audit_file),
            ("thumnailCacheDir", &self.thumbnail_cache_directory),
        ] {
            if let Some(value) = value {
                fields.insert(key.into(), value.protocol()?.into());
            }
        }
        if let Some(value) = &self.proxy_address {
            fields.insert("userProxyAddress".into(), value.clone().into());
        }
        let body = Value::Object(fields);
        crate::admin::preferences::validate_patch(&body)?;
        Ok(body)
    }
}
impl fmt::Debug for SystemPreferencesPatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SystemPreferencesPatch")
            .field("changes_audit_path", &self.audit_file.is_some())
            .field(
                "changes_thumbnail_path",
                &self.thumbnail_cache_directory.is_some(),
            )
            .field("changes_proxy_address", &self.proxy_address.is_some())
            .finish_non_exhaustive()
    }
}

/// The fixed core adds its own socks5:// prefix before native dialer setup.
pub(crate) fn validate_proxy_address(value: &str) -> Result<()> {
    let invalid = || Error::InvalidInput {
        reason: "native proxy requires a bounded SOCKS5 authority with an explicit port",
        issue: crate::InputIssue::Format,
        context: crate::error::context!("Socks5ProxyAuthority::parse", Validate),
    };
    if value.chars().any(|c| c.is_whitespace() || c.is_control())
        || value.contains(['/', '\\', '?', '#'])
    {
        return Err(invalid());
    }
    if !value.is_empty() {
        let url = url::Url::parse(&format!("socks5://{value}")).map_err(|_| invalid())?;
        if url.host_str().is_none()
            || url.port().is_none_or(|port| port == 0)
            || !url.path().is_empty()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(invalid());
        }
    }
    Ok(())
}

impl SystemPreferencesPatch {
    /// Count selected wire fields, including explicit clears.
    pub fn selected_field_count(&self) -> usize {
        usize::from(self.audit_enabled.is_some())
            + usize::from(self.audit_file.is_some())
            + usize::from(self.thumbnail_enabled.is_some())
            + usize::from(self.thumbnail_cache_directory.is_some())
            + usize::from(self.proxy_enabled.is_some())
            + usize::from(self.proxy_address.is_some())
    }
    /// Whether no fields were selected.
    pub fn is_empty(&self) -> bool {
        self.selected_field_count() == 0
    }
    /// Select the native default for event audit file. Omitting this field leaves it unchanged.
    pub fn clear_event_audit_file(self) -> Self {
        self.event_audit_file(NativePathSelection::Default)
    }
    /// Select the native default for thumbnail cache directory. Omitting this field leaves it unchanged.
    pub fn clear_thumbnail_cache_directory(self) -> Self {
        self.thumbnail_cache_directory(NativePathSelection::Default)
    }
    /// Select an empty string for proxy address. Omitting this field leaves it unchanged.
    pub fn clear_proxy_address(mut self) -> Self {
        self.proxy_address = Some(String::new());
        self
    }
    /// Validate the selected fields for the specified target.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for an invalid field selection or incompatible values on the
    /// selected target.
    pub fn validate_for_target(&self, style: crate::PathStyle) -> crate::Result<()> {
        self.body(style).map(drop)
    }
    /// Check intrinsic constraints. Use validate_for_target to check target compatibility.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for an invalid field selection or incompatible values.
    pub fn validate(&self) -> crate::Result<()> {
        self.validate_for_target(
            [&self.audit_file, &self.thumbnail_cache_directory]
                .into_iter()
                .find_map(|path| match path {
                    Some(NativePathSelection::Path(path)) => Some(path.style()),
                    _ => None,
                })
                .unwrap_or(crate::PathStyle::Unix),
        )
        .map_err(|error| {
            crate::core::validation_at(
                error,
                crate::error::context!("SystemPreferencesPatch::validate", Validate),
            )
        })
    }
}

/// A SOCKS5 proxy authority with an explicit port.
#[non_exhaustive]
#[derive(Clone, Eq, PartialEq)]
pub struct Socks5ProxyAuthority(String);
impl Socks5ProxyAuthority {
    /// Validate the supplied value without performing I/O.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the proxy authority is malformed. Returns `LimitExceeded` when
    /// input exceeds its size budget.
    pub fn parse(value: &str) -> crate::Result<Self> {
        crate::internal::validate::bounded(
            value.len(),
            crate::internal::limits::MAX_URL_BYTES,
            "URL exceeds the byte limit",
        )
        .map_err(|failure| {
            crate::core::bounded_input(
                failure,
                crate::LimitResource::UrlBytes,
                crate::InputIssue::Format,
                crate::error::context!("Socks5ProxyAuthority::parse", Validate, Some("value")),
            )
        })?;
        validate_proxy_address(value).map_err(|error| {
            crate::core::validation_at(
                error,
                crate::error::context!("Socks5ProxyAuthority::parse", Validate, Some("value")),
            )
        })?;
        if value.is_empty() || value.matches('@').count() > 1 {
            return Err(crate::Error::InvalidInput {
                reason: "expected a SOCKS5 host and explicit port",
                issue: crate::InputIssue::Format,
                context: crate::error::context!(
                    "Socks5ProxyAuthority::parse",
                    Validate,
                    Some("value")
                ),
            });
        }
        Ok(Self(value.to_owned()))
    }
    /// Borrow the validated representation.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl std::fmt::Debug for Socks5ProxyAuthority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Socks5ProxyAuthority({})",
            crate::internal::redact::REDACTED_MARKER
        )
    }
}
#[test]
fn socks5proxy_authority_guards_destination_and_debug() {
    let value = Socks5ProxyAuthority::parse("localhost:1080").unwrap();
    assert_eq!(value.as_str(), "localhost:1080");
    assert_eq!(format!("{value:?}"), "Socks5ProxyAuthority([REDACTED])");
    assert!(Socks5ProxyAuthority::parse("localhost:0").is_err());
    assert!(Socks5ProxyAuthority::parse(&"a".repeat(4097)).is_err());
}

#[test]
fn proxy_authentication_is_scoped_to_native_destinations() -> Result<()> {
    let authority = "private-user:p%40ss@proxy.invalid:1080";
    let proxy = Socks5ProxyAuthority::parse(authority)?;
    assert_eq!(proxy.as_str(), authority);
    assert_eq!(format!("{proxy:?}"), "Socks5ProxyAuthority([REDACTED])");
    SystemPreferencesPatch::default()
        .proxy_address(proxy)
        .validate_for_target(PathStyle::Unix)?;
    for suffix in [
        "host:0",
        "host",
        "host:42/path",
        "host:42?x",
        "host:42#",
        "ho\nst:42",
        "other@host:42",
    ] {
        let value = format!("private-user:p%40ss@{suffix}");
        let error = Socks5ProxyAuthority::parse(&value).unwrap_err();
        let message = format!("{error:?} {error}");
        assert!(!message.contains("private-user") && !message.contains("p%40ss"));
    }
    assert!(crate::admin::ldap::HostPort::parse(authority).is_err());
    let https = format!("https://{authority}/");
    assert!(crate::ManagementEndpoint::http(&https).is_err());
    assert!(crate::releases::DownloadSourceUrl::parse(&https).is_err());
    assert!(crate::network::relay::RelayUrl::parse(&format!("relay://{authority}/")).is_err());
    Ok(())
}
