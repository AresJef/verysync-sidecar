//! Native GUI listener selections, separate from connection and process ownership.
use crate::{Error, GuiAuthenticationConfig, PathStyle, Result, TargetPath};
use std::{collections::BTreeMap, fmt};

/// Choose where the engine listens. Supply a native bind authority or target Unix socket path. Debug omits its value.
#[derive(Clone, Eq, PartialEq)]
pub struct GuiListenAddress(Address);
#[derive(Clone, Eq, PartialEq)]
enum Address {
    Tcp(String),
    Socket(TargetPath),
    Unknown(String),
}
impl GuiListenAddress {
    /// Bind a host or wildcard to a fixed or ephemeral TCP port.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for a malformed TCP authority or `LimitExceeded` if it exceeds the
    /// listener text budget.
    pub fn bind(host: &str, port: BindPort) -> Result<Self> {
        crate::admin::preferences::check_text(
            host,
            crate::internal::limits::MAX_PATCH_TEXT_BYTES,
            crate::error::context!("GuiListenAddress::bind", Validate, Some("host")),
        )?;
        Self::tcp(&format!("{host}:{}", port.wire())).map_err(|error| {
            crate::core::validation_at(
                error,
                crate::error::context!("GuiListenAddress::bind", Validate, Some("host")),
            )
        })
    }
    /// Select a native TCP bind authority, including a hostname, bracketed IPv6
    /// address or empty host. Port zero is explicit native ephemeral binding;
    /// callers must obtain a reachable connection address separately.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for a malformed TCP authority or `LimitExceeded` if it exceeds the
    /// listener text budget.
    pub fn tcp(authority: &str) -> Result<Self> {
        crate::admin::preferences::check_text(
            authority,
            crate::internal::limits::MAX_PATCH_TEXT_BYTES,
            crate::error::context!("GuiListenAddress::tcp", Validate, Some("authority")),
        )?;
        if authority.is_empty()
            || authority.chars().any(char::is_control)
            || authority.parse::<std::net::SocketAddr>().is_err()
                && !authority.rsplit_once(':').is_some_and(|(host, port)| {
                    port.parse::<u16>().is_ok()
                        && (host.is_empty() || url::Host::parse(host).is_ok())
                })
        {
            return Err(Error::InvalidInput {
                reason: "GUI TCP binding requires a host and numeric port authority",
                issue: crate::InputIssue::Format,
                context: crate::error::context!(
                    "GuiListenAddress::tcp",
                    Validate,
                    Some("authority")
                ),
            });
        }
        Ok(Self(Address::Tcp(authority.into())))
    }
    /// Select an absolute Unix socket path using the target's syntax. Native
    /// local paths retain PathBuf through TargetPath; no filesystem access occurs.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` unless the path is an absolute Unix target path representable on
    /// the wire.
    pub fn unix_socket(path: TargetPath) -> Result<Self> {
        let context =
            || crate::error::context!("GuiListenAddress::unix_socket", Validate, Some("path"));
        let value = path
            .to_protocol()
            .map_err(|error| crate::core::validation_at(error, context()))?;
        if path.style() != PathStyle::Unix || !value.starts_with('/') {
            return Err(Error::InvalidInput {
                reason: "GUI Unix socket requires an absolute Unix target path",
                issue: crate::InputIssue::Format,
                context: context(),
            });
        }
        Ok(Self(Address::Socket(path)))
    }
    /// Borrow a TCP bind authority. It is not a reachable management URL.
    pub fn tcp_authority(&self) -> Option<&str> {
        if let Address::Tcp(v) = &self.0 {
            Some(v)
        } else {
            None
        }
    }
    /// Borrow the native or explicitly described target Unix socket path.
    pub fn socket_path(&self) -> Option<&TargetPath> {
        if let Address::Socket(v) = &self.0 {
            Some(v)
        } else {
            None
        }
    }
    /// Explicitly inspect an unrecognized native address. Typed writes refuse it.
    pub fn unknown_native(&self) -> Option<&str> {
        if let Address::Unknown(v) = &self.0 {
            Some(v)
        } else {
            None
        }
    }
    pub(crate) fn from_native(value: String, style: PathStyle) -> Self {
        if style == PathStyle::Unix && value.starts_with('/') {
            if let Ok(path) = TargetPath::remote(style, value.clone()) {
                return Self(Address::Socket(path));
            }
        }
        Self::tcp(&value).unwrap_or(Self(Address::Unknown(value)))
    }
    fn wire(&self) -> Result<&str> {
        match &self.0 {
            Address::Tcp(v) => Ok(v),
            Address::Socket(path) => path.to_protocol(),
            Address::Unknown(_) => Err(Error::InvalidInput {
                reason: "unknown native GUI bind address cannot be submitted",
                issue: crate::InputIssue::Format,
                context: crate::error::context!("GuiListenerPatch::validate_for_target", Validate),
            }),
        }
    }
    pub(crate) fn same_native(&self, other: &Self) -> bool {
        match (&self.0, &other.0) {
            (Address::Socket(a), Address::Socket(b)) => {
                a.style() == b.style() && a.to_protocol().ok() == b.to_protocol().ok()
            }
            _ => self == other,
        }
    }
}
impl fmt::Debug for GuiListenAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.0 {
            Address::Tcp(_) => "GuiListenAddress::Tcp([REDACTED])",
            Address::Socket(_) => "GuiListenAddress::UnixSocket([REDACTED])",
            Address::Unknown(_) => "GuiListenAddress::Unknown([REDACTED])",
        })
    }
}

/// Native Unix socket mode selection, independent of HTTP cookie paths.
#[derive(Clone, Eq, PartialEq)]
pub enum GuiSocketPermissions {
    /// The native empty-string default; no explicit permission override.
    NativeDefault,
    /// Explicit Unix mode bits, validated as at most 0o7777 before submission.
    Mode(u16),
    /// An unrecognized native readback, retained but refused by typed writes.
    Unknown(String),
}
impl GuiSocketPermissions {
    fn from_native(v: &str) -> Self {
        if v.is_empty() {
            Self::NativeDefault
        } else {
            u16::from_str_radix(v, 8)
                .ok()
                .filter(|m| *m <= 0o7777)
                .map_or_else(|| Self::Unknown(v.into()), Self::Mode)
        }
    }
    fn wire(&self) -> Result<String> {
        match self {
            Self::NativeDefault => Ok(String::new()),
            Self::Mode(v) if *v <= 0o7777 => Ok(format!("{v:04o}")),
            _ => Err(Error::InvalidInput {
                reason: "GUI socket permissions must be a known default or mode up to 0o7777",
                issue: crate::InputIssue::Format,
                context: crate::error::context!("GuiListenerPatch::validate_for_target", Validate),
            }),
        }
    }
}
impl fmt::Debug for GuiSocketPermissions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NativeDefault => f.write_str("GuiSocketPermissions::NativeDefault"),
            Self::Mode(v) => f
                .debug_tuple("GuiSocketPermissions::Mode")
                .field(v)
                .finish(),
            Self::Unknown(_) => f.write_str("GuiSocketPermissions::Unknown([REDACTED])"),
        }
    }
}

/// Actual stored listener settings. This does not prove a bind, TLS handshake,
/// socket mode, reachable endpoint or a running process. Credentials are excluded.
#[derive(Clone)]
pub struct GuiListenerConfig {
    /// Stored native server-enable flag, separate from desktop UI. `false` does
    /// not establish listener absence: the fixed native core has been observed
    /// to restart its listener after accepting a live disable request.
    pub enabled: bool,
    /// Actual native bind selection; not an automatically chosen connection URL.
    pub address: GuiListenAddress,
    /// Native TLS selection; certificate and hostname trust are separate.
    pub use_tls: bool,
    /// Native Unix socket mode override or preserved unknown selector.
    pub unix_socket_permissions: GuiSocketPermissions,
    extra: BTreeMap<String, serde_json::Value>,
}
impl fmt::Debug for GuiListenerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GuiListenerConfig")
            .field("enabled", &self.enabled)
            .field("address", &self.address)
            .field("use_tls", &self.use_tls)
            .field("unix_socket_permissions", &self.unix_socket_permissions)
            .field("extra_field_count", &self.extra.len())
            .finish_non_exhaustive()
    }
}
impl GuiListenerConfig {
    /// Unmodeled preferences, excluding known GUI username/password/API key.
    /// These values can still be private; inspect them explicitly.
    pub fn extra(&self) -> &BTreeMap<String, serde_json::Value> {
        &self.extra
    }
    pub(crate) fn from_auth(auth: GuiAuthenticationConfig, style: PathStyle) -> Result<Self> {
        let mut extra = auth.extra;
        let address = extra
            .remove("address")
            .and_then(|v| v.as_str().map(str::to_owned))
            .ok_or_else(shape)?;
        let use_tls = extra
            .remove("useTLS")
            .and_then(|v| v.as_bool())
            .ok_or_else(shape)?;
        let mode = extra
            .remove("unixSocketPermissions")
            .and_then(|v| v.as_str().map(str::to_owned))
            .ok_or_else(shape)?;
        Ok(Self {
            enabled: auth.enabled,
            address: GuiListenAddress::from_native(address, style),
            use_tls,
            unix_socket_permissions: GuiSocketPermissions::from_native(&mode),
            extra,
        })
    }
}
fn shape() -> Error {
    Error::InvalidInput {
        reason: "native GUI listener does not match the required schema",
        issue: crate::InputIssue::Missing,
        context: crate::error::context!("AdminClient::gui_listener", Validate),
    }
}

/// Explicit listener changes. Unspecified fields and credentials are preserved.
#[derive(Clone, Default)]
pub struct GuiListenerPatch {
    pub(crate) enabled: Option<bool>,
    pub(crate) address: Option<GuiListenAddress>,
    pub(crate) use_tls: Option<bool>,
    pub(crate) permissions: Option<GuiSocketPermissions>,
}
impl GuiListenerPatch {
    /// Request the native stored server-enable flag. Acknowledgement/readback
    /// does not prove live listener removal; v2.33.2 has been observed to restart
    /// its listener while this flag remains false. Live hot-disable is unsupported
    /// on that baseline; this method exposes the stored configuration request.
    pub fn enabled(mut self, value: bool) -> Self {
        self.enabled = Some(value);
        self
    }
    /// Select an explicit native bind authority or target Unix socket path.
    pub fn address(mut self, value: GuiListenAddress) -> Self {
        self.address = Some(value);
        self
    }
    /// Enable or disable native TLS. Prepare matching server certificate/key
    /// material separately; the library does not install or bypass certificates.
    pub fn use_tls(mut self, value: bool) -> Self {
        self.use_tls = Some(value);
        self
    }
    /// Select native Unix socket permission bits. Rejects Windows targets.
    pub fn unix_socket_permissions(mut self, value: GuiSocketPermissions) -> Self {
        self.permissions = Some(value);
        self
    }
    pub(crate) fn body(&self, style: PathStyle) -> Result<serde_json::Value> {
        if style != PathStyle::Unix
            && (self.permissions.is_some()
                || matches!(self.address, Some(GuiListenAddress(Address::Socket(_)))))
        {
            return Err(Error::InvalidInput {
                reason: "GUI sockets and their permissions require a Unix target",
                issue: crate::InputIssue::Format,
                context: crate::error::context!(
                    "GuiListenerPatch::validate_for_target",
                    Validate,
                    Some("style")
                )
                .current(),
            });
        }
        self.encode_fields().map_err(|error| {
            crate::core::validation_at(
                error,
                crate::error::context!("GuiListenerPatch::validate_for_target", Validate),
            )
        })
    }

    fn encode_fields(&self) -> Result<serde_json::Value> {
        let mut body = serde_json::Map::new();
        if let Some(v) = self.enabled {
            body.insert("enabled".into(), v.into());
        }
        if let Some(v) = self.use_tls {
            body.insert("useTLS".into(), v.into());
        }
        if let Some(v) = &self.address {
            body.insert("address".into(), v.wire()?.into());
        }
        if let Some(v) = &self.permissions {
            body.insert("unixSocketPermissions".into(), v.wire()?.into());
        }
        let body = serde_json::Value::Object(body);
        crate::admin::preferences::validate_patch_budget(&body)?;
        Ok(body)
    }
    pub(crate) fn matches(&self, actual: &GuiListenerConfig) -> bool {
        self.enabled.is_none_or(|v| v == actual.enabled)
            && self.use_tls.is_none_or(|v| v == actual.use_tls)
            && self
                .address
                .as_ref()
                .is_none_or(|v| v.same_native(&actual.address))
            && self
                .permissions
                .as_ref()
                .is_none_or(|v| v == &actual.unix_socket_permissions)
    }
}
impl fmt::Debug for GuiListenerPatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GuiListenerPatch")
            .field("enabled", &self.enabled)
            .field("use_tls", &self.use_tls)
            .field("changes_address", &self.address.is_some())
            .field("changes_permissions", &self.permissions.is_some())
            .finish()
    }
}

/// One acknowledged listener PATCH and its prior snapshot. No automatic reconnect
/// or process action follows. Acknowledgement does not prove the new listener works.
#[derive(Debug)]
pub struct GuiListenerUpdate {
    /// Previous stored listener selection, excluding known management credentials.
    pub previous_configuration: GuiListenerConfig,
    /// Exact private native acknowledgement, omitted by ordinary Debug.
    pub acknowledgement: crate::ResponseReceipt,
    pub(crate) requested: GuiListenerPatch,
}
impl GuiListenerUpdate {
    /// Compare only requested fields with a fresh snapshot read after the caller
    /// explicitly reconnects. Another writer can subsequently change settings.
    pub fn requested_fields_match(&self, actual: &GuiListenerConfig) -> bool {
        self.requested.matches(actual)
    }
}

impl GuiListenerPatch {
    /// Count selected wire fields, including explicit clears.
    pub fn selected_field_count(&self) -> usize {
        usize::from(self.enabled.is_some())
            + usize::from(self.address.is_some())
            + usize::from(self.use_tls.is_some())
            + usize::from(self.permissions.is_some())
    }
    /// Whether no fields were selected.
    pub fn is_empty(&self) -> bool {
        self.selected_field_count() == 0
    }
    /// Select the native default for Unix socket permissions. Omitting this field leaves it unchanged.
    pub fn clear_unix_socket_permissions(self) -> Self {
        self.unix_socket_permissions(GuiSocketPermissions::NativeDefault)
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
        self.validate_for_target(crate::PathStyle::Unix)
            .map_err(|error| {
                crate::core::validation_at(
                    error,
                    crate::error::context!("GuiListenerPatch::validate", Validate),
                )
            })
    }
}

/// A fixed port or an explicit request for ephemeral binding.
#[non_exhaustive]
#[derive(Clone, Copy)]
pub enum BindPort {
    /// Bind to this port.
    Fixed(crate::core::NonZeroPort),
    /// Let the engine select the port.
    Ephemeral,
}
impl BindPort {
    pub(crate) fn wire(self) -> u16 {
        match self {
            Self::Fixed(port) => port.get(),
            Self::Ephemeral => 0,
        }
    }
}
/// A management rotation key with at least 20 printable ASCII bytes.
#[non_exhaustive]
#[derive(Clone)]
pub struct ReplacementApiKey(crate::ApiKey);
impl ReplacementApiKey {
    /// Validate the supplied value without performing I/O.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the replacement is shorter than 20 bytes or contains invalid
    /// header characters. Returns `LimitExceeded` when input exceeds its size budget.
    pub fn parse(value: &str) -> crate::Result<Self> {
        crate::internal::validate::replacement_api_key(value).map_err(|failure| {
            crate::core::bounded_input(
                failure,
                crate::LimitResource::CredentialBytes,
                crate::InputIssue::Format,
                crate::error::context!("ReplacementApiKey::parse", Validate, Some("value")),
            )
        })?;
        crate::ApiKey::new(value).map(Self)
    }
}
impl From<ReplacementApiKey> for crate::ApiKey {
    fn from(value: ReplacementApiKey) -> Self {
        value.0
    }
}
impl std::fmt::Debug for ReplacementApiKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "ReplacementApiKey({})",
            crate::internal::redact::REDACTED_MARKER
        )
    }
}
#[test]
fn replacement_and_bind_choices_are_explicit() {
    assert_eq!(
        GuiListenAddress::bind("[::1]", BindPort::Ephemeral)
            .unwrap()
            .tcp_authority(),
        Some("[::1]:0")
    );
    assert_eq!(BindPort::Ephemeral.wire(), 0);
    assert_eq!(
        BindPort::Fixed(crate::core::NonZeroPort::new(42).unwrap()).wire(),
        42
    );
    for size in [20, 4096] {
        let _: crate::ApiKey = ReplacementApiKey::parse(&"a".repeat(size)).unwrap().into();
    }
    for key in [
        "a".repeat(19),
        "a".repeat(4097),
        " ".repeat(20),
        "\u{e9}".repeat(20),
    ] {
        assert!(ReplacementApiKey::parse(&key).is_err());
    }
}

crate::internal::redact::private_debug!(BindPort);
