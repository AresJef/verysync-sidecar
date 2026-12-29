//! Native LDAP configuration, independent of actual directory authentication.
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fmt};

/// LDAP transport selector reported by the fixed native program.
#[derive(Clone, Eq, PartialEq, Deserialize, Serialize)]
pub enum LdapTransport {
    /// Plain LDAP, selected explicitly for private loopback fixtures.
    #[serde(rename = "plain")]
    Plain,
    /// Native TLS selector; actual trust and login need separate evidence.
    #[serde(rename = "tls")]
    Tls,
    /// Native StartTLS selector; actual trust and login need separate evidence.
    #[serde(rename = "starttls")]
    StartTls,
    /// Unrecognized readback. Typed changes reject this value.
    #[serde(untagged)]
    Unknown(String),
}
impl fmt::Debug for LdapTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Plain => "LdapTransport::Plain",
            Self::Tls => "LdapTransport::Tls",
            Self::StartTls => "LdapTransport::StartTls",
            Self::Unknown(_) => "LdapTransport::Unknown([REDACTED])",
        })
    }
}
/// Actual native LDAP settings. Debug omits server/DN/filter and extra values.
#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LdapConfiguration {
    /// Native server:port, possibly empty when LDAP is not configured.
    pub address: String,
    /// Native user-bind template; `%s` inserts the supplied GUI username.
    #[serde(rename = "bindDN")]
    pub bind_dn: String,
    /// Selected native transport, separate from an observed TLS handshake.
    pub transport: LdapTransport,
    /// Actual certificate-verification bypass setting; false retains verification.
    pub insecure_skip_verify: bool,
    /// Optional native search base, empty for direct bind.
    #[serde(rename = "searchBaseDN")]
    pub search_base_dn: String,
    /// Optional native search filter; configuration does not prove membership.
    pub search_filter: String,
    /// Future native fields, retained for explicit inspection.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}
impl fmt::Debug for LdapConfiguration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LdapConfiguration")
            .field("transport", &self.transport)
            .field("insecure_skip_verify", &self.insecure_skip_verify)
            .field("extra_field_count", &self.extra.len())
            .finish_non_exhaustive()
    }
}

/// Explicit partial settings; this does not activate LDAP GUI authentication.
#[derive(Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LdapPatch {
    #[serde(skip_serializing_if = "Option::is_none")]
    address: Option<String>,
    #[serde(rename = "bindDN", skip_serializing_if = "Option::is_none")]
    bind_dn: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    transport: Option<LdapTransport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    insecure_skip_verify: Option<bool>,
    #[serde(rename = "searchBaseDN", skip_serializing_if = "Option::is_none")]
    search_base_dn: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    search_filter: Option<String>,
}
impl LdapPatch {
    /// Set the server and port without resolving DNS. Use `clear_address` to remove them.
    pub fn address(mut self, value: HostPort) -> Self {
        self.address = Some(value.0);
        self
    }
    /// Set the bind DN template. Empty text clears it. The SDK does not interpret DNs.
    pub fn bind_dn(mut self, value: impl Into<String>) -> Self {
        self.bind_dn = Some(value.into());
        self
    }
    /// Select the native transport; this does not install a trusted certificate.
    pub fn transport(mut self, value: LdapTransport) -> Self {
        self.transport = Some(value);
        self
    }
    /// Explicitly select certificate bypass. The default patch sends no change.
    pub fn insecure_skip_verify(mut self, value: bool) -> Self {
        self.insecure_skip_verify = Some(value);
        self
    }
    /// Set or clear the native optional search base.
    pub fn search_base_dn(mut self, value: impl Into<String>) -> Self {
        self.search_base_dn = Some(value.into());
        self
    }
    /// Set or clear the native optional search filter.
    pub fn search_filter(mut self, value: impl Into<String>) -> Self {
        self.search_filter = Some(value.into());
        self
    }
    pub(super) fn validate_fields(&self) -> crate::Result<()> {
        let invalid = || crate::Error::InvalidInput {
            reason: "LDAP patch is empty or has invalid native fields",
            issue: crate::InputIssue::Missing,
            context: crate::error::context!("LdapPatch::validate", Validate),
        };
        if self.is_empty() {
            return Err(invalid());
        }
        for text in [
            &self.address,
            &self.bind_dn,
            &self.search_base_dn,
            &self.search_filter,
        ]
        .into_iter()
        .flatten()
        {
            if text.contains('\0') {
                return Err(invalid());
            }
        }
        if matches!(self.transport, Some(LdapTransport::Unknown(_))) {
            return Err(invalid());
        }
        Ok(())
    }
}
impl fmt::Debug for LdapPatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LdapPatch")
            .field("changes_address", &self.address.is_some())
            .field("transport", &self.transport)
            .finish_non_exhaustive()
    }
}

/// Actual native authentication-mode readback after a single GUI PATCH.
#[derive(Clone, Debug)]
pub struct GuiAuthModeUpdate {
    /// API-key connection authenticated after the native GUI reload.
    pub client: crate::Client,
    /// Actual settings, independent of a successful directory login.
    pub configuration: crate::GuiAuthenticationConfig,
    /// The native selector equals the explicitly requested mode.
    pub requested_mode_matches: bool,
    /// The modifying request was acknowledged before read-only reconciliation.
    pub write_acknowledged: bool,
}

impl LdapPatch {
    /// Count selected wire fields, including explicit clears.
    pub fn selected_field_count(&self) -> usize {
        usize::from(self.address.is_some())
            + usize::from(self.bind_dn.is_some())
            + usize::from(self.transport.is_some())
            + usize::from(self.insecure_skip_verify.is_some())
            + usize::from(self.search_base_dn.is_some())
            + usize::from(self.search_filter.is_some())
    }
    /// Whether no fields were selected.
    pub fn is_empty(&self) -> bool {
        self.selected_field_count() == 0
    }
    /// Select an empty string for address. Omitting this field leaves it unchanged.
    pub fn clear_address(mut self) -> Self {
        self.address = Some(String::new());
        self
    }
    /// Select an empty string for bind DN. Omitting this field leaves it unchanged.
    pub fn clear_bind_dn(self) -> Self {
        self.bind_dn("")
    }
    /// Select an empty string for search base DN. Omitting this field leaves it unchanged.
    pub fn clear_search_base_dn(self) -> Self {
        self.search_base_dn("")
    }
    /// Select an empty string for search filter. Omitting this field leaves it unchanged.
    pub fn clear_search_filter(self) -> Self {
        self.search_filter("")
    }
    /// Validate all selected fields before submission.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for an invalid field selection or incompatible values.
    pub fn validate(&self) -> crate::Result<()> {
        self.validate_submission().map_err(|error| {
            crate::core::validation_at(
                error,
                crate::error::context!("LdapPatch::validate", Validate),
            )
        })
    }
    fn validate_submission(&self) -> crate::Result<()> {
        crate::admin::preferences::validate_patch_budget(self)?;
        for text in [&self.bind_dn, &self.search_base_dn, &self.search_filter]
            .into_iter()
            .flatten()
        {
            crate::internal::validate::patch_text(text)
                .map_err(crate::admin::preferences::validation_error)?;
        }
        self.validate_fields()
    }
}

/// A host with an explicit nonzero port.
#[non_exhaustive]
#[derive(Clone, Eq, PartialEq)]
pub struct HostPort(String);
impl HostPort {
    /// Validate the supplied value without performing I/O.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the LDAP address lacks a valid host and numeric port. Returns
    /// `LimitExceeded` when input exceeds its size budget.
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
                crate::error::context!("HostPort::parse", Validate, Some("value")),
            )
        })?;
        let url = crate::core::validated_url(
            &format!("ldap://{value}"),
            &["ldap"],
            crate::error::context!("HostPort::parse", Validate, Some("value")),
        )?;
        if url.port().is_none() || value.contains(['/', '?', '#']) {
            return Err(crate::Error::InvalidInput {
                reason: "expected a host and explicit port",
                issue: crate::InputIssue::Format,
                context: crate::error::context!("HostPort::parse", Validate, Some("value")),
            });
        }
        Ok(Self(value.to_owned()))
    }
    /// Borrow the validated representation.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl std::fmt::Debug for HostPort {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "HostPort({})", crate::internal::redact::REDACTED_MARKER)
    }
}
#[test]
fn host_port_guards_destination_and_debug() {
    let value = HostPort::parse("[::1]:389").unwrap();
    assert_eq!(value.as_str(), "[::1]:389");
    assert_eq!(format!("{value:?}"), "HostPort([REDACTED])");
    assert!(HostPort::parse("localhost:0").is_err());
    assert!(HostPort::parse(&"a".repeat(4097)).is_err());
}
