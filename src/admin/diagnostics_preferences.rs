//! Native diagnostic preferences, separate from actual report transmission.

use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fmt};

/// Actual native diagnostic settings. The fixed program normalizes its legacy
/// usage fields to fixed values; reading them does not establish report transmission.
#[derive(Clone, Deserialize)]
pub struct DiagnosticsOptions {
    /// Reported legacy accepted schema version, not an SDK consent record.
    #[serde(rename = "urAccepted")]
    pub usage_accepted_version: i64,
    /// Reported legacy seen schema version; not a verified configurable setting.
    #[serde(rename = "urSeen")]
    pub usage_seen_version: i64,
    #[serde(rename = "urUniqueId")]
    usage_identifier: String,
    #[serde(rename = "urURL")]
    usage_report_url: String,
    /// Reported legacy plaintext policy; a read does not establish transmission.
    #[serde(rename = "urPostInsecurely")]
    pub usage_post_insecurely: bool,
    /// Reported legacy initial delay; the fixed program ignored changes to it.
    #[serde(rename = "urInitialDelayS")]
    pub usage_initial_delay_seconds: u32,
    /// Current crash-reporting selection, independent of an actual upload.
    #[serde(rename = "crashReportingEnabled")]
    pub crash_reporting_enabled: bool,
    #[serde(rename = "crURL")]
    crash_report_url: String,
    /// Other actual options, potentially including private endpoint values.
    /// Ordinary Debug omits their values.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}
impl DiagnosticsOptions {
    /// Explicitly inspect the native legacy usage identifier. Redact before logging.
    pub fn usage_identifier(&self) -> &str {
        &self.usage_identifier
    }
    /// Inspect the actual legacy URL, without contacting it or claiming it is used.
    pub fn usage_report_url(&self) -> &str {
        &self.usage_report_url
    }
    /// Inspect the selected crash destination; values can contain private tokens.
    pub fn crash_report_url(&self) -> &str {
        &self.crash_report_url
    }
}
impl fmt::Debug for DiagnosticsOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DiagnosticsOptions")
            .field("usage_accepted_version", &self.usage_accepted_version)
            .field("usage_seen_version", &self.usage_seen_version)
            .field("crash_reporting_enabled", &self.crash_reporting_enabled)
            .field("extra_field_count", &self.extra.len())
            .finish_non_exhaustive()
    }
}

/// Explicit crash configuration changes. This does not generate a crash, upload
/// a report, alter legacy usage fields or accept terms on the caller's behalf.
#[derive(Clone, Default, Serialize)]
pub struct CrashReportingPatch {
    #[serde(
        rename = "crashReportingEnabled",
        skip_serializing_if = "Option::is_none"
    )]
    enabled: Option<bool>,
    #[serde(rename = "crURL", skip_serializing_if = "Option::is_none")]
    url: Option<String>,
}
impl CrashReportingPatch {
    /// Explicitly enable or disable native future crash reporting.
    pub fn enabled(mut self, value: bool) -> Self {
        self.enabled = Some(value);
        self
    }
    /// Select an HTTP(S) destination for a separately occurring native report.
    /// Query tokens remain private. Userinfo, fragments and control text are rejected.
    pub fn url(mut self, value: HttpUrl) -> Self {
        self.url = Some(value.0);
        self
    }
}
impl fmt::Debug for CrashReportingPatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CrashReportingPatch")
            .field("enabled", &self.enabled)
            .field("changes_url", &self.url.is_some())
            .finish()
    }
}

impl CrashReportingPatch {
    /// Count selected wire fields, including explicit clears.
    pub fn selected_field_count(&self) -> usize {
        usize::from(self.enabled.is_some()) + usize::from(self.url.is_some())
    }
    /// Whether no fields were selected.
    pub fn is_empty(&self) -> bool {
        self.selected_field_count() == 0
    }
    /// Validate all selected fields before submission.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for an invalid field selection or incompatible values. Returns
    /// `LimitExceeded` when selected data exceeds a patch budget.
    pub fn validate(&self) -> crate::Result<()> {
        crate::admin::preferences::validate_patch_budget(self).map_err(|error| {
            crate::core::validation_at(
                error,
                crate::error::context!("CrashReportingPatch::validate", Validate),
            )
        })
    }
}

/// An HTTP or HTTPS destination without credentials or a fragment.
#[non_exhaustive]
#[derive(Clone, Eq, PartialEq)]
pub struct HttpUrl(String);
impl HttpUrl {
    /// Validate the supplied value without performing I/O.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for a malformed HTTP(S) URL or `LimitExceeded` above 4,096 bytes.
    pub fn parse(value: &str) -> crate::Result<Self> {
        let url = crate::core::validated_url(
            value,
            &["http", "https"],
            crate::error::context!("HttpUrl::parse", Validate, Some("value")),
        )?;
        if url.fragment().is_some() {
            return Err(crate::Error::InvalidInput {
                reason: "HTTP destination cannot contain a fragment",
                issue: crate::InputIssue::Format,
                context: crate::error::context!("HttpUrl::parse", Validate, Some("value")),
            });
        }
        Ok(Self(value.to_owned()))
    }
    /// Borrow the validated representation.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl std::fmt::Debug for HttpUrl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "HttpUrl({})", crate::internal::redact::REDACTED_MARKER)
    }
}
#[test]
fn http_url_guards_destination_and_debug() {
    let value = HttpUrl::parse("https://example.invalid/path").unwrap();
    assert_eq!(value.as_str(), "https://example.invalid/path");
    assert_eq!(format!("{value:?}"), "HttpUrl([REDACTED])");
    assert!(HttpUrl::parse("http://example.invalid:0").is_err());
    assert!(HttpUrl::parse(&"a".repeat(4097)).is_err());
}
