//! Additional native peer and creation-template selections.
use crate::{DeviceId, Error, IgnoredFolder, Result};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fmt};

/// The native introduction-source field. Missing fields are represented by an
/// outer Option, distinct from the explicit empty no-source value.
#[derive(Clone, Eq, PartialEq)]
pub enum IntroductionSource {
    /// Explicit native empty identity.
    None,
    /// Exact parsed native source identity.
    Device(DeviceId),
    /// Unknown readback retained privately; typed setters cannot submit it.
    Unknown(String),
}
impl Serialize for IntroductionSource {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(match self {
            Self::None => "",
            Self::Device(id) => id.as_str(),
            Self::Unknown(v) => v,
        })
    }
}
impl<'de> Deserialize<'de> for IntroductionSource {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        Ok(if text.is_empty() {
            Self::None
        } else {
            match DeviceId::parse(&text) {
                Ok(id) => Self::Device(id),
                Err(_) => Self::Unknown(text),
            }
        })
    }
}
impl fmt::Debug for IntroductionSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::None => "IntroductionSource::None",
            Self::Device(_) => "IntroductionSource::Device([REDACTED])",
            Self::Unknown(_) => "IntroductionSource::Unknown([REDACTED])",
        })
    }
}

/// Actual additional device selections. Missing fields remain absent. These
/// values do not prove introductions, encryption, connections or accepted data.
#[derive(Clone, Deserialize)]
pub struct DeviceAdvancedConfig {
    /// Expected native certificate-name selection; empty retains native policy.
    #[serde(rename = "certName")]
    pub certificate_name: Option<String>,
    /// Whether this peer is configured as an introducer.
    #[serde(rename = "introducer")]
    pub introducer: Option<bool>,
    /// Whether the engine is configured to skip introduction removals.
    #[serde(rename = "skipIntroductionRemovals")]
    pub skip_introduction_removals: Option<bool>,
    /// Missing or null gives `None`. An empty string gives
    /// `Some(IntroductionSource::None)`, meaning explicitly no source.
    /// A valid ID gives `Some(IntroductionSource::Device(id))`. Other nonempty
    /// text gives `Some(IntroductionSource::Unknown(text))`.
    /// To change the source, use [`DeviceAdvancedPatch::introduced_by`].
    #[serde(rename = "introducedBy")]
    pub introduced_by: Option<IntroductionSource>,
    /// Native peer network rules; not controller routes or firewall rules.
    #[serde(rename = "allowedNetworks")]
    pub allowed_networks: Option<Vec<String>>,
    /// Whether the engine can accept future folder offers automatically.
    #[serde(rename = "autoAcceptFolders")]
    pub auto_accept_folders: Option<bool>,
    /// Native outstanding request budget in KiB; zero retains native policy.
    #[serde(rename = "maxRequestKiB")]
    pub max_request_kib: Option<u32>,
    /// Native untrusted-peer selection; does not establish encryption.
    #[serde(rename = "untrusted")]
    pub untrusted: Option<bool>,
    /// Native desired connection count; zero retains native policy.
    #[serde(rename = "numConnections")]
    pub num_connections: Option<u32>,
    /// Native peer-specific remote-name adoption selection.
    #[serde(rename = "overwriteRemoteDeviceNamesOnConnect")]
    pub overwrite_remote_device_names_on_connect: Option<bool>,
    /// Explicit complete ignored-folder list for this peer or template.
    #[serde(rename = "ignoredFolders")]
    pub ignored_folders: Option<Vec<IgnoredFolder>>,
    /// Native `selfed` classification flag; not proof of account ownership.
    #[serde(rename = "selfed")]
    pub self_classification: Option<bool>,
    #[serde(flatten)]
    extra: BTreeMap<String, serde_json::Value>,
}
impl DeviceAdvancedConfig {
    pub(crate) fn from_fields(fields: &BTreeMap<String, serde_json::Value>) -> Result<Self> {
        serde_json::from_value(
            serde_json::to_value(fields)
                .map_err(|_| invalid("device options cannot be encoded"))?,
        )
        .map_err(|_| invalid("device options do not match their native schema"))
    }
}
impl fmt::Debug for DeviceAdvancedConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceAdvancedConfig")
            .field("extra_field_count", &self.extra.len())
            .finish_non_exhaustive()
    }
}

/// Explicit additional peer selections, shared by the existing DevicePatch and
/// creation-default APIs. Selecting an ignored list replaces that entire list.
#[derive(Clone, Default, Serialize)]
pub struct DeviceAdvancedPatch {
    #[serde(rename = "selfed", skip_serializing_if = "Option::is_none")]
    self_classification: Option<bool>,
    #[serde(rename = "certName", skip_serializing_if = "Option::is_none")]
    certificate_name: Option<String>,
    #[serde(rename = "introducer", skip_serializing_if = "Option::is_none")]
    introducer: Option<bool>,
    #[serde(
        rename = "skipIntroductionRemovals",
        skip_serializing_if = "Option::is_none"
    )]
    skip_introduction_removals: Option<bool>,
    #[serde(rename = "introducedBy", skip_serializing_if = "Option::is_none")]
    introduced_by: Option<IntroductionSource>,
    #[serde(rename = "allowedNetworks", skip_serializing_if = "Option::is_none")]
    allowed_networks: Option<Vec<String>>,
    #[serde(rename = "autoAcceptFolders", skip_serializing_if = "Option::is_none")]
    auto_accept_folders: Option<bool>,
    #[serde(rename = "maxRequestKiB", skip_serializing_if = "Option::is_none")]
    max_request_kib: Option<u32>,
    #[serde(rename = "untrusted", skip_serializing_if = "Option::is_none")]
    untrusted: Option<bool>,
    #[serde(rename = "numConnections", skip_serializing_if = "Option::is_none")]
    num_connections: Option<u32>,
    #[serde(
        rename = "overwriteRemoteDeviceNamesOnConnect",
        skip_serializing_if = "Option::is_none"
    )]
    overwrite_remote_device_names_on_connect: Option<bool>,
    #[serde(rename = "ignoredFolders", skip_serializing_if = "Option::is_none")]
    ignored_folders: Option<Vec<IgnoredFolder>>,
}
impl DeviceAdvancedPatch {
    /// Select the native `selfed` flag without changing the device certificate
    /// identity or proving ownership of an official account.
    pub fn self_classification(mut self, value: bool) -> Self {
        self.self_classification = Some(value);
        self
    }
    /// Set the expected certificate name. An empty name retains engine policy.
    pub fn certificate_name(mut self, value: impl Into<String>) -> Self {
        self.certificate_name = Some(value.into());
        self
    }
    /// Choose whether to trust this peer as an introducer.
    pub fn introducer(mut self, value: bool) -> Self {
        self.introducer = Some(value);
        self
    }
    /// Choose whether to skip introduction removals.
    pub fn skip_introduction_removals(mut self, value: bool) -> Self {
        self.skip_introduction_removals = Some(value);
        self
    }
    /// Set the introduction source with `Some(id)` or clear it with `None`.
    /// Omit this setter to leave the source unchanged.
    pub fn introduced_by(mut self, value: Option<DeviceId>) -> Self {
        self.introduced_by =
            Some(value.map_or(IntroductionSource::None, IntroductionSource::Device));
        self
    }
    /// Replace this peer's network rules without changing controller routes.
    pub fn allowed_networks(mut self, value: Vec<String>) -> Self {
        self.allowed_networks = Some(value);
        self
    }
    /// Allow or prevent automatic registration of future folder offers.
    pub fn auto_accept_folders(mut self, value: bool) -> Self {
        self.auto_accept_folders = Some(value);
        self
    }
    /// Set the outstanding request budget in KiB. Zero uses engine policy.
    pub fn max_request_kib(mut self, value: u32) -> Self {
        self.max_request_kib = Some(value);
        self
    }
    /// Mark this peer trusted or untrusted. Verify encryption separately.
    pub fn untrusted(mut self, value: bool) -> Self {
        self.untrusted = Some(value);
        self
    }
    /// Request a connection count. Zero uses engine policy.
    pub fn num_connections(mut self, value: u32) -> Self {
        self.num_connections = Some(value);
        self
    }
    /// Choose whether to adopt remote device names on connection.
    pub fn overwrite_remote_device_names_on_connect(mut self, value: bool) -> Self {
        self.overwrite_remote_device_names_on_connect = Some(value);
        self
    }
    /// Replace the complete ignored-folder list for this peer or template.
    pub fn ignored_folders(mut self, value: Vec<IgnoredFolder>) -> Self {
        self.ignored_folders = Some(value);
        self
    }
    pub(super) fn validate_fields(&self) -> Result<()> {
        if [self.max_request_kib, self.num_connections]
            .into_iter()
            .flatten()
            .any(|v| v > i32::MAX as u32)
        {
            return Err(Error::InvalidInput {
                reason: "device selection exceeds the native integer range",
                issue: crate::InputIssue::OutOfRange,
                context: crate::error::context!("DeviceAdvancedPatch::validate", Validate),
            });
        }
        for folder in self.ignored_folders.iter().flatten() {
            crate::admin::preferences::check_text(
                &folder.time,
                128,
                crate::error::context!("DeviceAdvancedPatch::validate", Validate),
            )?;
            folder.validate_for_write()?;
        }
        if self
            .certificate_name
            .as_ref()
            .is_some_and(|v| v.chars().any(char::is_control))
            || self
                .allowed_networks
                .iter()
                .flatten()
                .any(|s| s.trim().is_empty() || s.chars().any(char::is_control))
            || matches!(self.introduced_by, Some(IntroductionSource::Unknown(_)))
        {
            return Err(invalid(
                "additional device selection contains invalid fields",
            ));
        }
        if self.is_empty() {
            return Err(invalid(
                "additional device patch must contain at least one field",
            ));
        }
        Ok(())
    }
    pub(crate) fn matches(&self, fields: &BTreeMap<String, serde_json::Value>) -> bool {
        serde_json::to_value(self).is_ok_and(|body| {
            body.as_object()
                .is_some_and(|v| v.iter().all(|(key, value)| fields.get(key) == Some(value)))
        })
    }
}
impl fmt::Debug for DeviceAdvancedPatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceAdvancedPatch")
            .finish_non_exhaustive()
    }
}
fn invalid(reason: &'static str) -> Error {
    Error::InvalidInput {
        reason,
        issue: crate::InputIssue::Format,
        context: crate::error::context!("DeviceAdvancedPatch::validate", Validate),
    }
}

impl DeviceAdvancedPatch {
    /// Count selected wire fields, including explicit clears.
    pub fn selected_field_count(&self) -> usize {
        usize::from(self.self_classification.is_some())
            + usize::from(self.certificate_name.is_some())
            + usize::from(self.introducer.is_some())
            + usize::from(self.skip_introduction_removals.is_some())
            + usize::from(self.introduced_by.is_some())
            + usize::from(self.allowed_networks.is_some())
            + usize::from(self.auto_accept_folders.is_some())
            + usize::from(self.max_request_kib.is_some())
            + usize::from(self.untrusted.is_some())
            + usize::from(self.num_connections.is_some())
            + usize::from(self.overwrite_remote_device_names_on_connect.is_some())
            + usize::from(self.ignored_folders.is_some())
    }
    /// Whether no fields were selected.
    pub fn is_empty(&self) -> bool {
        self.selected_field_count() == 0
    }
    /// Clear the configured certificate name by sending an empty string.
    pub fn clear_certificate_name(self) -> Self {
        self.certificate_name("")
    }
    /// Replace all allowed network rules with an empty list.
    pub fn clear_allowed_networks(self) -> Self {
        self.allowed_networks(Vec::new())
    }
    /// Clear the entire ignored-folder list for this peer or template.
    pub fn clear_ignored_folders(self) -> Self {
        self.ignored_folders(Vec::new())
    }
    pub(crate) fn validate_for_write(&self) -> Result<()> {
        self.validate()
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
                crate::error::context!("DeviceAdvancedPatch::validate", Validate),
            )
        })
    }
    fn validate_submission(&self) -> crate::Result<()> {
        self.validate_fields()?;
        crate::admin::preferences::validate_patch(self)
    }
}

#[test]
fn ignored_folder_time_limit_applies_to_direct_and_nested_patches() -> Result<()> {
    for n in [128, 129, 1024, 1025] {
        let folder = IgnoredFolder {
            id: crate::FolderId::parse("synthetic")?,
            label: String::new(),
            time: "a".repeat(n),
            extra: Default::default(),
        };
        let advanced = DeviceAdvancedPatch::default().ignored_folders(vec![folder]);
        for (result, entry) in [
            (advanced.validate(), "DeviceAdvancedPatch::validate"),
            (
                crate::DevicePatch::default()
                    .advanced_configuration(advanced)
                    .validate(),
                "DevicePatch::validate",
            ),
        ] {
            if n == 128 {
                result?;
                continue;
            }
            let error = result.unwrap_err();
            assert!(matches!(
                error,
                Error::LimitExceeded {
                    resource: crate::LimitResource::InputBytes,
                    limit: 128,
                    ..
                }
            ));
            assert_eq!(error.location().entry(), entry);
            assert_eq!(error.location().parameter(), None);
        }
    }
    Ok(())
}
