//! Identity-bound complete documents with explicit typed edits.
use super::{FolderDefaults, FolderDefaultsPatch, GeneralOptions, GeneralOptionsPatch};
use crate::{DeviceConfig, DeviceId, DevicePatch, Error, FolderConfig, PathStyle, Result};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::Value;
use std::{collections::BTreeMap, fmt};

#[derive(Clone, Default)]
struct EditLog {
    sections: BTreeMap<&'static str, EditLog>,
    // A missing original key is distinct from an explicit JSON null.
    originals: BTreeMap<String, Option<Value>>,
}

impl EditLog {
    fn matches(&self, desired: &Value, observed: &Value) -> bool {
        let (Some(fields), Some(actual)) = (desired.as_object(), observed.as_object()) else {
            return false;
        };
        let added = self.originals.values().filter(|old| old.is_none()).count();
        actual.len() + added == fields.len()
            && fields.iter().all(|(key, value)| {
                let current = actual.get(key);
                if let Some(old) = self.originals.get(key) {
                    return old.as_ref() == current;
                }
                if let Some(section) = self.sections.get(key.as_str()) {
                    return current.is_some_and(|fresh| section.matches(value, fresh));
                }
                current == Some(value)
            })
    }
}

/// Edit a fresh snapshot locally, then explicitly submit the reviewed document.
/// Complete native configuration, retaining unknown fields and private values.
/// Obtain it through [`crate::admin::AdminClient::configuration`]. Typed edits retain displaced
/// values for a stale-snapshot check. It cannot be deserialized from
/// arbitrary JSON or rebound to another instance. Debug omits document values.
#[derive(Clone)]
pub struct ConfigurationSnapshot {
    pub(crate) identity: DeviceId,
    pub(crate) style: PathStyle,
    version: u64,
    edit_log: EditLog,
    pub(crate) document: Value,
}
fn snapshot_result<T>(context: crate::ErrorContext, work: impl FnOnce() -> Result<T>) -> Result<T> {
    work().map_err(|error| crate::core::validation_at(error, context))
}

impl ConfigurationSnapshot {
    pub(crate) fn from_native(
        identity: DeviceId,
        style: PathStyle,
        document: Value,
    ) -> Result<Self> {
        let version = document
            .get("version")
            .and_then(Value::as_u64)
            .ok_or_else(shape)?;
        for section in ["gui", "ldap", "relayServer"] {
            if !document.get(section).is_some_and(Value::is_object) {
                return Err(shape());
            }
        }
        if !document
            .get("remoteIgnoredDevices")
            .is_some_and(Value::is_array)
        {
            return Err(shape());
        }
        let snapshot = Self {
            identity,
            style,
            version,
            edit_log: EditLog::default(),
            document,
        };
        snapshot.general_options()?;
        snapshot.folder_defaults()?;
        snapshot.device_defaults()?;
        // Validate one record at a time, including records after our identity.
        for folder in snapshot.array("folders")? {
            crate::folders::WireFolder::deserialize(folder)
                .map_err(|_| shape())?
                .into_config(style)?;
        }
        let mut found_identity = false;
        for device in snapshot.array("devices")? {
            let device = DeviceConfig::deserialize(device).map_err(|_| shape())?;
            found_identity |= device.device_id == snapshot.identity;
        }
        if !found_identity {
            return Err(shape());
        }
        Ok(snapshot)
    }
    /// Native configuration format version, independent of program version.
    pub fn version(&self) -> u64 {
        self.version
    }
    /// Inspect all native values explicitly, including credentials. Review and
    /// redact them before logging or publishing. Target paths keep native syntax.
    pub fn native_document(&self) -> &Value {
        &self.document
    }
    /// Read general options in this snapshot, without another request.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the snapshot cannot be decoded as general options.
    pub fn general_options(&self) -> Result<GeneralOptions> {
        snapshot_result(
            crate::error::context!("ConfigurationSnapshot::general_options", Validate),
            || self.decode(&["options"]),
        )
    }
    /// Read actual diagnostic settings, retaining fixed legacy usage information.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the snapshot cannot be decoded as diagnostics options.
    pub fn diagnostics_options(&self) -> Result<crate::DiagnosticsOptions> {
        snapshot_result(
            crate::error::context!("ConfigurationSnapshot::diagnostics_options", Validate),
            || self.decode(&["options"]),
        )
    }
    /// Read event logging, thumbnail and proxy selections with target-side paths.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the snapshot cannot be decoded as system preferences.
    pub fn system_preferences(&self) -> Result<crate::SystemPreferences> {
        snapshot_result(
            crate::error::context!("ConfigurationSnapshot::system_preferences", Validate),
            || {
                let wire: crate::system_preferences::WireSystemPreferences =
                    self.decode(&["options"])?;
                wire.into_public(self.style)
            },
        )
    }
    /// Edit explicit target selections without opening files or starting a proxy.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the requested system preferences cannot be applied to the stored
    /// configuration.
    pub fn set_system_preferences(&mut self, patch: &crate::SystemPreferencesPatch) -> Result<()> {
        snapshot_result(
            crate::error::context!(
                "ConfigurationSnapshot::set_system_preferences",
                Validate,
                Some("patch")
            ),
            || self.merge_value(&["options"], patch.body(self.style)?),
        )
    }
    /// Edit only explicit native crash settings, without uploading or accepting terms.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the requested crash reporting cannot be applied to the stored
    /// configuration.
    pub fn set_crash_reporting(&mut self, patch: &crate::CrashReportingPatch) -> Result<()> {
        snapshot_result(
            crate::error::context!(
                "ConfigurationSnapshot::set_crash_reporting",
                Validate,
                Some("patch")
            ),
            || {
                patch.validate()?;
                self.merge(&["options"], patch)
            },
        )
    }
    /// Edit explicit discovery/listener options without establishing reachability.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the requested network configuration cannot be applied to the
    /// stored configuration.
    pub fn set_network_configuration(&mut self, patch: &crate::NetworkPatch) -> Result<()> {
        snapshot_result(
            crate::error::context!(
                "ConfigurationSnapshot::set_network_configuration",
                Validate,
                Some("patch")
            ),
            || {
                patch.validate()?;
                self.merge(&["options"], patch)
            },
        )
    }
    /// Edit explicit transport options without establishing NAT or peer effects.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the requested transport configuration cannot be applied to the
    /// stored configuration.
    pub fn set_transport_configuration(&mut self, patch: &crate::TransportPatch) -> Result<()> {
        snapshot_result(
            crate::error::context!(
                "ConfigurationSnapshot::set_transport_configuration",
                Validate,
                Some("patch")
            ),
            || {
                patch.validate()?;
                self.merge(&["options"], patch)
            },
        )
    }
    /// Edit only the selected GUI preferences, retaining credentials and listener.
    /// Saving this document can reload the native GUI handler.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the requested GUI preferences cannot be applied to the stored
    /// configuration.
    pub fn set_gui_preferences(&mut self, patch: &crate::GuiPreferencesPatch) -> Result<()> {
        snapshot_result(
            crate::error::context!(
                "ConfigurationSnapshot::set_gui_preferences",
                Validate,
                Some("patch")
            ),
            || {
                patch.validate()?;
                self.merge(&["gui"], patch)
            },
        )
    }
    /// Edit explicit GUI listener selections using this snapshot's target syntax.
    /// A save can invalidate the current endpoint; prepare its replacement first.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the requested GUI listener cannot be applied to the stored
    /// configuration.
    pub fn set_gui_listener(&mut self, patch: &crate::GuiListenerPatch) -> Result<()> {
        snapshot_result(
            crate::error::context!(
                "ConfigurationSnapshot::set_gui_listener",
                Validate,
                Some("patch")
            ),
            || self.merge_value(&["gui"], patch.body(self.style)?),
        )
    }
    /// Select local GUI credentials in the document. Saving submits the password
    /// to native hashing; a stored password is not proof of a successful login.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the requested GUI credentials cannot be applied to the stored
    /// configuration.
    pub fn set_gui_credentials(&mut self, credentials: &crate::GuiCredentials) -> Result<()> {
        self.merge_value(
            &["gui"],
            credentials.patch_body(crate::error::context!(
                "ConfigurationSnapshot::set_gui_credentials",
                Validate,
                Some("credentials")
            ))?,
        )
    }
    /// Select a known GUI authentication mode. LDAP configuration and actual
    /// login verification remain separate operations.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the requested GUI auth mode cannot be applied to the stored
    /// configuration.
    pub fn set_gui_auth_mode(&mut self, mode: &crate::GuiAuthMode) -> Result<()> {
        if matches!(mode, crate::GuiAuthMode::Unknown(_)) {
            return Err(Error::InvalidInput {
                reason: "unknown GUI authentication mode cannot be submitted",
                issue: crate::InputIssue::Format,
                context: crate::error::context!(
                    "ConfigurationSnapshot::set_gui_auth_mode",
                    Validate,
                    Some("mode")
                ),
            });
        }
        self.merge_value(&["gui"], serde_json::json!({"authMode":mode}))
    }
    /// Select an explicit key with at least 20 ASCII bytes. Retain it before
    /// saving; existing clients keep their old key and do not reconnect implicitly.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the requested GUI API key cannot be applied to the stored
    /// configuration.
    pub fn set_gui_api_key(&mut self, key: &crate::admin::ReplacementApiKey) -> Result<()> {
        let key = crate::ApiKey::from(key.clone());
        let header = key.header();
        let value = header.to_str().map_err(|_| Error::InvalidInput {
            reason: "replacement key cannot be encoded",
            issue: crate::InputIssue::Format,
            context: crate::error::context!(
                "ConfigurationSnapshot::set_gui_api_key",
                Validate,
                Some("key")
            ),
        })?;
        self.merge_value(&["gui"], serde_json::json!({"apiKey":value}))
    }
    /// Read the folder creation template, including possibly empty ID/path fields.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the snapshot cannot be decoded as folder defaults.
    pub fn folder_defaults(&self) -> Result<FolderDefaults> {
        snapshot_result(
            crate::error::context!("ConfigurationSnapshot::folder_defaults", Validate),
            || self.decode(&["defaults", "folder"]),
        )
    }
    /// Read the global default-ignore template, separate from per-folder files.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the snapshot cannot be decoded as default ignore patterns.
    pub fn default_ignore_patterns(&self) -> Result<crate::IgnoreDefaults> {
        snapshot_result(
            crate::error::context!("ConfigurationSnapshot::default_ignore_patterns", Validate),
            || self.decode(&["defaults", "ignores"]),
        )
    }
    /// Edit only the ordered template lines, retaining unknown native values.
    /// Saving or parsing this template does not alter existing ignore files.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the snapshot cannot accept the default ignore rules.
    pub fn set_default_ignore_patterns(&mut self, patterns: &crate::IgnorePatterns) -> Result<()> {
        snapshot_result(
            crate::error::context!(
                "ConfigurationSnapshot::set_default_ignore_patterns",
                Validate,
                Some("patterns")
            ),
            || {
                self.default_ignore_patterns()?;
                self.merge_value(
                    &["defaults", "ignores"],
                    serde_json::json!({"lines":patterns.patterns()}),
                )
            },
        )
    }
    /// Read the device creation template, independent of live peers.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the snapshot cannot be decoded as device defaults.
    pub fn device_defaults(&self) -> Result<crate::DeviceDefaults> {
        snapshot_result(
            crate::error::context!("ConfigurationSnapshot::device_defaults", Validate),
            || self.decode(&["defaults", "device"]),
        )
    }
    /// Read configured devices, including this snapshot's local identity.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the snapshot cannot be decoded as devices.
    pub fn devices(&self) -> Result<Vec<DeviceConfig>> {
        snapshot_result(
            crate::error::context!("ConfigurationSnapshot::devices", Validate),
            || self.decode(&["devices"]),
        )
    }
    /// Read configured folders with the target's path syntax, without local I/O.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the snapshot cannot be decoded as folders.
    pub fn folders(&self) -> Result<Vec<FolderConfig>> {
        snapshot_result(
            crate::error::context!("ConfigurationSnapshot::folders", Validate),
            || {
                let folders: Vec<crate::folders::WireFolder> = self.decode(&["folders"])?;
                folders
                    .into_iter()
                    .map(|folder| folder.into_config(self.style))
                    .collect()
            },
        )
    }
    /// Edit explicit general fields while retaining every other native value.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the requested general options cannot be applied to the stored
    /// configuration.
    pub fn set_general_options(&mut self, patch: &GeneralOptionsPatch) -> Result<()> {
        snapshot_result(
            crate::error::context!(
                "ConfigurationSnapshot::set_general_options",
                Validate,
                Some("patch")
            ),
            || {
                patch.validate()?;
                self.merge(&["options"], patch)
            },
        )
    }
    /// Edit future-folder defaults without changing existing registrations.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the requested folder defaults cannot be applied to the stored
    /// configuration.
    pub fn set_folder_defaults(&mut self, patch: &FolderDefaultsPatch) -> Result<()> {
        snapshot_result(
            crate::error::context!(
                "ConfigurationSnapshot::set_folder_defaults",
                Validate,
                Some("patch")
            ),
            || {
                patch.validate()?;
                self.merge(&["defaults", "folder"], patch)
            },
        )
    }
    /// Edit a future-folder versioning policy while retaining native location,
    /// inactive parameters and every unrelated complete-document field.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the requested folder default versioning cannot be applied to the
    /// stored configuration.
    pub fn set_folder_default_versioning(
        &mut self,
        policy: crate::FolderVersioningPolicy,
    ) -> Result<()> {
        snapshot_result(
            crate::error::context!(
                "ConfigurationSnapshot::set_folder_default_versioning",
                Validate,
                Some("policy")
            ),
            || {
                policy.validate()?;
                let mut expected = self.default_versioning()?;
                policy.apply(&mut expected)?;
                self.replace_versioning(expected)
            },
        )
    }
    /// Edit only the future-folder archive location using its selected backend.
    /// No archive migration or controller filesystem access is performed.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the requested folder default archive location cannot be applied
    /// to the stored configuration.
    pub fn set_folder_default_archive_location(
        &mut self,
        location: &crate::VersionArchiveLocation,
    ) -> Result<()> {
        snapshot_result(
            crate::error::context!(
                "ConfigurationSnapshot::set_folder_default_archive_location",
                Validate,
                Some("location")
            ),
            || {
                let path = location.protocol(self.style)?;
                let mut expected = self.default_versioning()?;
                expected.filesystem_path = path.into();
                expected.filesystem_type = location.filesystem_type().into();
                self.replace_versioning(expected)
            },
        )
    }
    /// Edit future-device defaults; unknown enum inputs are rejected.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the requested device defaults cannot be applied to the stored
    /// configuration.
    pub fn set_device_defaults(&mut self, patch: &DevicePatch) -> Result<()> {
        snapshot_result(
            crate::error::context!(
                "ConfigurationSnapshot::set_device_defaults",
                Validate,
                Some("patch")
            ),
            || {
                patch.validate()?;
                self.merge(&["defaults", "device"], patch)
            },
        )
    }
    fn default_versioning(&self) -> Result<crate::FolderVersioningConfiguration> {
        let versioning =
            self.document
                .pointer("/defaults/folder/versioning")
                .ok_or(Error::InvalidInput {
                    reason: "native default versioning configuration is absent",
                    issue: crate::InputIssue::Format,
                    context: crate::error::context!("AdminClient::configuration", Validate),
                })?;
        crate::FolderVersioningConfiguration::deserialize(versioning).map_err(|_| {
            Error::InvalidInput {
                reason: "native default versioning configuration has an unknown schema",
                issue: crate::InputIssue::Format,
                context: crate::error::context!("AdminClient::configuration", Validate),
            }
        })
    }

    fn replace_versioning(&mut self, expected: crate::FolderVersioningConfiguration) -> Result<()> {
        // Move every owned string and subtree into its final slot, including
        // inactive parameters and flattened fields of arbitrary size.
        let crate::FolderVersioningConfiguration {
            kind,
            params,
            cleanup_interval_seconds,
            filesystem_path,
            filesystem_type,
            extra,
        } = expected;
        let params = params
            .into_iter()
            .map(|(key, value)| (key, Value::String(value)))
            .collect();
        let mut fields: serde_json::Map<_, _> = extra.into_iter().collect();
        fields.insert("type".into(), kind.into());
        fields.insert("params".into(), Value::Object(params));
        fields.insert("cleanupIntervalS".into(), cleanup_interval_seconds.into());
        fields.insert("fsPath".into(), filesystem_path.into());
        fields.insert("fsType".into(), filesystem_type.into());
        let versioning = Value::Object(fields);
        let patch = Value::Object([("versioning".into(), versioning)].into_iter().collect());
        self.merge_value(&["defaults", "folder"], patch)
    }

    fn array(&self, key: &str) -> Result<&[Value]> {
        self.document
            .get(key)
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .ok_or_else(shape)
    }

    fn decode<T: DeserializeOwned>(&self, path: &[&str]) -> Result<T> {
        let value = path
            .iter()
            .try_fold(&self.document, |value, key| value.get(*key))
            .ok_or_else(shape)?;
        T::deserialize(value).map_err(|_| shape())
    }
    fn merge(&mut self, path: &[&'static str], patch: &impl Serialize) -> Result<()> {
        self.merge_value(path, serde_json::to_value(patch).map_err(|_| shape())?)
    }

    fn merge_value(&mut self, path: &[&'static str], patch: Value) -> Result<()> {
        let Value::Object(fields) = patch else {
            return Err(shape());
        };
        if fields.is_empty() {
            return Err(Error::InvalidInput {
                reason: "configuration patch must contain at least one field",
                issue: crate::InputIssue::Format,
                context: crate::error::context!("AdminClient::configuration", Validate),
            });
        }
        let mut section = &mut self.document;
        let mut log = &mut self.edit_log;
        for &key in path {
            section = section.get_mut(key).ok_or_else(shape)?;
            log = log.sections.entry(key).or_default();
        }
        let target = section.as_object_mut().ok_or_else(shape)?;
        for (key, replacement) in fields {
            let displaced = target.insert(key.clone(), replacement);
            log.originals.entry(key).or_insert(displaced);
        }
        Ok(())
    }

    pub(crate) fn matches_original(&self, scope: ConfigurationScope, fresh: &Value) -> bool {
        let key = match scope {
            ConfigurationScope::Complete => return self.edit_log.matches(&self.document, fresh),
            ConfigurationScope::Options => "options",
            ConfigurationScope::Gui => "gui",
        };
        let (Some(desired), Some(observed)) = (self.document.get(key), fresh.get(key)) else {
            return false;
        };
        match self.edit_log.sections.get(key) {
            Some(log) => log.matches(desired, observed),
            None => desired == observed,
        }
    }
}
impl fmt::Debug for ConfigurationSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConfigurationSnapshot")
            .field("version", &self.version)
            .field(
                "has_changes",
                &(!self.matches_original(ConfigurationScope::Complete, &self.document)),
            )
            .finish_non_exhaustive()
    }
}
fn shape() -> Error {
    Error::InvalidInput {
        reason: "native configuration does not match the required complete schema",
        issue: crate::InputIssue::Missing,
        context: crate::error::context!("AdminClient::configuration", Validate),
    }
}

/// Actual readback and native application flag after an explicit complete PUT.
#[derive(Clone, Debug)]
pub struct ConfigurationUpdate {
    /// Newly observed full configuration, retaining unmodeled native values.
    pub configuration: ConfigurationSnapshot,
    /// Whether the entire submitted document equals this actual readback.
    pub requested_fields_match: bool,
    /// Independent native application status; not a stable-storage receipt.
    pub application_state: super::ConfigurationSyncState,
}

/// Acknowledgement of one complete GUI PUT, without following a changed endpoint
/// or guessing replacement credentials. This does not establish stored readback,
/// listener state, GUI visibility or successful authentication.
#[derive(Debug)]
pub struct GuiConfigurationReplacement {
    /// Actual GUI configuration observed immediately before dispatch.
    pub previous_configuration: crate::GuiAuthenticationConfig,
    /// Native HTTP acknowledgement. Debug omits potentially private body values.
    pub acknowledgement: crate::ResponseReceipt,
}

/// Scope of one complete native configuration replacement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ConfigurationScope {
    /// All sections, including untouched native fields.
    Complete,
    /// The complete options section.
    Options,
    /// The complete GUI section on the selected connection.
    Gui,
}

/// The request and separately observed document and application state.
#[derive(Debug)]
#[non_exhaustive]
#[must_use]
pub struct ConfigurationSaveReport {
    /// Native scope selected by the caller.
    pub scope: ConfigurationScope,
    /// Dispatch and completion of the initial reply.
    pub write: crate::ManagementWriteEvidence,
    /// Original result. An empty value means the current scoped document
    /// already matched and no PUT was needed.
    pub original: Result<Option<crate::ResponseReceipt>>,
    /// Complete current authenticated snapshot when available.
    pub configuration: Option<ConfigurationSnapshot>,
    /// Whether the complete selected scope equals the requested document.
    pub scope_matches: Option<bool>,
    /// Independently reported application state, when readable.
    pub application_state: Option<super::ConfigurationSyncState>,
    /// Why the configuration could not safely be read after dispatch.
    pub observation_error: Option<Error>,
    /// Why the native application status could not be confirmed.
    pub application_error: Option<Error>,
}

impl ConfigurationSaveReport {
    /// Read whether the current scope matches. Inspect application status separately.
    pub fn operation_summary(&self) -> crate::OperationSummary<'_, Option<bool>> {
        use crate::operation_summary::{summarize_management, OperationObservation};
        summarize_management(
            self.write,
            self.completion(),
            OperationObservation::current_if(self.configuration.is_some()),
            self.scope_matches,
            self.original.as_ref().err(),
            self.observation_error
                .as_ref()
                .or(self.application_error.as_ref()),
        )
    }

    /// Classify the configuration values. Inspect application state separately.
    pub fn completion(&self) -> crate::OperationCompletion {
        use crate::OperationCompletion as Completion;
        if self.write.response_complete
            && matches!(
                self.original,
                Err(Error::Authentication { .. } | Error::AccessDenied { .. })
            )
        {
            return Completion::GoalNotMet;
        }
        match self.scope_matches {
            Some(true) => Completion::Completed,
            Some(false) => Completion::GoalNotMet,
            None if !self.write.dispatched => Completion::GoalNotMet,
            None => Completion::Unconfirmed,
        }
    }
}

#[test]
fn original_scope_includes_unknown_keys_and_whole_replaced_objects() -> Result<()> {
    use serde_json::json;
    use ConfigurationScope::*;
    let original = json!({
        "gui":{"old":null}, "options":{"unknown":1},
        "defaults":{"folder":{"versioning":{"type":"simple","unknown":1,"params":{},"cleanupIntervalS":60,"fsType":"basic","fsPath":""}}},
        "extra":true
    });
    let mut snapshot = ConfigurationSnapshot {
        identity: DeviceId::parse(
            "AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA",
        )?,
        style: PathStyle::Unix,
        version: 1,
        document: original.clone(),
        edit_log: EditLog::default(),
    };
    snapshot.merge_value(&["options"], json!({"added":null}))?;
    snapshot.merge_value(&["gui"], json!({"old":"first"}))?;
    snapshot.merge_value(&["gui"], json!({"old":"second"}))?;
    for scheme in ["ftp", "sftp"] {
        let uri = format!("{scheme}://archive.invalid/future");
        snapshot.set_folder_default_archive_location(
            &crate::VersionArchiveLocation::remote_uri(&uri)?,
        )?;
        let versioning = snapshot.default_versioning()?;
        assert_eq!(versioning.filesystem_type, scheme);
        assert_eq!(versioning.filesystem_path, uri);
        assert_eq!(versioning.extra["unknown"], 1);
    }
    for scope in [Complete, Options, Gui] {
        assert!(snapshot.matches_original(scope, &original));
        assert!(!snapshot.matches_original(scope, snapshot.native_document()));
    }
    let mut fresh = original.clone();
    fresh["defaults"]["folder"]["versioning"]["unknown"] = json!(2);
    assert!(!snapshot.matches_original(Complete, &fresh));
    assert!(snapshot.matches_original(Options, &fresh));
    assert!(snapshot.matches_original(Gui, &fresh));
    for (scope, key) in [(Options, "options"), (Gui, "gui")] {
        for changed in [
            json!({}),
            json!({"other":1}),
            json!({"old":null,"unknown":1}),
        ] {
            let mut fresh = original.clone();
            fresh[key] = changed;
            assert!(!snapshot.matches_original(scope, &fresh));
            assert!(!snapshot.matches_original(Complete, &fresh));
        }
    }
    Ok(())
}

#[test]
fn version_edits_move_large_unknown_values_and_keep_the_first_original() -> Result<()> {
    use crate::{FolderVersioningPolicy, VersionArchiveLocation};
    use serde_json::json;
    let original = json!({"defaults":{"folder":{"versioning":{
        "type":"simple","params":{"keep":"2","cleanoutDays":"0","inactive":"retained"},
        "cleanupIntervalS":60,"fsType":"basic","fsPath":"","unknown":"x".repeat(524288)
    }}}});
    let mut snapshot = ConfigurationSnapshot {
        identity: DeviceId::parse(
            "AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA",
        )?,
        style: PathStyle::Unix,
        version: 1,
        document: original.clone(),
        edit_log: EditLog::default(),
    };
    let complete = ConfigurationScope::Complete;
    let mut stale = original.clone();
    stale["defaults"]["folder"]["versioning"]["unknown"] = Value::Null;
    let policy = |keep| FolderVersioningPolicy::Simple {
        keep,
        cleanout_days: 0,
        cleanup_interval_seconds: 60,
    };
    for (keep, scheme) in [(3, "ftp"), (4, "sftp")] {
        snapshot.set_folder_default_versioning(policy(keep))?;
        assert!(snapshot.matches_original(complete, &original));
        assert!(!snapshot.matches_original(complete, &stale));
        let uri = format!("{scheme}://archive.invalid/future");
        snapshot.set_folder_default_archive_location(&VersionArchiveLocation::remote_uri(&uri)?)?;
        let version = &snapshot.document["defaults"]["folder"]["versioning"];
        assert_eq!(version["params"]["keep"], keep.to_string());
        assert_eq!(version["params"]["inactive"], "retained");
        assert_eq!(version["fsType"], scheme);
        assert_eq!(version["fsPath"], uri);
        assert_eq!(
            version["unknown"],
            original["defaults"]["folder"]["versioning"]["unknown"]
        );
        assert!(snapshot.matches_original(complete, &original));
        assert!(!snapshot.matches_original(complete, &stale));
        assert!(!snapshot.matches_original(complete, &snapshot.document));
    }
    snapshot.set_folder_default_archive_location(&VersionArchiveLocation::FolderDefault)?;
    snapshot.set_folder_default_versioning(policy(2))?;
    assert_eq!(snapshot.document, original);
    assert!(snapshot.matches_original(complete, &snapshot.document));
    assert!(!snapshot.matches_original(complete, &stale));

    // Check the allocation itself survives both the typed and shallow merge.
    let owned = snapshot.default_versioning()?;
    let allocation = owned.extra["unknown"].as_str().unwrap().as_ptr();
    let inactive = owned.params["inactive"].as_ptr();
    let wire = serde_json::to_value(&owned).unwrap();
    snapshot.replace_versioning(owned)?;
    let version = &snapshot.document["defaults"]["folder"]["versioning"];
    assert_eq!(version, &wire);
    assert_eq!(
        version["params"]["inactive"].as_str().unwrap().as_ptr(),
        inactive
    );
    assert_eq!(version["unknown"].as_str().unwrap().as_ptr(), allocation);
    Ok(())
}

#[test]
fn rejected_edits_leave_the_snapshot_unchanged() -> Result<()> {
    let mut snapshot = ConfigurationSnapshot {
        identity: DeviceId::parse(
            "AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA",
        )?,
        style: PathStyle::Unix,
        version: 1,
        document: serde_json::json!({"gui":{}}),
        edit_log: EditLog::default(),
    };
    let error = snapshot
        .set_device_defaults(&DevicePatch::default())
        .unwrap_err();
    assert!(matches!(
        error,
        Error::InvalidInput {
            issue: crate::InputIssue::Format,
            ..
        }
    ));
    assert_eq!(
        error.location().entry(),
        "ConfigurationSnapshot::set_device_defaults"
    );
    assert_eq!(error.location().parameter(), Some("patch"));
    let error = snapshot
        .set_folder_defaults(&FolderDefaultsPatch::default().label("bad\0label"))
        .unwrap_err();
    assert!(matches!(error, Error::InvalidInput { .. }));
    assert_eq!(
        error.location().entry(),
        "ConfigurationSnapshot::set_folder_defaults"
    );
    assert_eq!(error.location().parameter(), Some("patch"));
    let patch = crate::GuiPreferencesPatch::default().theme("a".repeat(129));
    let error = snapshot.set_gui_preferences(&patch).unwrap_err();
    assert!(matches!(
        error,
        Error::LimitExceeded {
            resource: crate::LimitResource::InputBytes,
            limit: 128,
            ..
        }
    ));
    assert_eq!(
        error.location().entry(),
        "ConfigurationSnapshot::set_gui_preferences"
    );
    assert_eq!(error.location().parameter(), Some("patch"));
    assert_eq!(snapshot.document, serde_json::json!({"gui":{}}));
    let credentials = crate::GuiCredentials::new("user", "x".repeat(1024))?;
    snapshot.set_gui_credentials(&credentials)?;
    assert_eq!(snapshot.document["gui"]["password"], "x".repeat(1024));
    Ok(())
}
