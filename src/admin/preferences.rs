//! Typed preference edits with original responses and independent readback.

use crate::{
    BandwidthPatch, ConfigurationSyncState, ConnectionSnapshot, CrashReportingPatch,
    DeviceDefaults, DevicePatch, DiagnosticsOptions, DiscoveryRecord, Error, FolderDefaults,
    FolderDefaultsPatch, GeneralOptions, GeneralOptionsPatch, GlobalBandwidthConfig,
    GuiPreferences, GuiPreferencesPatch, LdapConfiguration, LdapPatch, ListenerStatus,
    ManagementWriteEvidence, NetworkConfig, NetworkPatch, OperationCompletion, RelayServerConfig,
    RelayServerPatch, RelayServerStatus, Result, SystemPreferences, SystemPreferencesPatch,
    TransportConfig, TransportPatch, TransportStatus,
};
use std::collections::BTreeMap;

crate::internal::redact::private_debug!(PreferenceChange<'_>);

/// Choose the section to change. Omitted patch fields keep their current settings.
#[non_exhaustive]
pub enum PreferenceChange<'a> {
    /// General application settings.
    General(&'a GeneralOptionsPatch),
    /// System, event log, thumbnail or proxy settings.
    System(&'a SystemPreferencesPatch),
    /// Appearance and other GUI handler preferences.
    Gui(&'a GuiPreferencesPatch),
    /// Crash reporting preferences.
    CrashReporting(&'a CrashReportingPatch),
    /// Template for new folder registrations.
    FolderDefaults(&'a FolderDefaultsPatch),
    /// Template for new device registrations.
    DeviceDefaults(&'a DevicePatch),
    /// Directory-service configuration. Does not attempt a directory login.
    Ldap(&'a LdapPatch),
    /// Listener and discovery settings.
    Network(&'a NetworkPatch),
    /// Native TCP, QUIC, tracker and NAT policy.
    Transport(&'a TransportPatch),
    /// Global byte-rate controls.
    Bandwidth(&'a BandwidthPatch),
    /// Stored relay-server settings.
    RelayServer(&'a RelayServerPatch),
}

/// Typed settings of the requested scope from the original engine generation.
#[derive(Debug)]
#[non_exhaustive]
pub enum PreferenceReadback {
    /// Actual general settings.
    General(GeneralOptions),
    /// Actual system settings, including target-syntax paths.
    System(SystemPreferences),
    /// Actual GUI handler preferences.
    Gui(GuiPreferences),
    /// Actual diagnostic settings and engine capability indications.
    CrashReporting(DiagnosticsOptions),
    /// Actual future-folder template.
    FolderDefaults(FolderDefaults),
    /// Actual future-device template.
    DeviceDefaults(DeviceDefaults),
    /// Actual stored directory-service configuration.
    Ldap(LdapConfiguration),
    /// Actual listener and discovery settings.
    Network(NetworkConfig),
    /// Actual transport policy.
    Transport(TransportConfig),
    /// Actual global transfer limits.
    Bandwidth(GlobalBandwidthConfig),
    /// Actual stored relay-server settings.
    RelayServer(RelayServerConfig),
}

/// Native live observations collected separately from the stored settings.
#[non_exhaustive]
pub enum PreferenceRuntime {
    /// Current native listeners and discovery cache, without sending a probe.
    Network {
        /// Actual known native listener state.
        listeners: Result<BTreeMap<String, ListenerStatus>>,
        /// Actual cache entries. Empty is distinct from an error.
        discovery: Result<BTreeMap<String, DiscoveryRecord>>,
    },
    /// Current native transport status and peer connections.
    Transport {
        /// Tracker and NAT status from the engine.
        status: Result<TransportStatus>,
        /// Current peer connection observations.
        connections: Result<ConnectionSnapshot>,
    },
    /// Current relay server runtime state.
    RelayServer(RelayServerStatus),
}
crate::internal::redact::private_debug!(PreferenceRuntime);

/// Native preference change, later readback and available live facts.
#[derive(Debug)]
#[non_exhaustive]
#[must_use]
pub struct PreferenceReport {
    /// Fresh, identity-checked connection after a GUI preference reload.
    pub client: Option<crate::Client>,
    /// Dispatch and response evidence for the optional native PATCH.
    pub write: ManagementWriteEvidence,
    /// Original result. A success containing no reply means zero writes.
    pub original: Result<Option<crate::ResponseReceipt>>,
    /// Number of explicitly requested fields in the patch.
    pub selected_fields: usize,
    /// Matching fields. `None` means unverified, while `Some(0)` means none matched.
    pub matching_fields: Option<usize>,
    /// Typed current settings.
    pub current: Option<PreferenceReadback>,
    /// Why the selected settings could not be verified afterward.
    pub observation_error: Option<Error>,
    /// Application check. Inspect an inner error separately from field readback.
    pub application: Option<Result<ConfigurationSyncState>>,
    /// Runtime for network, transport, bandwidth or relay changes.
    /// `Bandwidth` uses `PreferenceRuntime::Transport`. A failed sample can
    /// coexist with matching stored settings.
    pub runtime: Option<Result<PreferenceRuntime>>,
}

impl PreferenceReport {
    /// Classify the selected configuration fields. Runtime facts are separate.
    pub fn completion(&self) -> OperationCompletion {
        match self.matching_fields {
            Some(matched) if matched == self.selected_fields => OperationCompletion::Completed,
            Some(0) => OperationCompletion::GoalNotMet,
            Some(_) => OperationCompletion::PartiallyCompleted,
            None if !self.write.dispatched
                || (self.write.response_complete
                    && matches!(
                        self.original,
                        Err(Error::Authentication { .. } | Error::AccessDenied { .. })
                    )) =>
            {
                OperationCompletion::GoalNotMet
            }
            None => OperationCompletion::Unconfirmed,
        }
    }
}

pub(crate) fn validation_error(failure: crate::internal::validate::ValidationFailure) -> Error {
    crate::core::bounded_input(
        failure,
        crate::LimitResource::InputBytes,
        crate::InputIssue::Format,
        crate::ErrorContext::request("validate patch", crate::ErrorStage::Validate),
    )
}

pub(crate) fn check_text(value: &str, limit: usize, context: crate::ErrorContext) -> Result<()> {
    if value.len() > limit {
        return Err(Error::LimitExceeded {
            resource: crate::LimitResource::InputBytes,
            limit,
            context,
        });
    }
    Ok(())
}

// Bound the encoded body before allocating a tree for nested policy checks.
pub(crate) fn validate_patch(patch: &impl serde::Serialize) -> Result<()> {
    let body = encoded_patch(patch)?;
    let body = serde_json::from_slice(&body).map_err(|_| Error::InvalidInput {
        reason: "patch has an invalid wire representation",
        issue: crate::InputIssue::Format,
        context: crate::ErrorContext::request("validate patch", crate::ErrorStage::Validate),
    })?;
    validate_fields(&body, true)
}

// Typed fields enforce their own domain limits before this shared wire budget.
pub(crate) fn validate_patch_budget(patch: &impl serde::Serialize) -> Result<()> {
    encoded_patch(patch).map(drop)
}

fn encoded_patch(patch: &impl serde::Serialize) -> Result<Vec<u8>> {
    let mut buffer = crate::internal::validate::BoundedBuffer(
        Vec::new(),
        crate::internal::limits::MAX_PATCH_TOTAL_BYTES,
    );
    serde_json::to_writer(&mut buffer, patch).map_err(|source| {
        let context = crate::ErrorContext::request("validate patch", crate::ErrorStage::Validate);
        if source.is_io() {
            Error::LimitExceeded {
                resource: crate::LimitResource::InputBytes,
                limit: crate::internal::limits::MAX_PATCH_TOTAL_BYTES,
                context,
            }
        } else {
            Error::EncodingFailed {
                source: crate::OpaqueError::new(source, crate::ErrorCategory::LocalSystem),
                context,
            }
        }
    })?;
    if buffer.0 == b"{}" {
        return Err(Error::InvalidInput {
            reason: "select at least one patch field",
            issue: crate::InputIssue::Format,
            context: crate::ErrorContext::request("validate patch", crate::ErrorStage::Validate),
        });
    }
    Ok(buffer.0)
}

fn validate_fields(value: &serde_json::Value, root: bool) -> Result<()> {
    use crate::internal::validate;
    let items_error = |failure| {
        crate::core::bounded_input(
            failure,
            crate::LimitResource::InputItems,
            crate::InputIssue::OutOfRange,
            crate::ErrorContext::request("validate patch", crate::ErrorStage::Validate),
        )
    };
    match value {
        serde_json::Value::Object(fields) => {
            for (key, value) in fields {
                validate::patch_text(key).map_err(validation_error)?;
                if let Some(items) = value.as_array().filter(|_| key == "allowedTransports") {
                    validate::patch_array(items.len(), true).map_err(items_error)?;
                }
                // Only these top-level wire fields come from typed paths or URLs.
                match (root, key.as_str(), value) {
                    (
                        true,
                        "auditFile" | "thumnailCacheDir" | "userProxyAddress",
                        serde_json::Value::String(_),
                    ) => {}
                    (true, "customRelayAddresses", serde_json::Value::Array(items)) => {
                        validate::patch_array(items.len(), false).map_err(items_error)?;
                    }
                    _ => validate_fields(value, false)?,
                }
            }
        }
        serde_json::Value::Array(items) => {
            validate::patch_array(items.len(), false).map_err(items_error)?;
            for item in items {
                validate_fields(item, false)?;
            }
        }
        serde_json::Value::String(text) => validate::patch_text(text).map_err(validation_error)?,
        _ => {}
    }
    Ok(())
}

/// How to populate the native random string length parameter.
#[non_exhaustive]
#[derive(Clone, Copy)]
pub enum RandomStringLength {
    /// Omit the query parameter.
    Omit,
    /// Send the native zero value.
    NativeZero,
    /// Request exactly this many characters.
    Exact(std::num::NonZeroU16),
}
impl RandomStringLength {
    pub(crate) fn wire(self) -> Option<u16> {
        match self {
            Self::Omit => None,
            Self::NativeZero => Some(0),
            Self::Exact(n) => Some(n.get()),
        }
    }
}
#[test]
fn random_string_zero_is_distinct_from_omission() {
    assert_eq!(RandomStringLength::Omit.wire(), None);
    assert_eq!(RandomStringLength::NativeZero.wire(), Some(0));
    assert_eq!(
        RandomStringLength::Exact(std::num::NonZeroU16::MIN).wire(),
        Some(1)
    );
}

#[test]
fn patch_introspection_counts_wire_fields_including_explicit_clears() -> Result<()> {
    use crate::{
        DeviceAdvancedPatch, FolderAdvancedPatch, FolderPatch, FolderScanPatch, GuiListenerPatch,
        LocalSyncJobPatch, PathStyle,
    };
    macro_rules! check {
        ($ty:ty, $selected:expr, $validation:ident($($arg:expr),*)) => {{
            let empty = <$ty>::default();
            assert!(empty.is_empty());
            assert_eq!(empty.selected_field_count(), 0);
            assert!(empty.$validation($($arg),*).is_err());
            let selected = $selected;
            assert!(!selected.is_empty());
            assert_eq!(selected.selected_field_count(), 1);
            selected.$validation($($arg),*)?;
        }};
        ($ty:ty, $selected:expr) => {
            check!($ty, $selected, validate())
        };
    }
    check!(
        GuiListenerPatch,
        GuiListenerPatch::default().enabled(false),
        validate_for_target(PathStyle::Unix)
    );
    check!(
        SystemPreferencesPatch,
        SystemPreferencesPatch::default().clear_proxy_address(),
        validate_for_target(PathStyle::Unix)
    );
    check!(
        LocalSyncJobPatch,
        LocalSyncJobPatch::default().clear_group(),
        validate_for_target(PathStyle::Unix)
    );
    check!(
        GuiPreferencesPatch,
        GuiPreferencesPatch::default().clear_theme()
    );
    check!(
        CrashReportingPatch,
        CrashReportingPatch::default().enabled(false)
    );
    check!(LdapPatch, LdapPatch::default().clear_address());
    check!(
        GeneralOptionsPatch,
        GeneralOptionsPatch::default().set_low_priority(false)
    );
    check!(
        FolderDefaultsPatch,
        FolderDefaultsPatch::default().clear_label()
    );
    check!(
        FolderPatch,
        FolderPatch::default().clear_label(),
        validate_for_write()
    );
    check!(
        FolderAdvancedPatch,
        FolderAdvancedPatch::default().clear_tags(),
        validate_for_write()
    );
    check!(
        FolderScanPatch,
        FolderScanPatch::default().watcher(false),
        validate_for_write()
    );
    check!(DevicePatch, DevicePatch::default().clear_name());
    check!(
        crate::admin::DeviceDefaultsPatch,
        crate::admin::DeviceDefaultsPatch::default().clear_name()
    );
    check!(GuiListenerPatch, GuiListenerPatch::default().enabled(false));
    check!(
        SystemPreferencesPatch,
        SystemPreferencesPatch::default().clear_proxy_address()
    );
    check!(
        DeviceAdvancedPatch,
        DeviceAdvancedPatch::default().clear_ignored_folders()
    );
    check!(
        NetworkPatch,
        NetworkPatch::default().clear_listen_addresses()
    );
    check!(
        TransportPatch,
        TransportPatch::default().clear_stun_servers()
    );
    check!(
        RelayServerPatch,
        RelayServerPatch::default().clear_pool_addresses()
    );
    check!(
        BandwidthPatch,
        BandwidthPatch::default().limit_in_lan(false),
        validate_for_write()
    );
    let nested = FolderDefaultsPatch::default()
        .watcher_enabled(true)
        .advanced_configuration(FolderAdvancedPatch::default().copiers(1).hashers(2));
    assert_eq!(nested.selected_field_count(), 3);
    Ok(())
}
#[test]
fn patch_limits_include_nested_arrays_utf8_and_escaped_wire_bytes() -> Result<()> {
    use crate::{DeviceTransport, FolderPatch, LocalSyncJobPatch, PathStyle};
    assert!(FolderPatch::default()
        .label("\u{e9}".repeat(512))
        .validate_for_write()
        .is_ok());
    assert!(FolderPatch::default()
        .label("\u{e9}".repeat(513))
        .validate_for_write()
        .is_err());
    assert!(DevicePatch::default()
        .allowed_transports(vec![DeviceTransport::Tcp; 16])
        .validate()
        .is_ok());
    assert!(DevicePatch::default()
        .allowed_transports(vec![DeviceTransport::Tcp; 17])
        .validate()
        .is_err());
    assert!(NetworkPatch::default()
        .listen_addresses(vec!["a".into(); 64])
        .validate()
        .is_ok());
    assert!(NetworkPatch::default()
        .listen_addresses(vec!["a".into(); 65])
        .validate()
        .is_err());
    assert!(LocalSyncJobPatch::default()
        .ignore_lines(vec!["x".into(); 65])
        .validate_for_target(PathStyle::Unix)
        .is_ok());
    assert!(DevicePatch::default()
        .addresses(vec!["\u{1}".repeat(1024); 64])
        .validate()
        .is_err());
    assert!(validate_patch(&vec![vec!["x".repeat(1024); 64]; 4]).is_err());
    assert!(GeneralOptionsPatch::default()
        .progress_update_interval_seconds(-2)
        .validate()
        .is_err());
    assert!(crate::admin::HttpUrl::parse("http://host:0").is_err());
    assert!(crate::network::RelayUrl::parse("relay://host:0").is_err());
    assert!(crate::admin::HostPort::parse("host:0").is_err());
    Ok(())
}

#[test]
fn patch_total_limit_is_inclusive() {
    use std::io::Write;
    let mut buffer = crate::internal::validate::BoundedBuffer(
        Vec::new(),
        crate::internal::limits::MAX_PATCH_TOTAL_BYTES,
    );
    buffer.write_all(&vec![0; 256 * 1024]).unwrap();
    assert!(buffer.write_all(&[0]).is_err());
    assert_eq!(buffer.0.len(), 256 * 1024);
}

#[test]
fn patch_limits_distinguish_item_and_byte_ceilings() {
    assert!(matches!(
        NetworkPatch::default()
            .listen_addresses(vec!["a".into(); 65])
            .validate(),
        Err(Error::LimitExceeded {
            resource: crate::LimitResource::InputItems,
            limit: 64,
            ..
        })
    ));
    assert!(matches!(
        DevicePatch::default().name("x".repeat(1025)).validate(),
        Err(Error::LimitExceeded {
            resource: crate::LimitResource::InputBytes,
            limit: 1024,
            ..
        })
    ));
    assert!(matches!(
        validate_patch(&vec![vec!["x".repeat(1024); 64]; 4]),
        Err(Error::LimitExceeded {
            resource: crate::LimitResource::InputBytes,
            limit: 262144,
            ..
        })
    ));
}

crate::internal::redact::private_debug!(RandomStringLength);

#[cfg(test)]
mod validation_tests {
    use super::*;
    use crate::admin::{BindPort, GuiListenAddress, GuiListenerPatch, NativePathSelection};
    use crate::{InputIssue, LimitResource, PathStyle, TargetPath};

    #[test]
    fn target_validation_reports_only_the_relevant_argument() -> Result<()> {
        let socket = TargetPath::remote(PathStyle::Unix, "/a")?;
        let system = SystemPreferencesPatch::default()
            .event_audit_file(NativePathSelection::Path(socket.clone()));
        let listener = GuiListenerPatch::default();
        for (result, entry, parameter) in [
            (listener.validate(), "GuiListenerPatch::validate", None),
            (
                listener.validate_for_target(PathStyle::Unix),
                "GuiListenerPatch::validate_for_target",
                None,
            ),
            (
                listener
                    .clone()
                    .clear_unix_socket_permissions()
                    .validate_for_target(PathStyle::Windows),
                "GuiListenerPatch::validate_for_target",
                Some("style"),
            ),
            (
                listener
                    .address(GuiListenAddress::unix_socket(socket)?)
                    .validate_for_target(PathStyle::Windows),
                "GuiListenerPatch::validate_for_target",
                Some("style"),
            ),
            (
                system.validate_for_target(PathStyle::Windows),
                "SystemPreferencesPatch::validate_for_target",
                Some("style"),
            ),
            (
                SystemPreferencesPatch::default().validate(),
                "SystemPreferencesPatch::validate",
                None,
            ),
            (
                SystemPreferencesPatch::default().validate_for_target(PathStyle::Unix),
                "SystemPreferencesPatch::validate_for_target",
                None,
            ),
            (
                GuiPreferencesPatch::default().theme("a\n").validate(),
                "GuiPreferencesPatch::validate",
                None,
            ),
            (
                GuiListenAddress::tcp("bad").map(drop),
                "GuiListenAddress::tcp",
                Some("authority"),
            ),
            (
                GuiListenAddress::bind("a\n", BindPort::Ephemeral).map(drop),
                "GuiListenAddress::bind",
                Some("host"),
            ),
        ] {
            let error = result.unwrap_err();
            assert!(
                matches!(
                    error,
                    Error::InvalidInput {
                        issue: InputIssue::Format,
                        ..
                    }
                ),
                "{error:?}"
            );
            assert_eq!(error.location().entry(), entry);
            assert_eq!(error.location().parameter(), parameter);
        }
        Ok(())
    }

    #[test]
    fn gui_limits_include_the_assembled_authority_and_specific_fields() -> Result<()> {
        GuiPreferencesPatch::default()
            .theme("a".repeat(128))
            .validate()?;
        GuiListenAddress::bind(&"a".repeat(1022), BindPort::Ephemeral)?;
        let check = |error: Error, entry: &str, parameter: Option<&str>, expected| {
            assert!(
                matches!(error, Error::LimitExceeded { resource: LimitResource::InputBytes, limit, .. } if limit == expected),
                "{error:?}"
            );
            assert_eq!(error.location().entry(), entry);
            assert_eq!(error.location().parameter(), parameter);
        };
        for n in [129, 1024, 1025] {
            check(
                GuiPreferencesPatch::default()
                    .theme("a".repeat(n))
                    .validate()
                    .unwrap_err(),
                "GuiPreferencesPatch::validate",
                None,
                128,
            );
        }
        for path in ["relative", "/a\n", "/a;b", "/a?b", "/a#b", "/a\\b"] {
            let error = GuiPreferencesPatch::default()
                .session_cookie_path(path)
                .validate()
                .unwrap_err();
            assert!(matches!(
                error,
                Error::InvalidInput {
                    issue: InputIssue::Format,
                    ..
                }
            ));
            assert_eq!(error.location().entry(), "GuiPreferencesPatch::validate");
            assert_eq!(error.location().parameter(), None);
        }
        GuiPreferencesPatch::default()
            .session_cookie_path(format!("/{}", "a".repeat(1023)))
            .validate()?;
        for n in [1025, 4096, 4097] {
            for prefix in ["/", "?", "/;"] {
                check(
                    GuiPreferencesPatch::default()
                        .session_cookie_path(format!("{prefix}{}", "a".repeat(n - prefix.len())))
                        .validate()
                        .unwrap_err(),
                    "GuiPreferencesPatch::validate",
                    None,
                    1024,
                );
            }
        }
        for n in [1023, 1025] {
            check(
                GuiListenAddress::bind(&"a".repeat(n), BindPort::Ephemeral).unwrap_err(),
                "GuiListenAddress::bind",
                Some("host"),
                1024,
            );
        }
        check(
            GuiListenAddress::tcp(&format!("{}:0", "a".repeat(1023))).unwrap_err(),
            "GuiListenAddress::tcp",
            Some("authority"),
            1024,
        );
        Ok(())
    }
}
