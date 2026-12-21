//! Explicit configuration reads and writes on the authenticated connection.
use super::{workflow_write_result, Client};
use crate::{
    ConfigurationSaveReport, ConfigurationScope, ConfigurationSectionUpdate, ConfigurationSnapshot,
    ConfigurationSyncState, Error, FolderDefaults, OperationOptions, OperationPhase,
    ResponseDiagnostic, Result,
};
use tokio::time::Instant;

const SAVE: &str = "save selected VerySync configuration";
const READ: &str = "verify the selected configuration values";

impl Client {
    /// Read the native `ping` marker through this authenticated connection.
    /// No retries or identity/status query are implicit. Inspect `is_pong()`;
    /// this marker alone does not establish current identity or sync health.
    pub async fn ping(&self) -> Result<crate::SystemPing> {
        self.connection
            .get_json("read management ping", "rest/system/ping")
            .await
    }

    pub(super) async fn require_configuration_generation(&self, generation: &str) -> Result<()> {
        if self.system_status().await?.start_time.as_deref() != Some(generation) {
            return Err(Error::ConfigurationChanged);
        }
        Ok(())
    }

    fn require_snapshot_scope(&self, desired: &crate::ConfigurationSnapshot) -> Result<()> {
        if desired.identity != self.instance.device_id {
            return Err(Error::IdentityMismatch {
                expected: self.instance.device_id.clone(),
                actual: desired.identity.clone(),
            });
        }
        if desired.style != self.folder_path_style()? {
            return Err(Error::InvalidPath {
                reason: "configuration snapshot belongs to different target path syntax",
            });
        }
        Ok(())
    }
}
impl crate::folders::FoldersClient<'_> {
    /// Read the dedicated configured-folder collection without fetching the
    /// complete configuration document and its unrelated credentials.
    ///
    /// This returns the same folder model as `folders()`, with target-side path
    /// syntax and retained unknown fields. It opens no controller files, retries
    /// no request, and does not establish sync readiness or current identity.
    pub async fn configurations(self) -> Result<Vec<crate::FolderConfig>> {
        let style = self.0.folder_path_style()?;
        let folders: Vec<crate::folders::WireFolder> = self
            .0
            .connection
            .get_json(
                "read folder configuration collection",
                "rest/config/folders",
            )
            .await?;
        folders
            .into_iter()
            .map(|folder| folder.into_config(style))
            .collect()
    }
}

impl crate::admin::AdminClient<'_> {
    /// Read event-log, thumbnail and proxy selections using target path syntax.
    pub async fn system_preferences(self) -> Result<crate::SystemPreferences> {
        let wire: crate::system_preferences::WireSystemPreferences = self
            .0
            .connection
            .get_json("read system preferences", "rest/config/options")
            .await?;
        wire.into_public(self.0.folder_path_style()?)
    }

    /// Read native diagnostic preferences. Fixed legacy usage values do not
    /// establish consent, mutability or actual report transmission.
    pub async fn diagnostics_options(self) -> Result<crate::DiagnosticsOptions> {
        self.0
            .connection
            .get_json("read diagnostic options", "rest/config/options")
            .await
    }

    /// Read the complete native configuration after checking authenticated identity.
    /// Unknown values and target paths are retained; Debug omits private values.
    pub async fn configuration(self) -> Result<crate::ConfigurationSnapshot> {
        self.0.system_status().await?;
        let document = self
            .0
            .connection
            .get_json("read full configuration", "rest/config")
            .await?;
        crate::ConfigurationSnapshot::from_native(
            self.0.instance.device_id.clone(),
            self.0.folder_path_style()?,
            document,
        )
    }

    /// Save one reviewed full configuration or complete section, with one
    /// deadline for checking, dispatch and readback. When fresh values already
    /// match the selected scope, return without a write. A changed stale scope
    /// refuses dispatch. Independent writers must coordinate because the
    /// native PUT does not conditionally apply the previous document.
    ///
    /// The client only reads the original trusted connection afterward.
    /// Listener or credential changes can make readback unavailable. Use
    /// the dedicated listener or API-key workflow when switching credentials
    /// or management addresses.
    pub async fn save_configuration_and_verify(
        self,
        desired: &ConfigurationSnapshot,
        scope: ConfigurationScope,
        options: OperationOptions,
    ) -> Result<ConfigurationSaveReport> {
        self.0.require_snapshot_scope(desired)?;
        let context = options.start()?;
        let body = scoped_document(scope, &desired.document)?;
        let original_document = scoped_document(scope, &desired.original)?;
        if scope == ConfigurationScope::Gui
            && serde_json::from_value::<crate::GuiAuthenticationConfig>(body.clone()).is_err()
        {
            return Err(Error::InvalidConfiguration {
                reason: "complete GUI section does not match the required native schema",
            });
        }
        let route = match scope {
            ConfigurationScope::Complete => "rest/config",
            ConfigurationScope::Options => "rest/config/options",
            ConfigurationScope::Gui => "rest/config/gui",
        };
        let url = self.0.connection.management_url(route, &[])?;
        let mut write = Default::default();
        let mut guard = None;
        let mut original_generation = None;
        let mut configuration = None;
        let result = context
            .dispatch_write(self.0, &mut guard, SAVE, async {
                let generation = self.0.system_status().await?.into_generation().ok_or(
                    Error::InvalidConfiguration {
                        reason: "the selected instance did not report its start time",
                    },
                )?;
                let fresh = self.configuration().await?;
                let observed = scoped_document(scope, &fresh.document)?;
                self.0.require_configuration_generation(&generation).await?;
                if observed == body {
                    configuration = Some(fresh);
                    original_generation = Some(generation);
                    return Ok(None);
                }
                if observed != original_document {
                    return Err(Error::ConfigurationChanged);
                }
                if Instant::now() >= context.dispatch_deadline() {
                    return Err(Error::Timeout { operation: SAVE });
                }
                original_generation = Some(generation);
                let request =
                    self.0
                        .connection
                        .authorized_request(reqwest::Method::PUT, url, Some(body));
                let response = self
                    .0
                    .connection
                    .send_workflow_write(SAVE, request, &context, &mut write)
                    .await?;
                Ok(Some(ResponseDiagnostic::new(
                    response.status,
                    response.body,
                )))
            })
            .await;
        let original = workflow_write_result(SAVE, write, result);
        let refused = write.response_complete
            && matches!(
                original,
                Err(Error::Authentication { .. } | Error::AccessDenied { .. })
            );
        let mut report = ConfigurationSaveReport {
            scope,
            scope_matches: configuration.as_ref().map(|_| true),
            write,
            original,
            configuration,
            application_state: None,
            observation_error: None,
            application_error: None,
        };
        if let Some(generation) = original_generation.filter(|_| !refused) {
            context.phase(OperationPhase::Verifying);
            if write.dispatched {
                let observed = context
                    .wait(context.deadline, READ, async {
                        self.0.require_configuration_generation(&generation).await?;
                        let current = self.configuration().await?;
                        self.0.require_configuration_generation(&generation).await?;
                        let matches = scoped_document(scope, &current.document)? == body;
                        Ok((current, matches))
                    })
                    .await;
                match observed {
                    Ok((current, matches)) => {
                        report.configuration = Some(current);
                        report.scope_matches = Some(matches);
                    }
                    Err(error) => report.observation_error = Some(error),
                }
            }
            // Observe application status only for a verified current document.
            if report.configuration.is_some() {
                let application = context
                    .wait(
                        context.deadline,
                        "read the selected instance's configuration application state",
                        async {
                            let state = self.configuration_sync_state().await?;
                            self.0.require_configuration_generation(&generation).await?;
                            Ok(state)
                        },
                    )
                    .await;
                match application {
                    Ok(state) => report.application_state = Some(state),
                    Err(error) => report.application_error = Some(error),
                }
            }
        }
        drop(guard);
        context.phase(OperationPhase::Finished);
        Ok(report)
    }

    /// PUT a complete, identity-bound snapshot after explicit typed edits.
    ///
    /// A fresh read must equal the original document; otherwise
    /// `ConfigurationChanged` is returned before PUT. This is not server-side
    /// compare-and-swap: independent writers must coordinate throughout the
    /// operation. Client clones serialize mutations. No write is retried and
    /// no restart, rollback, or credential change is performed implicitly.
    ///
    /// Matching readback and the native application flag are separate. Neither
    /// proves stable-storage durability. After cancellation or an unknown
    /// outcome, read a new configuration before considering another save.
    pub async fn replace_configuration(
        self,
        desired: &crate::ConfigurationSnapshot,
    ) -> Result<crate::ConfigurationUpdate> {
        self.0.require_snapshot_scope(desired)?;
        let _guard = self.0.connection.mutation_lock.lock().await;
        let fresh = self.configuration().await?;
        if fresh.document != desired.original {
            return Err(Error::ConfigurationChanged);
        }
        let url = self.0.connection.management_url("rest/config", &[])?;
        self.0
            .connection
            .request_bytes(
                "replace full configuration",
                reqwest::Method::PUT,
                url,
                Some(&desired.document),
                true,
            )
            .await?;
        let configuration = self.configuration().await.map_err(full_save_unknown)?;
        let requested_fields_match = configuration.document == desired.document;
        let application_state = self
            .configuration_sync_state()
            .await
            .map_err(full_save_unknown)?;
        Ok(crate::ConfigurationUpdate {
            configuration,
            requested_fields_match,
            application_state,
        })
    }

    /// PUT the complete options section from an identity-bound snapshot.
    ///
    /// A fresh options section must match the snapshot's original options;
    /// unrelated section changes do not cause an overwrite or stale refusal.
    /// Clones serialize mutations, but independent writers must coordinate:
    /// this is not server-side compare-and-swap. Only one PUT is sent. Actual
    /// complete readback is returned; application and durability remain separate.
    pub async fn replace_options_configuration(
        self,
        desired: &crate::ConfigurationSnapshot,
    ) -> Result<ConfigurationSectionUpdate<crate::GeneralOptions>> {
        self.0.require_snapshot_scope(desired)?;
        let body = desired
            .document
            .get("options")
            .filter(|v| v.is_object())
            .ok_or(Error::InvalidConfiguration {
                reason: "complete options section is absent",
            })?;
        let _guard = self.0.connection.mutation_lock.lock().await;
        let fresh = self.configuration().await?;
        if fresh.document.get("options") != desired.original.get("options") {
            return Err(Error::ConfigurationChanged);
        }
        self.0
            .connection
            .request_bytes(
                "replace complete options configuration",
                reqwest::Method::PUT,
                self.0
                    .connection
                    .management_url("rest/config/options", &[])?,
                Some(body),
                true,
            )
            .await?;
        let actual = self.configuration().await.map_err(section_unknown)?;
        Ok(ConfigurationSectionUpdate {
            requested_fields_match: actual.document.get("options") == Some(body),
            configuration: actual.general_options().map_err(section_unknown)?,
        })
    }

    /// PUT the complete GUI section from an identity-bound snapshot once.
    ///
    /// The original GUI section must still match a fresh authenticated snapshot.
    /// This is a coordinated stale check, not server-side compare-and-swap.
    /// Listener, protocol, password, mode and key can change together, so no
    /// endpoint discovery, reconnect, readback, retry or rollback is implicit.
    /// Retain intended credentials/trust and explicitly connect to the selected
    /// endpoint to reconcile configuration and actual effects. An acknowledgement
    /// alone proves neither them nor a reliable GUI hot-disable.
    pub async fn replace_gui_configuration(
        self,
        desired: &crate::ConfigurationSnapshot,
    ) -> Result<crate::GuiConfigurationReplacement> {
        self.0.require_snapshot_scope(desired)?;
        let body = desired
            .document
            .get("gui")
            .filter(|v| v.is_object())
            .ok_or(Error::InvalidConfiguration {
                reason: "complete GUI section is absent",
            })?;
        let _: crate::GuiAuthenticationConfig =
            serde_json::from_value(body.clone()).map_err(|_| Error::InvalidConfiguration {
                reason: "complete GUI section does not match the required native schema",
            })?;
        let _guard = self.0.connection.mutation_lock.lock().await;
        let fresh = self.configuration().await?;
        if fresh.document.get("gui") != desired.original.get("gui") {
            return Err(Error::ConfigurationChanged);
        }
        let previous_configuration = serde_json::from_value(fresh.document["gui"].clone())
            .map_err(|_| Error::InvalidConfiguration {
                reason: "current GUI section does not match the required native schema",
            })?;
        let (status, bytes) = self
            .0
            .connection
            .request_bytes(
                "replace complete GUI configuration",
                reqwest::Method::PUT,
                self.0.connection.management_url("rest/config/gui", &[])?,
                Some(body),
                true,
            )
            .await?;
        Ok(crate::GuiConfigurationReplacement {
            previous_configuration,
            acknowledgement: crate::ResponseDiagnostic::new(status, bytes),
        })
    }

    /// Read general options without changing settings or resource policy.
    pub async fn general_options(self) -> Result<crate::GeneralOptions> {
        self.0
            .connection
            .get_json("read general options", "rest/config/options")
            .await
    }

    /// Read the actual folder creation template without interpreting an empty path.
    pub async fn folder_defaults(self) -> Result<FolderDefaults> {
        self.0
            .connection
            .get_json("read folder defaults", "rest/config/defaults/folder")
            .await
    }

    /// Read the native application flag. This does not save, restart or prove
    /// persistence. Use explicit owned-instance shutdown/restart when required.
    pub async fn configuration_sync_state(self) -> Result<ConfigurationSyncState> {
        self.0
            .connection
            .get_json(
                "read configuration application state",
                "rest/system/config/insync",
            )
            .await
    }
}

fn scoped_document(
    scope: ConfigurationScope,
    document: &serde_json::Value,
) -> Result<&serde_json::Value> {
    let selected = match scope {
        ConfigurationScope::Complete => Some(document),
        ConfigurationScope::Options => document.get("options"),
        ConfigurationScope::Gui => document.get("gui"),
    };
    selected
        .filter(|value| value.is_object())
        .ok_or(Error::InvalidConfiguration {
            reason: "the complete selected configuration document is absent",
        })
}

fn section_unknown(source: Error) -> Error {
    Error::MutationOutcomeUnknown {
        operation: "read back configuration section",
        source: Box::new(source),
    }
}

fn full_save_unknown(source: Error) -> Error {
    Error::MutationOutcomeUnknown {
        operation: "read back full configuration save",
        source: Box::new(source),
    }
}
