//! Explicit configuration reads and writes on the authenticated connection.
use super::{workflow_write_result, Client};
use crate::{
    ConfigurationSaveReport, ConfigurationScope, ConfigurationSectionUpdate, ConfigurationSnapshot,
    ConfigurationSyncState, Error, FolderDefaults, OperationOptions, OperationPhase, Result,
};
use serde::Deserialize;
use tokio::time::Instant;

const SAVE: &str = "save selected VerySync configuration";
const READ: &str = "verify the selected configuration values";

impl Client {
    /// Read the native `ping` marker through this authenticated connection.
    /// No retries or identity/status query are implicit. Inspect `is_pong()`;
    /// this marker alone does not establish current identity or sync health.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn ping(&self) -> Result<crate::SystemPing> {
        crate::error::at_entry!("Client::ping", async move {
            self.connection
                .get_json("read management ping", "rest/system/ping")
                .await
        })
        .await
    }

    pub(super) async fn require_configuration_generation(&self, generation: &str) -> Result<()> {
        if self.system_status().await?.start_time.as_deref() != Some(generation) {
            return Err(Error::StateChanged {
                kind: crate::ChangeKind::Configuration,
                context: crate::error::context!("Client::ping", Observe),
            });
        }
        Ok(())
    }

    fn require_snapshot_scope(&self, desired: &crate::ConfigurationSnapshot) -> Result<()> {
        if desired.identity != self.instance.device_id {
            return Err(Error::IdentityMismatch {
                expected: self.instance.device_id.clone(),
                actual: desired.identity.clone(),
                context: crate::error::context!("Client::ping", Verify),
            });
        }
        if desired.style != self.folder_path_style()? {
            return Err(Error::InvalidInput {
                reason: "configuration snapshot belongs to different target path syntax",
                issue: crate::InputIssue::Format,
                context: crate::error::context!("Client::ping", Validate),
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
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn configurations(self) -> Result<Vec<crate::FolderConfig>> {
        crate::error::at_entry!("FoldersClient::configurations", async move {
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
        })
        .await
    }
}

impl crate::admin::AdminClient<'_> {
    /// Read event-log, thumbnail and proxy selections using target path syntax.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn system_preferences(self) -> Result<crate::SystemPreferences> {
        crate::error::at_entry!("AdminClient::system_preferences", async move {
            let wire: crate::system_preferences::WireSystemPreferences = self
                .0
                .connection
                .get_json("read system preferences", "rest/config/options")
                .await?;
            wire.into_public(self.0.folder_path_style()?)
        })
        .await
    }

    /// Read native diagnostic preferences. Fixed legacy usage values do not
    /// establish consent, mutability or actual report transmission.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn diagnostics_options(self) -> Result<crate::DiagnosticsOptions> {
        crate::error::at_entry!("AdminClient::diagnostics_options", async move {
            self.0
                .connection
                .get_json("read diagnostic options", "rest/config/options")
                .await
        })
        .await
    }

    /// Read the complete native configuration after checking authenticated identity.
    /// Unknown values and target paths are retained; Debug omits private values.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn configuration(self) -> Result<crate::ConfigurationSnapshot> {
        crate::error::at_entry!("AdminClient::configuration", async move {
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
        })
        .await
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
    ///
    /// # Errors
    ///
    /// A snapshot from another device returns `IdentityMismatch` before dispatch.
    /// Invalid deadline setup returns `InvalidInput`. Inspect `Ok(report)` for the
    /// original result and subsequent evidence.
    /// Distinguish preflight failures and explicit refusals from a reported
    /// [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown) after dispatch.
    pub async fn save_configuration_and_verify(
        self,
        desired: &ConfigurationSnapshot,
        scope: ConfigurationScope,
        options: OperationOptions,
    ) -> Result<ConfigurationSaveReport> {
        crate::error::at_entry!("AdminClient::save_configuration_and_verify", async move {
            self.0.require_snapshot_scope(desired)?;
            let context = options.start()?;
            let body = scoped_document(scope, &desired.document)?;
            if scope == ConfigurationScope::Gui
                && crate::GuiAuthenticationConfig::deserialize(body).is_err()
            {
                return Err(Error::InvalidInput {
                    reason: "complete GUI section does not match the required native schema",
                    issue: crate::InputIssue::Missing,
                    context: crate::error::context!(
                        "AdminClient::save_configuration_and_verify",
                        Validate,
                        Some("desired")
                    ),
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
                        Error::InvalidResponse {
                            issue: crate::ResponseIssue::MissingGeneration,
                            response: None,
                            source: None,
                            operation: "read engine generation",
                            context: crate::error::context!(
                                "AdminClient::save_configuration_and_verify",
                                Receive
                            ),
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
                    if !desired.matches_original(scope, &fresh.document) {
                        return Err(Error::StateChanged {
                            kind: crate::ChangeKind::Configuration,
                            context: crate::error::context!(
                                "AdminClient::save_configuration_and_verify",
                                Observe
                            ),
                        });
                    }
                    drop(fresh);
                    if Instant::now() >= context.dispatch_deadline() {
                        return Err(Error::Timeout {
                            operation: SAVE,
                            source: None,
                            context: crate::error::context!(
                                "AdminClient::save_configuration_and_verify",
                                Receive
                            ),
                        });
                    }
                    original_generation = Some(generation);
                    let request =
                        self.0
                            .connection
                            .authorized_request(reqwest::Method::PUT, url, Some(body));
                    let response = self
                        .0
                        .connection
                        .send_workflow_write(SAVE, request, &context, &mut write, Some(body))
                        .await?;
                    Ok(Some(crate::ResponseReceipt::new(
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
        })
        .await
    }

    /// PUT a complete, identity-bound snapshot after explicit typed edits.
    ///
    /// A fresh read must equal the original document; otherwise
    /// `StateChanged` is returned before PUT. This is not server-side
    /// compare-and-swap: independent writers must coordinate throughout the
    /// operation. Client clones serialize mutations. No write is retried and
    /// no restart, rollback, or credential change is performed implicitly.
    ///
    /// Matching readback and the native application flag are separate. Neither
    /// proves stable-storage durability. After cancellation or an unknown
    /// outcome, read a new configuration before considering another save.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for incompatible settings.
    /// Preflight failures and explicit access refusals can return directly. If dispatch leaves the
    /// outcome uncertain, keep [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown)
    /// and check the affected state before retrying.
    pub async fn replace_configuration(
        self,
        desired: &crate::ConfigurationSnapshot,
    ) -> Result<crate::ConfigurationUpdate> {
        crate::error::at_entry!("AdminClient::replace_configuration", async move {
            self.0.require_snapshot_scope(desired)?;
            let _guard = self.0.connection.mutation_lock.lock().await;
            let fresh = self.configuration().await?;
            if !desired.matches_original(ConfigurationScope::Complete, &fresh.document) {
                return Err(Error::StateChanged {
                    kind: crate::ChangeKind::Configuration,
                    context: crate::error::context!("AdminClient::replace_configuration", Observe),
                });
            }
            drop(fresh);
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
        })
        .await
    }

    /// PUT the complete options section from an identity-bound snapshot.
    ///
    /// A fresh options section must match the snapshot's original options;
    /// unrelated section changes do not cause an overwrite or stale refusal.
    /// Clones serialize mutations, but independent writers must coordinate:
    /// this is not server-side compare-and-swap. Only one PUT is sent. Actual
    /// complete readback is returned; application and durability remain separate.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for incompatible settings.
    /// Preflight failures and explicit access refusals can return directly. If dispatch leaves the
    /// outcome uncertain, keep [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown)
    /// and check the affected state before retrying.
    pub async fn replace_options_configuration(
        self,
        desired: &crate::ConfigurationSnapshot,
    ) -> Result<ConfigurationSectionUpdate<crate::GeneralOptions>> {
        crate::error::at_entry!("AdminClient::replace_options_configuration", async move {
            self.0.require_snapshot_scope(desired)?;
            let body = desired
                .document
                .get("options")
                .filter(|v| v.is_object())
                .ok_or(Error::InvalidInput {
                    reason: "complete options section is absent",
                    issue: crate::InputIssue::Format,
                    context: crate::error::context!(
                        "AdminClient::replace_options_configuration",
                        Validate,
                        Some("desired")
                    ),
                })?;
            let _guard = self.0.connection.mutation_lock.lock().await;
            let fresh = self.configuration().await?;
            if !desired.matches_original(ConfigurationScope::Options, &fresh.document) {
                return Err(Error::StateChanged {
                    kind: crate::ChangeKind::Configuration,
                    context: crate::error::context!(
                        "AdminClient::replace_options_configuration",
                        Observe
                    ),
                });
            }
            drop(fresh);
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
        })
        .await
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
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for incompatible settings.
    /// Preflight failures and explicit access refusals can return directly. If dispatch leaves the
    /// outcome uncertain, keep [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown)
    /// and check the affected state before retrying.
    pub async fn replace_gui_configuration(
        self,
        desired: &crate::ConfigurationSnapshot,
    ) -> Result<crate::GuiConfigurationReplacement> {
        crate::error::at_entry!("AdminClient::replace_gui_configuration", async move {
            self.0.require_snapshot_scope(desired)?;
            let body = desired
                .document
                .get("gui")
                .filter(|v| v.is_object())
                .ok_or(Error::InvalidInput {
                    reason: "complete GUI section is absent",
                    issue: crate::InputIssue::Format,
                    context: crate::error::context!(
                        "AdminClient::replace_gui_configuration",
                        Validate,
                        Some("desired")
                    ),
                })?;
            crate::GuiAuthenticationConfig::deserialize(body).map_err(|_| Error::InvalidInput {
                reason: "complete GUI section does not match the required native schema",
                issue: crate::InputIssue::Missing,
                context: crate::error::context!(
                    "AdminClient::replace_gui_configuration",
                    Validate,
                    Some("desired")
                ),
            })?;
            let _guard = self.0.connection.mutation_lock.lock().await;
            let fresh = self.configuration().await?;
            if !desired.matches_original(ConfigurationScope::Gui, &fresh.document) {
                return Err(Error::StateChanged {
                    kind: crate::ChangeKind::Configuration,
                    context: crate::error::context!(
                        "AdminClient::replace_gui_configuration",
                        Observe
                    ),
                });
            }
            let previous_configuration = crate::GuiAuthenticationConfig::deserialize(
                &fresh.document["gui"],
            )
            .map_err(|_| Error::InvalidInput {
                reason: "current GUI section does not match the required native schema",
                issue: crate::InputIssue::Missing,
                context: crate::error::context!(
                    "AdminClient::replace_gui_configuration",
                    Validate,
                    Some("desired")
                ),
            })?;
            drop(fresh);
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
                acknowledgement: crate::ResponseReceipt::new(status, bytes),
            })
        })
        .await
    }

    /// Read general options without changing settings or resource policy.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn general_options(self) -> Result<crate::GeneralOptions> {
        crate::error::at_entry!("AdminClient::general_options", async move {
            self.0
                .connection
                .get_json("read general options", "rest/config/options")
                .await
        })
        .await
    }

    /// Read the actual folder creation template without interpreting an empty path.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn folder_defaults(self) -> Result<FolderDefaults> {
        crate::error::at_entry!("AdminClient::folder_defaults", async move {
            self.0
                .connection
                .get_json("read folder defaults", "rest/config/defaults/folder")
                .await
        })
        .await
    }

    /// Read the native application flag. This does not save, restart or prove
    /// persistence. Use explicit owned-instance shutdown/restart when required.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn configuration_sync_state(self) -> Result<ConfigurationSyncState> {
        crate::error::at_entry!("AdminClient::configuration_sync_state", async move {
            self.0
                .connection
                .get_json(
                    "read configuration application state",
                    "rest/system/config/insync",
                )
                .await
        })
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
        .ok_or(Error::InvalidInput {
            reason: "the complete selected configuration document is absent",
            issue: crate::InputIssue::Format,
            context: crate::error::context!("AdminClient::configuration_sync_state", Validate),
        })
}

fn section_unknown(source: Error) -> Error {
    Error::MutationOutcomeUnknown {
        operation: "read back configuration section",
        source: Box::new(source),
        context: crate::error::context!("AdminClient::configuration_sync_state", Dispatch),
    }
}

fn full_save_unknown(source: Error) -> Error {
    Error::MutationOutcomeUnknown {
        operation: "read back full configuration save",
        source: Box::new(source),
        context: crate::error::context!("AdminClient::configuration_sync_state", Dispatch),
    }
}
