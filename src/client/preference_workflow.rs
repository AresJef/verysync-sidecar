//! Scoped native preference PATCH with one original request and read-only verification.

use super::{workflow_write_result, Client};
use crate::internal::retry::{FirstRead, ReadRetryExecutor};
use crate::{
    Error, OperationOptions, OperationPhase, PreferenceChange, PreferenceReadback,
    PreferenceReport, PreferenceRuntime, Result,
};
use reqwest::Method;
use serde::{de::DeserializeOwned, Serialize};
use serde_json::{Map, Value};
use tokio::time::Instant;
const READ: &str = "verify the selected preferences";

#[derive(Clone, Copy)]
enum Section {
    General,
    System,
    Gui,
    CrashReporting,
    FolderDefaults,
    DeviceDefaults,
    Ldap,
    Network,
    Transport,
    Bandwidth,
    RelayServer,
}

impl Section {
    fn route(self) -> &'static str {
        match self {
            Self::Gui => "rest/config/gui",
            Self::Ldap => "rest/config/ldap",
            Self::FolderDefaults => "rest/config/defaults/folder",
            Self::DeviceDefaults => "rest/config/defaults/device",
            Self::RelayServer => "rest/config/relayserver",
            Self::General
            | Self::System
            | Self::CrashReporting
            | Self::Network
            | Self::Transport
            | Self::Bandwidth => "rest/config/options",
        }
    }

    fn decode(
        self,
        value: Value,
        style: crate::PathStyle,
        fields: &Map<String, Value>,
    ) -> Result<(PreferenceReadback, usize)> {
        use PreferenceReadback as Readback;
        let matched = fields
            .iter()
            .filter(|(key, expected)| value.get(*key) == Some(*expected))
            .count();
        let current = match self {
            Self::General => Readback::General(decode(value)?),
            Self::System => {
                let wire: crate::system_preferences::WireSystemPreferences = decode(value)?;
                Readback::System(wire.into_public(style)?)
            }
            Self::Gui => Readback::Gui(crate::GuiPreferences::from_auth(&decode(value)?)?),
            Self::CrashReporting => Readback::CrashReporting(decode(value)?),
            Self::FolderDefaults => Readback::FolderDefaults(decode(value)?),
            Self::DeviceDefaults => Readback::DeviceDefaults(decode(value)?),
            Self::Ldap => Readback::Ldap(decode(value)?),
            Self::Network => Readback::Network(decode(value)?),
            Self::Transport => Readback::Transport(decode(value)?),
            Self::Bandwidth => Readback::Bandwidth(decode(value)?),
            Self::RelayServer => Readback::RelayServer(decode(value)?),
        };
        Ok((current, matched))
    }
}

impl Client {
    async fn preference_value(
        &self,
        generation: &str,
        section: Section,
        style: crate::PathStyle,
        fields: &Map<String, Value>,
    ) -> Result<(PreferenceReadback, usize)> {
        self.require_configuration_generation(generation).await?;
        let value = self.connection.get_json(READ, section.route()).await?;
        let current = section.decode(value, style, fields)?;
        self.require_configuration_generation(generation).await?;
        Ok(current)
    }

    pub(crate) async fn read_reloaded_gui(
        &self,
        generation: &str,
        replacement: &mut Option<Client>,
        style: crate::PathStyle,
        fields: &Map<String, Value>,
    ) -> Result<(PreferenceReadback, usize)> {
        let fresh = self
            .admin()
            .reconnect_with_api_key(self.connection.key.clone())
            .await?;
        replacement
            .insert(fresh)
            .preference_value(generation, Section::Gui, style, fields)
            .await
    }

    async fn read_preference_runtime(&self, section: Section) -> Option<Result<PreferenceRuntime>> {
        match section {
            Section::Network => {
                let (listeners, discovery) = tokio::join!(
                    self.network().listener_status(),
                    self.network().discovery_cache()
                );
                Some(Ok(PreferenceRuntime::Network {
                    listeners,
                    discovery,
                }))
            }
            Section::Transport | Section::Bandwidth => {
                let (status, connections) = tokio::join!(
                    self.network().transport_status(),
                    self.network().connections()
                );
                Some(Ok(PreferenceRuntime::Transport {
                    status,
                    connections,
                }))
            }
            Section::RelayServer => Some(
                self.network()
                    .relay_server_status()
                    .await
                    .map(PreferenceRuntime::RelayServer),
            ),
            _ => None,
        }
    }
}
impl crate::admin::AdminClient<'_> {
    /// Update one typed preference scope and read back its selected fields.
    /// If the fields already match, skip the PATCH. Keep the original reply,
    /// observed state and any live status separate. Requests never replay a
    /// preference edit, restart a service, probe a network or log in to LDAP.
    /// GUI readback alone can retry once after 200 ms on a transient reload
    /// failure within the operation deadline. Disable that default with
    /// [OperationOptions::without_read_retry].
    ///
    /// # Errors
    ///
    /// Invalid input or request setup can fail directly. In `Ok(report)`, inspect
    /// `original` for preflight or submission errors and `observation_error` for
    /// failed verification. Preserve `MutationOutcomeUnknown` after dispatch.
    /// Check matching fields, application state and any runtime result separately.
    pub async fn change_preferences(
        self,
        change: PreferenceChange<'_>,
        options: OperationOptions,
    ) -> Result<PreferenceReport> {
        Box::pin(crate::error::at_entry!(
            "AdminClient::change_preferences",
            self.apply_preferences(change, options)
        ))
        .await
    }

    async fn apply_preferences(
        self,
        change: PreferenceChange<'_>,
        options: OperationOptions,
    ) -> Result<PreferenceReport> {
        const WRITE: &str = "change selected native preferences";

        let style = self.0.folder_path_style()?;
        let (section, body) = encode_change(change, style).map_err(|error| {
            crate::core::validation_at(
                error,
                crate::error::context!("AdminClient::change_preferences", Validate, Some("change")),
            )
        })?;
        let fields = body
            .as_object()
            .filter(|m| !m.is_empty())
            .ok_or(Error::InvalidInput {
                reason: "select at least one preference to change",
                issue: crate::InputIssue::Format,
                context: crate::error::context!(
                    "AdminClient::change_preferences",
                    Validate,
                    Some("change")
                ),
            })?;
        let route = section.route();
        let url = self.0.connection.management_url(route, &[])?;
        let context = options.start()?;
        let mut guard = None;
        let mut write = Default::default();
        let mut chosen = None;
        let mut unchanged = None;
        let attempted = boxed_phase(|| {
            context.dispatch_write(self.0, &mut guard, WRITE, async {
                let generation = self.0.system_status().await?.into_generation().ok_or(
                    Error::InvalidResponse {
                        issue: crate::ResponseIssue::MissingGeneration,
                        response: None,
                        source: None,
                        operation: "read engine generation",
                        context: crate::error::context!("AdminClient::change_preferences", Receive),
                    },
                )?;
                let current: Value = self.0.connection.get_json(READ, route).await?;
                let (current, matched) = section.decode(current, style, fields)?;
                self.0.require_configuration_generation(&generation).await?;
                if matched == fields.len() {
                    chosen = Some(generation);
                    unchanged = Some(current);
                    return Ok(None);
                }
                if Instant::now() >= context.dispatch_deadline() {
                    return Err(Error::Timeout {
                        operation: WRITE,
                        source: None,
                        context: crate::error::context!("AdminClient::change_preferences", Receive),
                    });
                }
                chosen = Some(generation);
                let request = self
                    .0
                    .connection
                    .authorized_request(Method::PATCH, url, Some(&body));
                let reply = self
                    .0
                    .connection
                    .send_workflow_write(WRITE, request, &context, &mut write, Some(&body))
                    .await?;
                Ok(Some(crate::ResponseReceipt::new(reply.status, reply.body)))
            })
        })
        .await;
        let original = workflow_write_result(WRITE, write, attempted);
        let refused = if matches!(section, Section::Gui) {
            super::gui_patch_refused(write, original.as_ref().err())
        } else {
            write.response_complete
                && matches!(
                    original,
                    Err(Error::Authentication { .. } | Error::AccessDenied { .. })
                )
        };
        let mut report = PreferenceReport {
            client: None,
            write,
            original,
            selected_fields: fields.len(),
            matching_fields: unchanged.as_ref().map(|_| fields.len()),
            current: unchanged,
            observation_error: None,
            application: None,
            runtime: None,
        };
        if let Some(generation) = chosen.filter(|_| !refused) {
            context.phase(OperationPhase::Verifying);
            if write.dispatched {
                let verified = if matches!(section, Section::Gui) {
                    boxed_phase(async || {
                        let first_deadline =
                            ReadRetryExecutor::gui_first_deadline(self.0, &context);
                        let (headers, first) = FirstRead::observe(context.wait(
                            first_deadline,
                            READ,
                            self.0.read_reloaded_gui(
                                &generation,
                                &mut report.client,
                                style,
                                fields,
                            ),
                        ))
                        .await;
                        match first {
                            Ok(value) => Ok(value),
                            Err(error) => {
                                if let Ok(retry) = ReadRetryExecutor::reserve_gui_read(
                                    self.0, &context, headers, &error,
                                ) {
                                    context.phase(OperationPhase::WaitingToRetry);
                                    context
                                        .wait(context.deadline, READ, async {
                                            tokio::time::sleep(ReadRetryExecutor::GUI_BACKOFF)
                                                .await;
                                            context.phase(OperationPhase::Verifying);
                                            retry
                                                .gui_preferences(
                                                    &generation,
                                                    &mut report.client,
                                                    style,
                                                    fields,
                                                )
                                                .await
                                        })
                                        .await
                                } else {
                                    Err(error)
                                }
                            }
                        }
                    })
                    .await
                } else {
                    boxed_phase(|| {
                        context.wait(
                            context.deadline,
                            READ,
                            self.0.preference_value(&generation, section, style, fields),
                        )
                    })
                    .await
                };
                match verified {
                    Ok((current, count)) => {
                        report.current = Some(current);
                        report.matching_fields = Some(count);
                    }
                    Err(error) => report.observation_error = Some(error),
                }
            }
            if report.current.is_some() {
                let reader = report.client.as_ref().unwrap_or(self.0);
                let verified = boxed_phase(|| {
                    context.wait(
                        context.deadline,
                        "observe current native preference effects",
                        async {
                            reader.require_configuration_generation(&generation).await?;
                            let (application, runtime) = tokio::join!(
                                reader.admin().configuration_sync_state(),
                                reader.read_preference_runtime(section),
                            );
                            reader.require_configuration_generation(&generation).await?;
                            Ok((application, runtime))
                        },
                    )
                })
                .await;
                match verified {
                    Ok((application, runtime)) => {
                        report.application = Some(application);
                        report.runtime = runtime;
                    }
                    Err(error) => report.application = Some(Err(error)),
                }
            }
        }
        drop(guard);
        context.phase(OperationPhase::Finished);
        Ok(report)
    }
}

// Construct the future in a separate frame. Passing an already constructed
// future to Box::pin leaves a large temporary in the shared debug poll frame.
#[inline(never)]
fn boxed_phase<F: std::future::Future>(make: impl FnOnce() -> F) -> std::pin::Pin<Box<F>> {
    Box::pin(make())
}

fn encode_change(
    change: PreferenceChange<'_>,
    style: crate::PathStyle,
) -> Result<(Section, Value)> {
    Ok(match change {
        PreferenceChange::General(patch) => (Section::General, encode(patch, patch.validate())?),
        PreferenceChange::System(patch) => (Section::System, patch.body(style)?),
        PreferenceChange::Gui(patch) => (Section::Gui, encode(patch, patch.validate())?),
        PreferenceChange::CrashReporting(patch) => {
            (Section::CrashReporting, encode(patch, patch.validate())?)
        }
        PreferenceChange::FolderDefaults(patch) => {
            (Section::FolderDefaults, encode(patch, patch.validate())?)
        }
        PreferenceChange::DeviceDefaults(patch) => {
            (Section::DeviceDefaults, encode(patch, patch.validate())?)
        }
        PreferenceChange::Ldap(patch) => (Section::Ldap, encode(patch, patch.validate())?),
        PreferenceChange::Network(patch) => (Section::Network, encode(patch, patch.validate())?),
        PreferenceChange::Transport(patch) => {
            (Section::Transport, encode(patch, patch.validate())?)
        }
        PreferenceChange::Bandwidth(patch) => (
            Section::Bandwidth,
            encode(patch, patch.validate_for_write())?,
        ),
        PreferenceChange::RelayServer(patch) => {
            (Section::RelayServer, encode(patch, patch.validate())?)
        }
    })
}

fn encode(patch: &impl Serialize, validation: Result<()>) -> Result<Value> {
    validation?;
    serde_json::to_value(patch).map_err(|source| crate::Error::EncodingFailed {
        source: crate::OpaqueError::new(source, crate::ErrorCategory::LocalSystem),
        context: crate::error::context!(
            "AdminClient::change_preferences",
            Validate,
            Some("change")
        ),
    })
}

fn decode<T: DeserializeOwned>(value: Value) -> Result<T> {
    serde_json::from_value(value).map_err(|_| Error::InvalidInput {
        reason: "selected preferences do not match the native schema",
        issue: crate::InputIssue::Format,
        context: crate::error::context!(
            "AdminClient::change_preferences",
            Validate,
            Some("change")
        ),
    })
}

#[cfg(test)]
#[test]
fn preference_futures_stay_small_and_send() {
    use crate::admin::AdminClient;

    // Measure the concrete return types without connecting to an engine or polling.
    fn future_size<F: std::future::Future + Send>(
        _: impl FnOnce(AdminClient<'static>, PreferenceChange<'static>, OperationOptions) -> F,
    ) -> usize {
        std::mem::size_of::<F>()
    }

    let change = future_size(AdminClient::change_preferences);
    let apply = future_size(AdminClient::apply_preferences);
    eprintln!("change_preferences = {change} bytes, apply_preferences = {apply} bytes");
    assert!(change <= 256, "change_preferences uses {change} bytes");
    assert!(apply <= 3_072, "apply_preferences uses {apply} bytes");
}
