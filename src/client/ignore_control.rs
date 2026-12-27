//! Explicit ignore-file reads, replacements and restoration of engine defaults.
use super::{workflow_write_result, Client};
use crate::{
    Error, FolderId, IgnoreChange, IgnorePatterns, IgnoreReadback, IgnoreSnapshot, IgnoreUpdate,
    IgnoreWorkflowReport, OperationOptions, OperationPhase, ResponseDiagnostic, Result,
};
use reqwest::Method;
use tokio::time::Instant;

impl Client {
    async fn verify_ignore_scope(
        &self,
        folder: Option<&FolderId>,
        path: Option<&crate::TargetPath>,
        generation: &str,
    ) -> Result<()> {
        if let Some(folder) = folder {
            if Some(&self.folders().get(folder).await?.path) != path {
                return Err(Error::StateChanged {
                    kind: crate::ChangeKind::Configuration,
                    context: crate::error::context!(
                        "FoldersClient::change_ignore_patterns_and_verify",
                        Observe
                    ),
                });
            }
        }
        if self.system_status().await?.start_time.as_deref() != Some(generation) {
            return Err(Error::StateChanged {
                kind: crate::ChangeKind::Configuration,
                context: crate::error::context!(
                    "FoldersClient::change_ignore_patterns_and_verify",
                    Observe
                ),
            });
        }
        Ok(())
    }

    async fn change_ignore_file(
        &self,
        folder: &FolderId,
        route: &'static str,
        body: Option<&serde_json::Value>,
    ) -> Result<()> {
        let url = self
            .connection
            .management_url(route, &[("folder", folder.as_str())])?;
        let (status, bytes) = self
            .connection
            .request_bytes(
                "change folder ignore patterns",
                reqwest::Method::POST,
                url,
                body,
                true,
            )
            .await?;
        decode_ignore_reply(status, &bytes).map(|_| ())
    }
}
impl crate::folders::FoldersClient<'_> {
    /// Apply one change to the selected folder or default template. Replacing
    /// already matching rules requires no write. A folder parser failure can
    /// leave invalid text stored. The report retains the original error and
    /// any current readback. File and indexing effects have separate evidence.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if operation setup fails validation. Inspect `Ok(report)` for the
    /// original result and subsequent evidence.
    /// Distinguish preflight failures and explicit refusals from a reported
    /// [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown) after dispatch.
    pub async fn change_ignore_patterns_and_verify(
        self,
        change: IgnoreChange<'_>,
        options: OperationOptions,
    ) -> Result<IgnoreWorkflowReport> {
        crate::error::at_entry!(
            "FoldersClient::change_ignore_patterns_and_verify",
            async move {
                const CHANGE: &str = "change ignore rules in the selected scope";
                const READ: &str = "verify the selected ignore rules";
                let (folder, route, method) = match change {
                    IgnoreChange::Folder { folder, .. } => {
                        (Some(folder), "rest/db/ignores", Method::POST)
                    }
                    IgnoreChange::RestoreFolderDefaults(folder) => {
                        (Some(folder), "rest/db/resetIgnores", Method::POST)
                    }
                    IgnoreChange::DefaultTemplate(_) => {
                        (None, "rest/config/defaults/ignores", Method::PUT)
                    }
                };
                if let Some(id) = folder {
                    crate::folders::validate_write_id(
                        id,
                        crate::error::context!(
                            "FoldersClient::change_ignore_patterns_and_verify",
                            Validate,
                            Some("change")
                        ),
                    )?;
                }
                let query = folder.map(|id| [("folder", id.as_str())]);
                let url = self.0.connection.management_url(
                    route,
                    query.as_ref().map_or(&[], |values| values.as_slice()),
                )?;
                let context = options.start()?;
                let mut write = Default::default();
                let mut guard = None;
                let mut scope = None;
                let mut matched = None;
                let mut expected_template = None;
                let mut native_reset = None;
                let result = context
                    .dispatch_write(self.0, &mut guard, CHANGE, async {
                        let generation = self.0.system_status().await?.into_generation().ok_or(
                            Error::InvalidResponse {
                                issue: crate::ResponseIssue::MissingGeneration,
                                response: None,
                                source: None,
                                operation: "read engine generation",
                                context: crate::error::context!(
                                    "FoldersClient::change_ignore_patterns_and_verify",
                                    Receive
                                ),
                            },
                        )?;
                        let path = match folder {
                            Some(id) => Some(self.get(id).await?.path),
                            None => None,
                        };
                        let body = match change {
                            IgnoreChange::Folder { folder, patterns } => {
                                let current = self.ignore_patterns(folder).await?;
                                if usable_rules(&current)
                                    && current.patterns.as_deref().unwrap_or_default()
                                        == patterns.patterns()
                                {
                                    matched = Some(IgnoreReadback::Folder(current));
                                }
                                Some(serde_json::json!({"ignore": patterns.patterns()}))
                            }
                            IgnoreChange::RestoreFolderDefaults(_) => None,
                            IgnoreChange::DefaultTemplate(patterns) => {
                                let mut current = self.default_ignore_patterns().await?;
                                if current.lines == patterns.patterns() {
                                    matched =
                                        Some(IgnoreReadback::DefaultTemplate(current.clone()));
                                }
                                current.lines = patterns.patterns().to_owned();
                                let body = serde_json::to_value(&current).map_err(|source| {
                                    crate::Error::EncodingFailed {
                                        source: crate::OpaqueError::new(
                                            source,
                                            crate::ErrorCategory::LocalSystem,
                                        ),
                                        context: crate::error::context!(
                                            "FoldersClient::change_ignore_patterns_and_verify",
                                            Validate,
                                            Some("change")
                                        ),
                                    }
                                })?;
                                expected_template = Some(current);
                                Some(body)
                            }
                        };
                        self.0
                            .verify_ignore_scope(folder, path.as_ref(), &generation)
                            .await?;
                        if matched.is_some() {
                            return Ok(None);
                        }
                        if Instant::now() >= context.dispatch_deadline() {
                            return Err(Error::Timeout {
                                operation: CHANGE,
                                source: None,
                                context: crate::error::context!(
                                    "FoldersClient::change_ignore_patterns_and_verify",
                                    Receive
                                ),
                            });
                        }
                        scope = Some((generation, path));
                        let request =
                            self.0
                                .connection
                                .authorized_request(method, url, body.as_ref());
                        let reply = self
                            .0
                            .connection
                            .send_workflow_write(
                                CHANGE,
                                request,
                                &context,
                                &mut write,
                                body.as_ref(),
                            )
                            .await?;
                        if folder.is_some() {
                            let parsed = decode_ignore_reply(reply.status, &reply.body)?;
                            if matches!(change, IgnoreChange::RestoreFolderDefaults(_)) {
                                native_reset = Some(parsed);
                            }
                        }
                        Ok(Some(crate::ResponseReceipt::new(reply.status, reply.body)))
                    })
                    .await;
                let original = workflow_write_result(CHANGE, write, result);
                let refused = write.response_complete
                    && matches!(
                        original,
                        Err(Error::Authentication { .. } | Error::AccessDenied { .. })
                    );
                let mut report = IgnoreWorkflowReport {
                    write,
                    scope_matches: (matched.is_some() && original.is_ok()).then_some(true),
                    original,
                    current: None,
                    observation_error: None,
                };
                if report.scope_matches == Some(true) {
                    report.current = matched;
                }
                if let Some((generation, path)) = scope.filter(|_| write.dispatched && !refused) {
                    let observed = context
                        .verify_write(READ, async {
                            self.0
                                .verify_ignore_scope(folder, path.as_ref(), &generation)
                                .await?;
                            let (current, matches) = match change {
                                IgnoreChange::Folder { folder, patterns } => {
                                    let current = self.ignore_patterns(folder).await?;
                                    let matched = usable_rules(&current)
                                        && current.patterns.as_deref().unwrap_or_default()
                                            == patterns.patterns();
                                    (IgnoreReadback::Folder(current), Some(matched))
                                }
                                IgnoreChange::RestoreFolderDefaults(folder) => {
                                    let current = self.ignore_patterns(folder).await?;
                                    let matched = if !usable_rules(&current) {
                                        Some(false)
                                    } else {
                                        native_reset.as_ref().map(|ack| {
                                            ack.patterns == current.patterns
                                                && ack.expanded_patterns
                                                    == current.expanded_patterns
                                        })
                                    };
                                    (IgnoreReadback::Folder(current), matched)
                                }
                                IgnoreChange::DefaultTemplate(_) => {
                                    let current = self.default_ignore_patterns().await?;
                                    let matched = expected_template
                                        .as_ref()
                                        .is_some_and(|expected| *expected == current);
                                    (IgnoreReadback::DefaultTemplate(current), Some(matched))
                                }
                            };
                            self.0
                                .verify_ignore_scope(folder, path.as_ref(), &generation)
                                .await?;
                            Ok((current, matches))
                        })
                        .await;
                    match observed {
                        Ok((current, matches)) => {
                            report.current = Some(current);
                            report.scope_matches = matches;
                        }
                        Err(source) => report.observation_error = Some(source),
                    }
                }
                drop(guard);
                context.phase(OperationPhase::Finished);
                Ok(report)
            },
        )
        .await
    }

    /// Read the global default template without reading or changing ignore files.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn default_ignore_patterns(self) -> Result<crate::IgnoreDefaults> {
        crate::error::at_entry!("FoldersClient::default_ignore_patterns", async move {
            self.0.system_status().await?;
            self.0
                .connection
                .get_json(
                    "read default ignore patterns",
                    "rest/config/defaults/ignores",
                )
                .await
        })
        .await
    }

    /// Replace the global template once, retaining unknown native fields and
    /// returning complete actual readback. Empty explicitly selects no lines.
    /// This does not parse rules, alter existing ignore files or retry a write.
    /// Independent writers are not coordinated by the shared Client clone lock.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for incompatible settings.
    /// Preflight failures and explicit access refusals can return directly. If dispatch leaves the
    /// outcome uncertain, keep [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown)
    /// and check the affected state before retrying.
    pub async fn set_default_ignore_patterns(
        self,
        patterns: &IgnorePatterns,
    ) -> Result<crate::ConfigurationSectionUpdate<crate::IgnoreDefaults>> {
        crate::error::at_entry!("FoldersClient::set_default_ignore_patterns", async move {
            let _guard = self.0.connection.mutation_lock.lock().await;
            let mut desired = self.default_ignore_patterns().await?;
            desired.lines = patterns.patterns().to_owned();
            let body =
                serde_json::to_value(&desired).map_err(|source| crate::Error::EncodingFailed {
                    source: crate::OpaqueError::new(source, crate::ErrorCategory::LocalSystem),
                    context: crate::error::context!(
                        "FoldersClient::set_default_ignore_patterns",
                        Validate,
                        Some("patterns")
                    ),
                })?;
            let url = self
                .0
                .connection
                .management_url("rest/config/defaults/ignores", &[])?;
            self.0
                .connection
                .request_bytes(
                    "replace default ignore patterns",
                    reqwest::Method::PUT,
                    url,
                    Some(&body),
                    true,
                )
                .await?;
            let configuration = self.default_ignore_patterns().await.map_err(|source| {
                Error::MutationOutcomeUnknown {
                    operation: "read back default ignore patterns",
                    source: Box::new(source),
                    context: crate::error::context!(
                        "FoldersClient::set_default_ignore_patterns",
                        Dispatch
                    ),
                }
            })?;
            Ok(crate::ConfigurationSectionUpdate {
                requested_fields_match: configuration == desired,
                configuration,
            })
        })
        .await
    }

    /// Read current rules and parser diagnostics without changing the file.
    /// A malformed stored file is an observable snapshot with parse_error set.
    ///
    /// # Errors
    ///
    /// Returns request errors directly, including `Transport` and `Timeout`, or `InvalidResponse`
    /// if the reply cannot be decoded.
    pub async fn ignore_patterns(self, folder: &FolderId) -> Result<IgnoreSnapshot> {
        crate::error::at_entry!("FoldersClient::ignore_patterns", async move {
            self.0.system_status().await?;
            self.get(folder).await?;
            self.0
                .connection
                .get_json_with_query(
                    "read folder ignore patterns",
                    "rest/db/ignores",
                    &[("folder", folder.as_str())],
                )
                .await
        })
        .await
    }

    /// Replace exact ordered rules once. The engine may store invalid syntax
    /// while returning HTTP 200; this is IgnorePatternsRejected, never success.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for incompatible settings.
    /// Preflight failures and explicit access refusals can return directly. If dispatch leaves the
    /// outcome uncertain, keep [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown)
    /// and check the affected state before retrying.
    pub async fn set_ignore_patterns(
        self,
        folder: &FolderId,
        patterns: &IgnorePatterns,
    ) -> Result<IgnoreUpdate> {
        crate::error::at_entry!("FoldersClient::set_ignore_patterns", async move {
            crate::folders::validate_write_id(
                folder,
                crate::error::context!(
                    "FoldersClient::set_ignore_patterns",
                    Validate,
                    Some("folder")
                ),
            )?;
            let _guard = self.0.connection.mutation_lock.lock().await;
            self.0.system_status().await?;
            self.get(folder).await?;
            self.0
                .change_ignore_file(
                    folder,
                    "rest/db/ignores",
                    Some(&serde_json::json!({"ignore":patterns.patterns()})),
                )
                .await?;
            let snapshot = self.ignore_patterns(folder).await.map_err(|source| {
                Error::MutationOutcomeUnknown {
                    operation: "read back replaced ignore patterns",
                    source: Box::new(source),
                    context: crate::error::context!("FoldersClient::set_ignore_patterns", Dispatch),
                }
            })?;
            reject_parse_error(snapshot).map(|snapshot| IgnoreUpdate {
                requested_patterns_match: snapshot.patterns.as_deref().unwrap_or_default()
                    == patterns.patterns(),
                snapshot,
            })
        })
        .await
    }

    /// Restore this engine's built-in default ignore list, rather than clearing
    /// it. The library does not embed or reconstruct the vendor's default text.
    ///
    /// # Errors
    ///
    /// Preflight failures and explicit access refusals can return directly. If dispatch leaves the
    /// outcome uncertain, keep [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown)
    /// and check the affected state before retrying.
    pub async fn reset_ignore_patterns(self, folder: &FolderId) -> Result<IgnoreSnapshot> {
        crate::error::at_entry!("FoldersClient::reset_ignore_patterns", async move {
            crate::folders::validate_write_id(
                folder,
                crate::error::context!(
                    "FoldersClient::reset_ignore_patterns",
                    Validate,
                    Some("folder")
                ),
            )?;
            let _guard = self.0.connection.mutation_lock.lock().await;
            self.0.system_status().await?;
            self.get(folder).await?;
            self.0
                .change_ignore_file(folder, "rest/db/resetIgnores", None)
                .await?;
            let snapshot = self.ignore_patterns(folder).await.map_err(|source| {
                Error::MutationOutcomeUnknown {
                    operation: "read back restored ignore defaults",
                    source: Box::new(source),
                    context: crate::error::context!(
                        "FoldersClient::reset_ignore_patterns",
                        Dispatch
                    ),
                }
            })?;
            reject_parse_error(snapshot)
        })
        .await
    }
}

fn decode_ignore_reply(status: u16, bytes: &[u8]) -> Result<IgnoreSnapshot> {
    let snapshot: IgnoreSnapshot =
        serde_json::from_slice(bytes).map_err(|_| Error::MutationOutcomeUnknown {
            operation: "decode changed ignore patterns",
            source: Box::new(Error::InvalidResponse {
                operation: "decode changed ignore patterns",
                response: Some(ResponseDiagnostic::new(status, bytes)),
                issue: crate::ResponseIssue::Decode,
                source: None,
                context: crate::error::context!("Client::connect", Receive),
            }),
            context: crate::error::context!("FoldersClient::reset_ignore_patterns", Dispatch),
        })?;
    reject_parse_error(snapshot)
}

fn usable_rules(snapshot: &IgnoreSnapshot) -> bool {
    snapshot.parse_error.as_ref().is_none_or(String::is_empty)
}
fn reject_parse_error(snapshot: IgnoreSnapshot) -> Result<IgnoreSnapshot> {
    if !usable_rules(&snapshot) {
        return Err(Error::IgnorePatternsRejected {
            snapshot: Box::new(snapshot),
            context: crate::error::context!("FoldersClient::reset_ignore_patterns", Receive),
        });
    }
    Ok(snapshot)
}
