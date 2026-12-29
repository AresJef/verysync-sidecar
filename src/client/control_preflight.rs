//! Selected control-operation preflights consist only of documented reads.
use super::{Client, EngineVersion};
use crate::{
    BuildVariant, Capability, Error, OfficialProgram, OperationPreflightReport,
    PreflightObservation, PreflightReads, ProgramTarget, Result, UpgradePreflightSource,
    UpgradeSourceEvidence, BASELINE_ENGINE_VERSION,
};

impl Client {
    /// Inspect connection risks without submitting a change. Selected reads compare
    /// the device, version and platform with the connection. Check the report’s
    /// observation for read failures. With no reads the identity stays unverified.
    pub async fn preflight(&self, reads: PreflightReads) -> OperationPreflightReport {
        crate::error::at_entry!("Client::preflight", async move {
            self.identity_preflight(Capability::Connection, reads).await
        })
        .await
    }

    async fn identity_preflight(
        &self,
        capability: Capability,
        reads: PreflightReads,
    ) -> OperationPreflightReport {
        use crate::{AdvisoryStatus, KnownUpstreamLimit};
        let mut report = self.preflight_report(capability);
        let mut identity = KnownUpstreamLimit {
            code: "identity",
            domain: "connection",
            summary: "Current device, version and platform have not been confirmed.",
            status: AdvisoryStatus::Unverified,
        };
        if reads == PreflightReads::SelectedOperation {
            let result = self.preflight_identity().await;
            let confirmed = result.is_ok();
            if confirmed {
                identity.status = AdvisoryStatus::Observed;
                identity.summary = "Device, version and platform matched the connection.";
            }
            report.observation = Some(PreflightObservation::from_read(result, confirmed, false));
        }
        report.advisories.push(identity);
        report
    }

    fn preflight_report(&self, capability: Capability) -> OperationPreflightReport {
        OperationPreflightReport::new(
            capability,
            self.instance(),
            self.connection.endpoint_kind,
            self.connection.base.scheme() == "https",
        )
    }

    async fn preflight_identity(&self) -> Result<()> {
        let observed = self.observe_control_identity().await?;
        compare_preflight_platform(observed.engine_version(), &self.instance().version)
    }
}
impl crate::sync::LocalSyncClient<'_> {
    /// Validate Local Sync endpoints without creating a job or contacting either endpoint.
    /// Selected reads check the management identity only.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for an invalid job definition. Inspect the report for failures of
    /// the selected reads.
    pub async fn preflight_job(
        self,
        options: &crate::CreateLocalSyncJob,
        reads: PreflightReads,
    ) -> Result<OperationPreflightReport> {
        crate::error::at_entry!("LocalSyncClient::preflight_job", async move {
            self.0.local_sync_creation_body(options)?;
            Ok(self
                .0
                .identity_preflight(Capability::LocalSync, reads)
                .await)
        })
        .await
    }
}

impl crate::admin::AdminClient<'_> {
    /// Inspect listener-change prerequisites without preparing or sending a PATCH.
    ///
    /// With selected reads, the existing connection checks version and device,
    /// reads the current listener configuration, then checks version and device
    /// again. A successful read establishes current read access. The permission
    /// to change the listener, TLS configuration and ability to bind a new
    /// address remain untested.
    pub async fn preflight_gui_listener(self, reads: PreflightReads) -> OperationPreflightReport {
        crate::error::at_entry!("AdminClient::preflight_gui_listener", async move {
            let mut report = self.0.preflight_report(Capability::GuiListener);
            if reads == PreflightReads::SelectedOperation {
                report.observation = Some(match self.0.preflight_identity().await {
                    Ok(()) => {
                        let read = self.gui_listener().await.map(|_| ());
                        match self.0.preflight_identity().await {
                            Ok(()) => PreflightObservation::from_read(read, true, false),
                            Err(error) => PreflightObservation::from_read(Err(error), false, false),
                        }
                    }
                    Err(error) => PreflightObservation::from_read(Err(error), false, false),
                });
            }
            report
        })
        .await
    }
}

impl crate::managed::UpgradesClient<'_> {
    /// Inspect exactly one upgrade path without triggering an upgrade.
    ///
    /// For a fixed catalog or URL path, selected reads confirm the management
    /// identity and version. The local filesystem and URL are never opened.
    /// For the server provider, selected reads also perform one native provider
    /// check, which may contact the engine's configured release feed.
    /// Installation permission, the requested archive's contents, and whether
    /// an upgrade succeeds remain separate checks.
    /// **Compatibility only.** The v2.33.2 hardcoded feed can serve plaintext HTTP assets and lacks Windows ARM64 packages. No automatic fallback.
    ///
    /// # Errors
    ///
    /// Inspect `report.upgrade_source` even on success. Where `OfficialProgram::select`
    /// returns `UnlistedProgramVersion` or `UnsupportedProgramTarget`, this preflight
    /// returns `Ok(report)` with `FixedArchiveUnlisted`. A false `version_listed` means
    /// the version is absent. True means the version exists without this target build.
    /// Other catalog errors propagate. Selected read failures stay in `report.observation`,
    /// which is absent when you request no reads.
    pub async fn preflight_upgrade(
        self,
        source: UpgradePreflightSource<'_>,
        reads: PreflightReads,
    ) -> Result<OperationPreflightReport> {
        crate::error::at_entry!("UpgradesClient::preflight_upgrade", async move {
            let mut report = self.0.preflight_report(Capability::EngineDownloadUpgrade);
            let version = &self.0.instance().version;
            let mut source_evidence = match source {
                UpgradePreflightSource::ServerProvider => UpgradeSourceEvidence::ServerProvider {
                    recorded_windows_arm64_gap: version.version == BASELINE_ENGINE_VERSION
                        && version.os == "windows"
                        && version.arch == "arm64",
                    observed_release: None,
                },
                UpgradePreflightSource::FixedArchive {
                    version: pinned,
                    target,
                } => match OfficialProgram::select(pinned, target) {
                    Ok(program) => UpgradeSourceEvidence::FixedArchiveListed {
                        program: Box::new(program),
                        matches_target_os_arch: matches_target_os_arch(version, target),
                    },
                    Err(Error::UnlistedProgramVersion { .. }) => {
                        UpgradeSourceEvidence::FixedArchiveUnlisted {
                            version_listed: false,
                        }
                    }
                    Err(Error::UnsupportedProgramTarget { .. }) => {
                        UpgradeSourceEvidence::FixedArchiveUnlisted {
                            version_listed: true,
                        }
                    }
                    Err(error) => return Err(error),
                },
                UpgradePreflightSource::ExplicitUrl => {
                    UpgradeSourceEvidence::ExplicitUrlUninspected
                }
            };
            if reads == PreflightReads::SelectedOperation {
                report.observation = Some(match self.0.preflight_identity().await {
                    Ok(()) => {
                        if let UpgradeSourceEvidence::ServerProvider {
                            observed_release, ..
                        } = &mut source_evidence
                        {
                            let read = self.0.check_kernel_upgrade_inner(None).await;
                            match self.0.preflight_identity().await {
                                Ok(()) => {
                                    let read =
                                        read.map(|metadata| *observed_release = Some(metadata));
                                    PreflightObservation::from_read(read, true, false)
                                }
                                Err(error) => {
                                    PreflightObservation::from_read(Err(error), false, false)
                                }
                            }
                        } else {
                            PreflightObservation::from_read(Ok(()), true, false)
                        }
                    }
                    Err(error) => PreflightObservation::from_read(Err(error), false, false),
                });
            }
            report.upgrade_source = Some(source_evidence);
            Ok(report)
        })
        .await
    }
}

pub(super) fn compare_preflight_platform(
    actual: &EngineVersion,
    expected: &EngineVersion,
) -> Result<()> {
    if actual.os != expected.os || actual.arch != expected.arch {
        return Err(Error::InvalidInput {
            reason: "the engine OS or architecture changed since connection",
            issue: crate::InputIssue::Format,
            context: crate::error::context!(
                "UpgradesClient::preflight_upgrade",
                Validate,
                Some("source")
            ),
        });
    }
    Ok(())
}

fn matches_target_os_arch(version: &EngineVersion, target: ProgramTarget) -> bool {
    let os = match version.os.as_str() {
        "darwin" => "macos",
        other => other,
    };
    let variant = match target.variant() {
        BuildVariant::Standard => "standard",
        BuildVariant::Legacy => "legacy",
    };
    target.id() == format!("{os}-{}-{variant}", version.arch)
}
