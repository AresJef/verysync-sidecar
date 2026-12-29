//! Explicit invitation records, per-peer ignores and folder associations.
use super::{workflow_write_result, Client};
use crate::invitations::{folder_peer_index, folder_peer_password, FolderPeer};
use crate::{
    DeviceId, Error, FolderId, FolderIntroductionChange, FolderIntroductionReadStage,
    FolderIntroductionReport, FolderPeerChange, FolderPeerEncryptionUpdate, FolderPeerUpdate,
    FolderPeerWorkflowReport, IgnoredFolder, IgnoredFolderUpdate, IntroductionSource,
    OperationOptions, OperationPhase, PendingDeviceInfo, PendingDismissal, PendingFolderOffers,
    Result,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use tokio::time::Instant;

impl Client {
    async fn read_folder_introduction(
        &self,
        folder: &FolderId,
        introducer: &DeviceId,
        peer: &DeviceId,
    ) -> Result<(crate::TargetPath, FolderIntroductionReport)> {
        let devices = self.devices().list().await?;
        let unique = |id: &DeviceId| {
            let mut matches = devices.iter().filter(|device| device.device_id == *id);
            let found = matches.next();
            if matches.next().is_some() {
                return Err(Error::InvalidResponse {
                    operation: "locate unique introduction identity",
                    response: None,
                    source: None,
                    issue: crate::ResponseIssue::Decode,
                    context: crate::error::context!("FoldersClient::observe_introduction", Receive),
                });
            }
            found
                .map(|entry| entry.advanced_configuration())
                .transpose()
        };
        let introducer_settings = unique(introducer)?.ok_or_else(|| Error::DeviceNotFound {
            id: introducer.clone(),
            context: crate::error::context!("FoldersClient::observe_introduction", Preflight),
        })?;
        let third = unique(peer)?;
        let config = self.folders().get(folder).await?;
        let members = folder_peers(&config)?;
        let associated = match folder_peer_index(&members, peer) {
            Ok(_) => true,
            Err(Error::FolderPeerNotAssociated { .. }) => false,
            Err(error) => return Err(error),
        };
        let source = third
            .as_ref()
            .and_then(|device| device.introduced_by.as_ref());
        Ok((
            config.path,
            FolderIntroductionReport {
                introducer_trusted: introducer_settings.introducer,
                keep_withdrawn_introductions: introducer_settings.skip_introduction_removals,
                device_registered: third.is_some(),
                device_origin_matches: source.map(
                    |value| matches!(value, IntroductionSource::Device(id) if id == introducer),
                ),
                folder_associated: associated,
                introducer_connected: None,
                peer_connected: None,
            },
        ))
    }

    async fn check_folder_peer_generation(&self, expected: &str) -> Result<()> {
        if self.system_status().await?.start_time.as_deref() != Some(expected) {
            return Err(Error::StateChanged {
                kind: crate::ChangeKind::Configuration,
                context: crate::error::context!("FoldersClient::observe_introduction", Observe),
            });
        }
        Ok(())
    }

    async fn require_folder_offer(
        &self,
        folder: &FolderId,
        device: &DeviceId,
    ) -> Result<BTreeMap<FolderId, PendingFolderOffers>> {
        let records = self.folders().pending_folders(Some(device)).await?;
        if !has_offer(&records, folder, device) {
            return Err(Error::PendingOfferNotFound {
                context: crate::error::context!("FoldersClient::observe_introduction", Preflight),
            });
        }
        Ok(records)
    }
    async fn write_ignored_folders(
        &self,
        folder: &FolderId,
        device: &DeviceId,
        ignored: &[IgnoredFolder],
    ) -> Result<IgnoredFolderUpdate> {
        let url = self.device_url(device)?;
        for entry in ignored {
            entry.validate_for_write()?;
        }
        let body = json!({"ignoredFolders":ignored});
        self.connection
            .request_bytes(
                "change ignored folder",
                reqwest::Method::PATCH,
                url,
                Some(&body),
                true,
            )
            .await?;
        let readback = self
            .folders()
            .ignored_folders(device)
            .await
            .map_err(|e| uncertain("read back ignored folders", e))?;
        let pending = self
            .folders()
            .pending_folders(Some(device))
            .await
            .map_err(|e| uncertain("read back ignored folder offers", e))?;
        Ok(IgnoredFolderUpdate {
            is_ignored: readback.iter().any(|v| v.id == *folder),
            pending_offer_absent: !has_offer(&pending, folder, device),
        })
    }
    async fn change_folder_peer(
        &self,
        folder: &FolderId,
        device: &DeviceId,
        present: bool,
    ) -> Result<FolderPeerUpdate> {
        self.require_remote_device(device)?;
        let _guard = self.connection.mutation_lock.lock().await;
        self.system_status().await?;
        self.devices().get(device).await?;
        let previous = self.folders().get(folder).await?;
        let mut peers = folder_peers(&previous)?;
        if present {
            if !peers.iter().any(|v| v.device_id == *device) {
                peers.push(FolderPeer {
                    device_id: device.clone(),
                    extra: BTreeMap::new(),
                });
            }
        } else {
            peers.retain(|v| v.device_id != *device);
        }
        self.write_folder_peers(folder, &peers, "change folder peer association")
            .await?;
        let configuration = self
            .folders()
            .get(folder)
            .await
            .map_err(|e| uncertain("read back folder peer association", e))?;
        let observed = folder_peers(&configuration)
            .map_err(|e| uncertain("decode changed folder peer association", e))?;
        Ok(FolderPeerUpdate {
            association_present: observed.iter().any(|v| v.device_id == *device),
            configuration,
        })
    }

    async fn write_folder_peers(
        &self,
        folder: &FolderId,
        peers: &[FolderPeer],
        operation: &'static str,
    ) -> Result<()> {
        crate::folders::validate_peers(peers)?;
        let url = self.connection.folder_url(folder)?;
        self.connection
            .request_bytes(
                operation,
                reqwest::Method::PATCH,
                url,
                Some(&json!({"devices":peers})),
                true,
            )
            .await
            .map(|_| ())
    }
}
impl crate::folders::FoldersClient<'_> {
    /// Read the current introduction of an exact third device to one folder.
    /// Compare this with a prior observation to distinguish addition, retention
    /// and withdrawal. Current connections are separate from configuration.
    /// This never changes a trust flag, redials a peer or sends files.
    ///
    /// If snapshots differ, the error names the changed facts without exposing
    /// device IDs or the folder path. A failed read keeps its original error.
    /// A change found in the snapshots ends the check before the final identity
    /// read. The SDK makes no modification and performs no automatic reread.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the introducer and peer are identical. Read failures propagate
    /// directly. Match `Err(Error::StateChanged { kind: ChangeKind::Introduction { .. }, .. })`
    /// for changes to the snapshots or engine generation. Read the current state again before
    /// relying on it.
    pub async fn observe_introduction(
        self,
        folder: &FolderId,
        introducer: &DeviceId,
        peer: &DeviceId,
        options: OperationOptions,
    ) -> Result<FolderIntroductionReport> {
        crate::error::at_entry!("FoldersClient::observe_introduction", async move {
            use FolderIntroductionChange as Change;

            use FolderIntroductionReadStage as Stage;

            const READ: &str = "verify the selected folder introduction";
            let changed = |stage, changes| Error::StateChanged {
                kind: crate::ChangeKind::Introduction { stage, changes },
                context: crate::error::context!("FoldersClient::observe_introduction", Observe),
            };
            self.0.require_remote_device(introducer)?;
            self.0.require_remote_device(peer)?;
            if introducer == peer {
                return Err(Error::InvalidInput {
                    reason: "select distinct introducer and introduced device identities",
                    issue: crate::InputIssue::Format,
                    context: crate::error::context!(
                        "FoldersClient::observe_introduction",
                        Validate,
                        Some("peer")
                    ),
                });
            }
            let context = options.start()?;
            let result = context
                .wait(context.deadline, READ, async {
                    context.phase(OperationPhase::Checking);
                    self.0.observe_control_identity().await?;
                    let generation = self.0.system_status().await?.into_generation().ok_or(
                        Error::InvalidResponse {
                            issue: crate::ResponseIssue::MissingGeneration,
                            response: None,
                            source: None,
                            operation: "read engine generation",
                            context: crate::error::context!(
                                "FoldersClient::observe_introduction",
                                Receive
                            ),
                        },
                    )?;
                    let (before_path, mut report) = self
                        .0
                        .read_folder_introduction(folder, introducer, peer)
                        .await?;
                    context.phase(OperationPhase::Verifying);
                    let connections = self.0.network().connections().await?;
                    let (after_path, current) = self
                        .0
                        .read_folder_introduction(folder, introducer, peer)
                        .await?;
                    let changes: Vec<_> = [
                        (before_path != after_path, Change::FolderPath),
                        (
                            report.introducer_trusted != current.introducer_trusted,
                            Change::IntroducerTrust,
                        ),
                        (
                            report.keep_withdrawn_introductions
                                != current.keep_withdrawn_introductions,
                            Change::WithdrawalPolicy,
                        ),
                        (
                            report.device_registered != current.device_registered,
                            Change::PeerRegistration,
                        ),
                        (
                            report.device_origin_matches != current.device_origin_matches,
                            Change::PeerOrigin,
                        ),
                        (
                            report.folder_associated != current.folder_associated,
                            Change::FolderAssociation,
                        ),
                    ]
                    .into_iter()
                    .filter_map(|(changed, category)| changed.then_some(category))
                    .collect();
                    if !changes.is_empty() {
                        return Err(changed(Stage::CompareSnapshots, changes));
                    }
                    if self.0.system_status().await?.start_time.as_deref()
                        != Some(generation.as_str())
                    {
                        return Err(changed(
                            Stage::FinalIdentity,
                            vec![Change::EngineGeneration],
                        ));
                    }
                    report.introducer_connected = connections
                        .connections
                        .get(introducer)
                        .map(|state| state.connected);
                    report.peer_connected = connections
                        .connections
                        .get(peer)
                        .map(|state| state.connected);
                    Ok(report)
                })
                .await;
            context.phase(OperationPhase::Finished);
            result
        })
        .await
    }

    /// Change one existing folder's association with the exact selected peer.
    /// Read back that peer independently from the preserved associations.
    /// If the scoped state already matches, return without a PATCH.
    /// This reports configuration and leaves connection and data effects to
    /// the native engine. Coordinate other management writers.
    ///
    /// # Errors
    ///
    /// A local peer ID returns `LocalDeviceProtected` before the workflow starts.
    /// Invalid deadline setup returns `InvalidInput`. Inspect `Ok(report)` for the
    /// original result and subsequent evidence.
    /// Distinguish preflight failures and explicit refusals from a reported
    /// [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown) after dispatch.
    pub async fn change_peer_and_verify(
        self,
        folder: &FolderId,
        device: &DeviceId,
        change: FolderPeerChange<'_>,
        options: OperationOptions,
    ) -> Result<FolderPeerWorkflowReport> {
        crate::error::at_entry!("FoldersClient::change_peer_and_verify", async move {
            crate::folders::validate_write_id(
                folder,
                crate::error::context!(
                    "FoldersClient::change_peer_and_verify",
                    Validate,
                    Some("folder")
                ),
            )?;
            const CHANGE: &str = "change the selected folder's peer association";
            const VERIFY: &str = "verify the selected folder's peer association";
            self.0.require_remote_device(device)?;
            let url = self.0.connection.folder_url(folder)?;
            let context = options.start()?;
            let mut write = Default::default();
            let mut guard = None;
            let mut admission = None;
            let mut already = None;
            let result = context
                .dispatch_write(self.0, &mut guard, CHANGE, async {
                    let start = self.0.system_status().await?.into_generation().ok_or(
                        Error::InvalidResponse {
                            issue: crate::ResponseIssue::MissingGeneration,
                            response: None,
                            source: None,
                            operation: "read engine generation",
                            context: crate::error::context!(
                                "FoldersClient::change_peer_and_verify",
                                Receive
                            ),
                        },
                    )?;
                    self.0.devices().get(device).await?;
                    let current = self.get(folder).await?;
                    let mut peers = folder_peers(&current)?;
                    let before = peers.clone();
                    let facts = folder_peer_facts(&before, &peers, device, change)?;
                    self.0.check_folder_peer_generation(&start).await?;
                    if facts.2 {
                        already = Some(facts);
                        return Ok(None);
                    }
                    match change {
                        FolderPeerChange::Share => peers.push(FolderPeer {
                            device_id: device.clone(),
                            extra: BTreeMap::new(),
                        }),
                        FolderPeerChange::Unshare => peers.retain(|peer| peer.device_id != *device),
                        FolderPeerChange::EncryptionPassword(password) => {
                            password.apply(&mut peers, device)?;
                        }
                    }
                    if Instant::now() >= context.dispatch_deadline() {
                        return Err(Error::Timeout {
                            operation: CHANGE,
                            source: None,
                            context: crate::error::context!(
                                "FoldersClient::change_peer_and_verify",
                                Receive
                            ),
                        });
                    }
                    admission = Some((start, current.path, before));
                    crate::folders::validate_peers(&peers)?;
                    let body = json!({"devices":peers});
                    let request = self.0.connection.authorized_request(
                        reqwest::Method::PATCH,
                        url,
                        Some(&body),
                    );
                    let reply = self
                        .0
                        .connection
                        .send_workflow_write(CHANGE, request, &context, &mut write, Some(&body))
                        .await?;
                    Ok(Some(crate::ResponseReceipt::new(reply.status, reply.body)))
                })
                .await;
            let original = workflow_write_result(CHANGE, write, result);
            let refused = write.response_complete
                && matches!(
                    original,
                    Err(Error::Authentication { .. } | Error::AccessDenied { .. })
                );
            let mut report = FolderPeerWorkflowReport {
                write,
                original,
                association_present: already.map(|facts| facts.0),
                password_is_set: already.and_then(|facts| facts.1),
                requested_state_matches: already.map(|facts| facts.2),
                other_peers_preserved: already.map(|_| true),
                observation_error: None,
            };
            if let Some((start, path, before)) = admission.filter(|_| write.dispatched && !refused)
            {
                let observed = context
                    .verify_write(VERIFY, async {
                        self.0.check_folder_peer_generation(&start).await?;
                        let current = self.get(folder).await?;
                        if current.path != path {
                            return Err(Error::StateChanged {
                                kind: crate::ChangeKind::Configuration,
                                context: crate::error::context!(
                                    "FoldersClient::change_peer_and_verify",
                                    Observe
                                ),
                            });
                        }
                        let peers = folder_peers(&current)?;
                        let facts = folder_peer_facts(&before, &peers, device, change)?;
                        let preserved = other_associations(&peers, device)?
                            == other_associations(&before, device)?;
                        self.0.check_folder_peer_generation(&start).await?;
                        Ok((facts, preserved))
                    })
                    .await;
                match observed {
                    Ok(((associated, password, matched), preserved)) => {
                        report.association_present = Some(associated);
                        report.password_is_set = password;
                        report.requested_state_matches = Some(matched);
                        report.other_peers_preserved = Some(preserved);
                    }
                    Err(source) => report.observation_error = Some(source),
                }
            }
            drop(guard);
            context.phase(OperationPhase::Finished);
            Ok(report)
        })
        .await
    }

    /// Read actual offered folder IDs, optionally restricted to one offering peer.
    /// The returned remote folder ID is not assumed to equal a key's local ID.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn pending_folders(
        self,
        device: Option<&DeviceId>,
    ) -> Result<BTreeMap<FolderId, PendingFolderOffers>> {
        crate::error::at_entry!("FoldersClient::pending_folders", async move {
            let query = device
                .map(|id| vec![("device", id.as_str())])
                .unwrap_or_default();
            self.0
                .connection
                .get_json_with_query(
                    "read pending folder offers",
                    "rest/cluster/pending/folders",
                    &query,
                )
                .await
        })
        .await
    }

    /// Dismiss only one exact folder/peer offer, without ignoring future offers.
    /// No all-peers default is inferred and no local path or registration is changed.
    ///
    /// # Errors
    ///
    /// Preflight failures and explicit access refusals can return directly. If dispatch leaves the
    /// outcome uncertain, keep [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown)
    /// and check the affected state before retrying.
    pub async fn dismiss_offer(
        self,
        folder: &FolderId,
        device: &DeviceId,
    ) -> Result<PendingDismissal> {
        crate::error::at_entry!("FoldersClient::dismiss_offer", async move {
            crate::folders::validate_write_id(
                folder,
                crate::error::context!("FoldersClient::dismiss_offer", Validate, Some("folder")),
            )?;
            self.0.require_remote_device(device)?;
            let _guard = self.0.connection.mutation_lock.lock().await;
            self.0.system_status().await?;
            self.0.require_folder_offer(folder, device).await?;
            let url = self.0.connection.management_url(
                "rest/cluster/pending/folders",
                &[("folder", folder.as_str()), ("device", device.as_str())],
            )?;
            self.0
                .connection
                .request_bytes(
                    "dismiss pending folder offer",
                    reqwest::Method::DELETE,
                    url,
                    None,
                    true,
                )
                .await?;
            let records = self
                .pending_folders(Some(device))
                .await
                .map_err(|e| uncertain("read back dismissed folder offer", e))?;
            Ok(PendingDismissal {
                record_absent: !has_offer(&records, folder, device),
            })
        })
        .await
    }

    /// Read one peer's actual persistent ignored-folder configuration.
    ///
    /// # Errors
    ///
    /// Returns request errors directly, including `Transport` and `Timeout`, or `InvalidResponse`
    /// if the reply cannot be decoded.
    pub async fn ignored_folders(self, device: &DeviceId) -> Result<Vec<IgnoredFolder>> {
        crate::error::at_entry!("FoldersClient::ignored_folders", async move {
            #[derive(Deserialize)]
            struct Index {
                devices: Vec<Peer>,
            }
            #[derive(Deserialize)]
            struct Peer {
                #[serde(rename = "deviceID")]
                id: DeviceId,
                #[serde(rename = "ignoredFolders")]
                folders: Vec<IgnoredFolder>,
            }
            let index: Index = self
                .0
                .connection
                .get_json("read ignored folders", "rest/config")
                .await?;
            index
                .devices
                .into_iter()
                .find(|v| v.id == *device)
                .map(|v| v.folders)
                .ok_or_else(|| Error::DeviceNotFound {
                    id: device.clone(),
                    context: crate::error::context!("FoldersClient::ignored_folders", Preflight),
                })
        })
        .await
    }

    /// Persistently ignore this peer's currently observed folder offer.
    /// Its actual label/time are retained; unrelated ignored entries are preserved.
    /// Configuration and pending readback are separate observations, not a transfer receipt.
    ///
    /// # Errors
    ///
    /// Preflight failures and explicit access refusals can return directly. If dispatch leaves the
    /// outcome uncertain, keep [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown)
    /// and check the affected state before retrying.
    pub async fn ignore_offer(
        self,
        folder: &FolderId,
        device: &DeviceId,
    ) -> Result<IgnoredFolderUpdate> {
        crate::error::at_entry!("FoldersClient::ignore_offer", async move {
            crate::folders::validate_write_id(
                folder,
                crate::error::context!("FoldersClient::ignore_offer", Validate, Some("folder")),
            )?;
            self.0.require_remote_device(device)?;
            let _guard = self.0.connection.mutation_lock.lock().await;
            self.0.system_status().await?;
            let records = self.0.require_folder_offer(folder, device).await?;
            let offer = &records[folder].offered_by[device];
            let mut ignored = self.ignored_folders(device).await?;
            if !ignored.iter().any(|v| v.id == *folder) {
                ignored.push(IgnoredFolder {
                    id: folder.clone(),
                    label: offer.label.clone(),
                    time: offer.time.clone(),
                    extra: BTreeMap::new(),
                });
            }
            self.0.write_ignored_folders(folder, device, &ignored).await
        })
        .await
    }

    /// Remove this exact peer's persistent folder ignore, preserving other entries.
    /// A subsequent remote announcement is required before an offer can reappear.
    ///
    /// # Errors
    ///
    /// Returns `FolderNotIgnored` if the entry is absent from the ignore list.
    /// Preflight failures and explicit access refusals can return directly. If dispatch leaves the
    /// outcome uncertain, keep [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown)
    /// and check the affected state before retrying.
    pub async fn unignore(
        self,
        folder: &FolderId,
        device: &DeviceId,
    ) -> Result<IgnoredFolderUpdate> {
        crate::error::at_entry!("FoldersClient::unignore", async move {
            crate::folders::validate_write_id(
                folder,
                crate::error::context!("FoldersClient::unignore", Validate, Some("folder")),
            )?;
            self.0.require_remote_device(device)?;
            let _guard = self.0.connection.mutation_lock.lock().await;
            self.0.system_status().await?;
            let mut ignored = self.ignored_folders(device).await?;
            if !ignored.iter().any(|v| v.id == *folder) {
                return Err(Error::FolderNotIgnored {
                    context: crate::error::context!("FoldersClient::unignore", Preflight),
                });
            }
            ignored.retain(|v| v.id != *folder);
            self.0.write_ignored_folders(folder, device, &ignored).await
        })
        .await
    }

    /// Associate an existing local folder with an existing remote device.
    ///
    /// This adds no sharing key or implicit trust, changes no role, and preserves
    /// existing per-peer fields. Join a caller-chosen validated key separately;
    /// a remote offer's ID alone is not authority to grant access to a group.
    ///
    /// # Errors
    ///
    /// Preflight failures and explicit access refusals can return directly. If dispatch leaves the
    /// outcome uncertain, keep [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown)
    /// and check the affected state before retrying.
    pub async fn share_with(
        self,
        folder: &FolderId,
        device: &DeviceId,
    ) -> Result<FolderPeerUpdate> {
        crate::error::at_entry!("FoldersClient::share_with", async move {
            crate::folders::validate_write_id(
                folder,
                crate::error::context!("FoldersClient::share_with", Validate, Some("folder")),
            )?;
            self.0.change_folder_peer(folder, device, true).await
        })
        .await
    }

    /// Remove only this folder-to-peer association. Keep both registrations/files.
    /// Actual disconnect or transfer cessation requires independent observation.
    ///
    /// # Errors
    ///
    /// Returns `FolderPeerNotAssociated` if the peer is absent from the share.
    /// Preflight failures and explicit access refusals can return directly. If dispatch leaves the
    /// outcome uncertain, keep [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown)
    /// and check the affected state before retrying.
    pub async fn unshare_from(
        self,
        folder: &FolderId,
        device: &DeviceId,
    ) -> Result<FolderPeerUpdate> {
        crate::error::at_entry!("FoldersClient::unshare_from", async move {
            crate::folders::validate_write_id(
                folder,
                crate::error::context!("FoldersClient::unshare_from", Validate, Some("folder")),
            )?;
            self.0.change_folder_peer(folder, device, false).await
        })
        .await
    }

    /// Read whether this exact folder association has an encryption password.
    ///
    /// An omitted native field remains absent. The password is used only to
    /// compute its presence and is never included in the returned value.
    ///
    /// # Errors
    ///
    /// Returns `FolderPeerNotAssociated` when the selected peer is absent from the share, or a
    /// request error if the configuration exchange fails.
    pub async fn peer_encryption_password_is_set(
        self,
        folder: &FolderId,
        device: &DeviceId,
    ) -> Result<Option<bool>> {
        crate::error::at_entry!(
            "FoldersClient::peer_encryption_password_is_set",
            async move {
                self.0.require_remote_device(device)?;
                self.0.system_status().await?;
                let peers = folder_peers(&self.get(folder).await?)?;
                let peer = &peers[folder_peer_index(&peers, device)?];
                Ok(folder_peer_password(peer)?.map(|value| !value.is_empty()))
            }
        )
        .await
    }

    /// Set or clear the native encryption password for one existing folder association.
    ///
    /// Choose a validated password or explicitly clear it by sending the
    /// native empty value. The same association may be shared with other peers
    /// using different passwords. This call preserves all other peer fields,
    /// including unknown native fields, and submits one configuration PATCH.
    ///
    /// Clones of this client serialize edits. Independent configuration
    /// writers must coordinate with the caller. Keep the peer and directory
    /// paused while establishing an encrypted configuration. The receipt
    /// reports the native readback. Successful transfer and recovery require
    /// independent verification. After an uncertain outcome, read current
    /// configuration before considering another write.
    ///
    /// # Errors
    ///
    /// Returns `FolderPeerNotAssociated` if the peer is absent from the share.
    /// Preflight failures and explicit access refusals can return directly. If dispatch leaves the
    /// outcome uncertain, keep [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown)
    /// and check the affected state before retrying.
    pub async fn set_peer_encryption_password(
        self,
        folder: &FolderId,
        device: &DeviceId,
        password: &crate::FolderPeerEncryption,
    ) -> Result<FolderPeerEncryptionUpdate> {
        crate::error::at_entry!("FoldersClient::set_peer_encryption_password", async move {
            crate::folders::validate_write_id(
                folder,
                crate::error::context!(
                    "FoldersClient::set_peer_encryption_password",
                    Validate,
                    Some("folder")
                ),
            )?;
            self.0.require_remote_device(device)?;
            let _guard = self.0.connection.mutation_lock.lock().await;
            self.0.system_status().await?;
            self.0.devices().get(device).await?;
            let before = folder_peers(&self.get(folder).await?)?;
            let mut peers = before.clone();
            password.apply(&mut peers, device)?;
            self.0
                .write_folder_peers(folder, &peers, "set folder peer encryption password")
                .await?;

            let observed = async {
                let peers = folder_peers(&self.get(folder).await?)?;
                let actual = folder_peer_password(&peers[folder_peer_index(&peers, device)?])?;
                Ok(FolderPeerEncryptionUpdate {
                    password_is_set: actual.map(|value| !value.is_empty()),
                    requested_password_matches: password.matches(&before, &peers, device)?,
                })
            };
            observed
                .await
                .map_err(|error| uncertain("read back folder peer encryption password", error))
        })
        .await
    }
}

impl crate::devices::DevicesClient<'_> {
    /// Read pending device records. An empty object is distinct from an API error.
    /// Nonempty VerySync records and their dismissal need separate native evidence.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn pending_devices(self) -> Result<BTreeMap<DeviceId, PendingDeviceInfo>> {
        crate::error::at_entry!("DevicesClient::pending_devices", async move {
            self.0
                .connection
                .get_json("read pending devices", "rest/cluster/pending/devices")
                .await
        })
        .await
    }

    /// Dismiss one existing device record. This does not persist an ignore rule.
    /// No mutation is retried; a new remote attempt may create another record.
    ///
    /// # Errors
    ///
    /// Returns `PendingOfferNotFound` if the offer is no longer pending.
    /// Preflight failures and explicit access refusals can return directly. If dispatch leaves the
    /// outcome uncertain, keep [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown)
    /// and check the affected state before retrying.
    pub async fn dismiss_pending(self, device: &DeviceId) -> Result<PendingDismissal> {
        crate::error::at_entry!("DevicesClient::dismiss_pending", async move {
            self.0.require_remote_device(device)?;
            let _guard = self.0.connection.mutation_lock.lock().await;
            self.0.system_status().await?;
            if !self.pending_devices().await?.contains_key(device) {
                return Err(Error::PendingOfferNotFound {
                    context: crate::error::context!("DevicesClient::dismiss_pending", Preflight),
                });
            }
            let url = self.0.connection.management_url(
                "rest/cluster/pending/devices",
                &[("device", device.as_str())],
            )?;
            self.0
                .connection
                .request_bytes(
                    "dismiss pending device",
                    reqwest::Method::DELETE,
                    url,
                    None,
                    true,
                )
                .await?;
            let records = self
                .pending_devices()
                .await
                .map_err(|e| uncertain("read back dismissed device", e))?;
            Ok(PendingDismissal {
                record_absent: !records.contains_key(device),
            })
        })
        .await
    }
}

fn has_offer(
    records: &BTreeMap<FolderId, PendingFolderOffers>,
    folder: &FolderId,
    device: &DeviceId,
) -> bool {
    records
        .get(folder)
        .is_some_and(|v| v.offered_by.contains_key(device))
}
fn folder_peers(folder: &crate::FolderConfig) -> Result<Vec<FolderPeer>> {
    let value = folder.extra.get("devices").cloned().unwrap_or(Value::Null);
    let peers: Vec<FolderPeer> =
        serde_json::from_value(value).map_err(|source| Error::InvalidResponse {
            operation: "decode configured folder peers",
            response: None,
            issue: crate::ResponseIssue::Decode,
            source: Some(crate::OpaqueError::new(
                source,
                crate::ErrorCategory::Transport,
            )),
            context: crate::ErrorContext::request("read folder peers", crate::ErrorStage::Receive),
        })?;
    crate::folders::validate_peers(&peers).map_err(|source| Error::InvalidResponse {
        operation: "validate configured folder peers",
        response: None,
        issue: crate::ResponseIssue::Decode,
        source: Some(crate::OpaqueError::new(
            source,
            crate::ErrorCategory::Transport,
        )),
        context: crate::ErrorContext::request("read folder peers", crate::ErrorStage::Receive),
    })?;
    Ok(peers)
}

fn folder_peer_facts(
    before: &[FolderPeer],
    peers: &[FolderPeer],
    device: &DeviceId,
    change: FolderPeerChange<'_>,
) -> Result<(bool, Option<bool>, bool)> {
    let peer = match folder_peer_index(peers, device) {
        Ok(index) => Some(&peers[index]),
        Err(Error::FolderPeerNotAssociated { .. }) => None,
        Err(error) => return Err(error),
    };
    let password = peer.map(folder_peer_password).transpose()?.flatten();
    let matches = match change {
        FolderPeerChange::Share => peer.is_some(),
        FolderPeerChange::Unshare => peer.is_none(),
        FolderPeerChange::EncryptionPassword(value) => value.matches(before, peers, device)?,
    };
    Ok((
        peer.is_some(),
        password.map(|value| !value.is_empty()),
        matches,
    ))
}

fn other_associations(
    peers: &[FolderPeer],
    selected: &DeviceId,
) -> Result<BTreeMap<DeviceId, FolderPeer>> {
    let mut others = BTreeMap::new();
    for peer in peers.iter().filter(|peer| peer.device_id != *selected) {
        if others
            .insert(peer.device_id.clone(), peer.clone())
            .is_some()
        {
            return Err(Error::InvalidResponse {
                operation: "verify unique folder peer associations",
                response: None,
                issue: crate::ResponseIssue::Decode,
                source: None,
                context: crate::ErrorContext::request(
                    "read folder peers",
                    crate::ErrorStage::Receive,
                ),
            });
        }
    }
    Ok(others)
}
fn uncertain(operation: &'static str, source: Error) -> Error {
    Error::MutationOutcomeUnknown {
        operation,
        source: Box::new(source),
        context: crate::ErrorContext::request(operation, crate::ErrorStage::Dispatch),
    }
}

#[tokio::test]
async fn native_peer_snapshot_errors_keep_the_password_operation() -> Result<()> {
    let device = DeviceId::parse(&["BBBBBBB"; 8].join("-"))?;
    let mut folder = crate::FolderConfig {
        id: FolderId::parse("folder")?,
        path: crate::TargetPath::remote(crate::PathStyle::Unix, "/data")?,
        label: String::new(),
        paused: false,
        extra: BTreeMap::new(),
    };
    let peer = json!({"deviceID": device.as_str()});
    let check = |folder: &crate::FolderConfig, entry: &str| {
        let error = folder_peers(folder)
            .err()
            .expect("malformed native snapshot");
        assert!(matches!(
            error,
            Error::InvalidResponse {
                issue: crate::ResponseIssue::Decode,
                ..
            }
        ));
        assert_eq!(error.location().entry(), entry);
        assert_eq!(error.location().parameter(), None);
    };
    for devices in [
        json!([peer, peer]),
        json!([{"deviceID": device.as_str(), "encryptionPassword": false}]),
        Value::Null,
    ] {
        folder.extra.insert("devices".into(), devices);
        crate::error::at_entry!("FoldersClient::set_peer_encryption_password", async {
            check(&folder, "FoldersClient::set_peer_encryption_password");
        })
        .await;
        crate::error::at_entry!("FoldersClient::change_peer_and_verify", async {
            check(&folder, "FoldersClient::change_peer_and_verify");
        })
        .await;
    }
    Ok(())
}
