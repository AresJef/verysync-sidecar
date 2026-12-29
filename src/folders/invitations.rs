//! Pending offers and explicit folder-to-peer association readbacks.
use crate::{DeviceId, FolderConfig, FolderId};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fmt};

/// A pending-device record. Nonempty VerySync native records require validation.
/// Unknown fields are retained; timestamps remain upstream strings.
#[derive(Clone, Deserialize)]
pub struct PendingDeviceInfo {
    /// Upstream observation timestamp, without local timezone conversion.
    pub time: String,
    /// Name supplied by the remote peer.
    pub name: String,
    /// Remote-reported address; not a reachability verdict.
    pub address: String,
    /// Unmodeled response fields; omitted from Debug.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}
impl fmt::Debug for PendingDeviceInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingDeviceInfo")
            .field("extra_field_count", &self.extra.len())
            .finish_non_exhaustive()
    }
}

/// One actual remote folder offer, independent of local registration or access.
#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingFolderOffer {
    /// Exact upstream observation timestamp.
    pub time: String,
    /// Remote-supplied display label.
    pub label: String,
    /// Upstream-reported receive-encrypted condition; not inferred key permission.
    pub receive_encrypted: bool,
    /// Upstream-reported remote-encrypted condition.
    pub remote_encrypted: bool,
    /// Unmodeled response fields, hidden from ordinary formatting.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}
impl fmt::Debug for PendingFolderOffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingFolderOffer")
            .field("receive_encrypted", &self.receive_encrypted)
            .field("remote_encrypted", &self.remote_encrypted)
            .field("extra_field_count", &self.extra.len())
            .finish_non_exhaustive()
    }
}

/// The remote identities currently offering one exact folder ID.
#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingFolderOffers {
    /// Actual offering peers, keyed by their parsed identity.
    pub offered_by: BTreeMap<DeviceId, PendingFolderOffer>,
    /// Unmodeled fields for this pending folder, hidden from Debug.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}
impl fmt::Debug for PendingFolderOffers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingFolderOffers")
            .field("offering_peer_count", &self.offered_by.len())
            .field("extra_field_count", &self.extra.len())
            .finish_non_exhaustive()
    }
}

/// A persistent per-device ignored-folder entry from actual configuration.
#[derive(Clone, Deserialize, Serialize)]
pub struct IgnoredFolder {
    /// Exact remote offered folder ID.
    pub id: FolderId,
    /// Label retained when the offer was ignored.
    pub label: String,
    /// Upstream timestamp retained verbatim.
    pub time: String,
    /// Unknown configuration fields, preserved during changes and hidden in Debug.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}
impl fmt::Debug for IgnoredFolder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IgnoredFolder")
            .field("extra_field_count", &self.extra.len())
            .finish_non_exhaustive()
    }
}

/// Readback after dismissing one pending record, without registering or ignoring.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PendingDismissal {
    /// Whether the exact record is absent at readback; a new offer can race it.
    pub record_absent: bool,
}

/// One persistent ignored-device configuration record, independent of live state.
#[derive(Clone, Deserialize, Serialize)]
pub struct IgnoredDevice {
    /// Exact remote identity.
    #[serde(rename = "deviceID")]
    pub device_id: DeviceId,
    /// Optional upstream observation timestamp; absent is not an invented time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time: Option<String>,
    /// Optional retained peer name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Optional retained address, not a reachability verdict.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    /// Unknown fields, preserved during changes and omitted from Debug.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}
impl fmt::Debug for IgnoredDevice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IgnoredDevice")
            .field("extra_field_count", &self.extra.len())
            .finish_non_exhaustive()
    }
}

/// Configuration readback after explicitly changing one ignored identity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeviceIgnoreUpdate {
    /// Whether that exact identity is currently in the ignored-device list.
    /// This alone does not prove a live attempt was blocked.
    pub is_ignored: bool,
}

/// Current configuration and pending state following an explicit ignore change.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IgnoredFolderUpdate {
    /// Whether the remote folder is in this peer's current ignored-folder list.
    pub is_ignored: bool,
    /// Whether this peer's exact offer is absent from the pending snapshot.
    pub pending_offer_absent: bool,
}

/// Check `association_present` after sharing or unsharing. A configured
/// association alone cannot establish a connection or prove file delivery.
#[derive(Clone, Debug)]
pub struct FolderPeerUpdate {
    /// Actual current local folder configuration.
    pub configuration: FolderConfig,
    /// Whether this exact remote peer is present in its device associations.
    pub association_present: bool,
}

/// Credential-free readback after changing one folder association's encryption password.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FolderPeerEncryptionUpdate {
    /// Whether the actual native password is nonempty, or absent if omitted.
    pub password_is_set: Option<bool>,
    /// Whether the full ordered peer list matches the requested change.
    /// Clearing requires an explicit empty string in the native readback.
    pub requested_password_matches: bool,
}

/// Explicit goal for one folder-to-device association.
#[derive(Clone, Copy)]
#[non_exhaustive]
pub enum FolderPeerChange<'a> {
    /// Associate the already configured device with the folder.
    Share,
    /// Remove this folder association while retaining both registrations.
    Unshare,
    /// Set a nonempty password, or clear the existing password with `FolderPeerEncryption::Clear`.
    EncryptionPassword(&'a FolderPeerEncryption),
}

impl std::fmt::Debug for FolderPeerChange<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Share => "Share",
            Self::Unshare => "Unshare",
            Self::EncryptionPassword(FolderPeerEncryption::Set(_)) => "SetEncryptionPassword",
            Self::EncryptionPassword(FolderPeerEncryption::Clear) => "ClearEncryptionPassword",
        })
    }
}

/// Original association reply and a credential-free readback.
#[derive(Debug)]
#[non_exhaustive]
#[must_use]
pub struct FolderPeerWorkflowReport {
    /// Dispatch and reply facts for the optional PATCH.
    pub write: crate::ManagementWriteEvidence,
    /// Initial result. An empty value means no configuration change was needed.
    pub original: crate::Result<Option<crate::ResponseReceipt>>,
    /// Whether this device remains in the selected folder, when readable.
    pub association_present: Option<bool>,
    /// Whether the current association reports a password set.
    pub password_is_set: Option<bool>,
    /// Whether the scoped goal matches current readback.
    pub requested_state_matches: Option<bool>,
    /// Whether other associations match their preflight fields.
    pub other_peers_preserved: Option<bool>,
    /// Why the authenticated result could not be read.
    pub observation_error: Option<crate::Error>,
}

impl FolderPeerWorkflowReport {
    /// Classify configuration evidence. Peer traffic requires separate proof.
    pub fn completion(&self) -> crate::OperationCompletion {
        use crate::OperationCompletion as Completion;
        match (self.requested_state_matches, self.other_peers_preserved) {
            (Some(true), Some(true)) => Completion::Completed,
            (Some(true), _) => Completion::PartiallyCompleted,
            (Some(false), _) => Completion::GoalNotMet,
            _ if !self.write.dispatched
                || (self.write.response_complete
                    && matches!(
                        self.original,
                        Err(crate::Error::Authentication { .. } | crate::Error::AccessDenied { .. })
                    )) =>
            {
                Completion::GoalNotMet
            }
            _ => Completion::Unconfirmed,
        }
    }
}

#[derive(Clone, Deserialize, PartialEq, Serialize)]
pub(crate) struct FolderPeer {
    #[serde(rename = "deviceID")]
    pub(crate) device_id: DeviceId,
    #[serde(flatten)]
    pub(crate) extra: BTreeMap<String, serde_json::Value>,
}

/// The step at which the SDK stopped checking a folder introduction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum FolderIntroductionReadStage {
    /// Validate the selection and check the engine's identity and generation.
    CheckIdentity,
    /// Read the first folder and device snapshot.
    FirstSnapshot,
    /// Read peer connections separately from configuration.
    Connections,
    /// Read the folder and device snapshot again.
    SecondSnapshot,
    /// Recheck the engine generation after matching snapshots.
    FinalIdentity,
    /// Compare the two selected snapshots.
    CompareSnapshots,
}

/// Which fact changed during the read-only check. No private values are exposed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum FolderIntroductionChange {
    /// The engine generation changed.
    EngineGeneration,
    /// The selected folder path changed.
    FolderPath,
    /// The trust setting for the selected introducer changed.
    IntroducerTrust,
    /// The policy for retaining withdrawn introductions changed.
    WithdrawalPolicy,
    /// The selected peer's registration appeared or disappeared.
    PeerRegistration,
    /// Whether the registration came from the selected introducer changed.
    PeerOrigin,
    /// The selected peer's membership in the folder changed.
    FolderAssociation,
}

/// The current status of a selected peer and folder at one receiving instance.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
#[must_use]
pub struct FolderIntroductionReport {
    /// Whether the chosen introducer is currently trusted.
    pub introducer_trusted: Option<bool>,
    /// Whether this instance is configured to retain withdrawn introductions.
    pub keep_withdrawn_introductions: Option<bool>,
    /// Whether the selected third device is currently registered.
    pub device_registered: bool,
    /// Whether the registration identifies the chosen introducer as its source.
    pub device_origin_matches: Option<bool>,
    /// Whether the selected folder currently includes the third device.
    pub folder_associated: bool,
    /// Actual connection state for the introducer, if the engine lists it.
    pub introducer_connected: Option<bool>,
    /// Actual connection state for the introduced peer, if the engine lists it.
    pub peer_connected: Option<bool>,
}

impl FolderIntroductionReport {
    /// Confirm trusted introduction and a current folder association.
    pub fn has_selected_introduction(&self) -> bool {
        self.introducer_trusted == Some(true)
            && self.device_registered
            && self.device_origin_matches == Some(true)
            && self.folder_associated
    }

    /// Check whether both the registration and association are absent now.
    /// Compare with a prior report to establish that they were removed.
    pub fn both_absent(&self) -> bool {
        !self.device_registered && !self.folder_associated
    }
}

impl IgnoredFolder {
    pub(crate) fn validate_for_write(&self) -> crate::Result<()> {
        let context =
            || crate::ErrorContext::request("validate ignored folder", crate::ErrorStage::Validate);
        super::validate_write_id(&self.id, context())?;
        if self.time.len() > 128 {
            return Err(crate::Error::LimitExceeded {
                resource: crate::LimitResource::InputBytes,
                limit: 128,
                context: context().detail(Some("time"), None),
            });
        }
        if !self.extra.is_empty()
            || self.time.chars().any(char::is_control)
            || self.label.chars().any(char::is_control)
        {
            return Err(crate::Error::invalid_input(
                "ignored folder contains unknown fields or invalid text",
                context(),
            ));
        }
        crate::admin::preferences::validate_patch(self)
            .map_err(|error| crate::core::validation_at(super::patch_size_error(error), context()))
    }
}

/// A bounded, nonempty password for one folder peer.
#[non_exhaustive]
#[derive(Clone)]
pub struct EncryptionPassword(String);
impl EncryptionPassword {
    /// Validate the password without exposing its contents in diagnostics.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the password fails the peer encryption password checks. Returns
    /// `LimitExceeded` when input exceeds its size budget.
    pub fn parse(value: &str) -> crate::Result<Self> {
        let context =
            || crate::error::context!("EncryptionPassword::parse", Validate, Some("value"));
        crate::internal::validate::patch_text(value).map_err(|failure| {
            crate::core::bounded_input(
                failure,
                crate::LimitResource::CredentialBytes,
                crate::InputIssue::Format,
                context(),
            )
        })?;
        if value.is_empty() || value.contains('\0') {
            return Err(crate::Error::InvalidInput {
                reason: "folder password must be nonempty and free of NUL",
                issue: if value.is_empty() {
                    crate::InputIssue::Missing
                } else {
                    crate::InputIssue::Format
                },
                context: context(),
            });
        }
        Ok(Self(value.to_owned()))
    }
}
impl std::fmt::Debug for EncryptionPassword {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "EncryptionPassword({})",
            crate::internal::redact::REDACTED_MARKER
        )
    }
}
/// Explicit encryption change for an existing peer.
#[non_exhaustive]
#[derive(Clone)]
pub enum FolderPeerEncryption {
    /// Set a validated password.
    Set(EncryptionPassword),
    /// Submit an explicit empty native password.
    Clear,
}
crate::internal::redact::private_debug!(FolderPeerEncryption);
impl FolderPeerEncryption {
    fn value(&self) -> &str {
        match self {
            Self::Set(value) => &value.0,
            Self::Clear => "",
        }
    }
    pub(crate) fn apply(&self, peers: &mut [FolderPeer], device: &DeviceId) -> crate::Result<()> {
        let index = folder_peer_index(peers, device)?;
        peers[index]
            .extra
            .insert("encryptionPassword".into(), self.value().into());
        Ok(())
    }
    pub(crate) fn matches(
        &self,
        before: &[FolderPeer],
        observed: &[FolderPeer],
        device: &DeviceId,
    ) -> crate::Result<bool> {
        let mut expected = before.to_vec();
        self.apply(&mut expected, device)?;
        let peer = &observed[folder_peer_index(observed, device)?];
        Ok(folder_peer_password(peer)?.is_some() && observed == expected)
    }
}

pub(crate) fn folder_peer_index(peers: &[FolderPeer], device: &DeviceId) -> crate::Result<usize> {
    let mut matches = peers
        .iter()
        .enumerate()
        .filter(|(_, peer)| peer.device_id == *device);
    let (index, _) = matches
        .next()
        .ok_or(crate::Error::FolderPeerNotAssociated {
            context: crate::ErrorContext::request(
                "locate folder peer",
                crate::ErrorStage::Preflight,
            ),
        })?;
    if matches.next().is_some() {
        return Err(crate::Error::InvalidResponse {
            operation: "locate unique folder peer association",
            response: None,
            issue: crate::ResponseIssue::Decode,
            source: None,
            context: crate::ErrorContext::request("read folder peers", crate::ErrorStage::Receive),
        });
    }
    Ok(index)
}
pub(crate) fn folder_peer_password(peer: &FolderPeer) -> crate::Result<Option<&str>> {
    peer.extra
        .get("encryptionPassword")
        .map(|value| {
            value.as_str().ok_or_else(|| crate::Error::InvalidResponse {
                operation: "decode folder peer encryption password",
                response: None,
                issue: crate::ResponseIssue::Decode,
                source: None,
                context: crate::ErrorContext::request(
                    "read folder peers",
                    crate::ErrorStage::Receive,
                ),
            })
        })
        .transpose()
}

#[test]
fn peer_password_requires_exact_explicit_readback() -> crate::Result<()> {
    let device = DeviceId::parse(&["AAAAAAA"; 8].join("-"))?;
    let other = DeviceId::parse(&["BBBBBBB"; 8].join("-"))?;
    let mut peers = vec![
        FolderPeer {
            device_id: other,
            extra: BTreeMap::new(),
        },
        FolderPeer {
            device_id: device.clone(),
            extra: BTreeMap::from([("keep".into(), true.into())]),
        },
    ];
    peers[0]
        .extra
        .insert("encryptionPassword".into(), "other".into());
    let first = peers[0].clone();
    let clear = FolderPeerEncryption::Clear;
    assert!(EncryptionPassword::parse("").is_err());
    assert!(EncryptionPassword::parse(&"p".repeat(1025)).is_err());
    let set = FolderPeerEncryption::Set(EncryptionPassword::parse("private")?);
    assert!(!format!("{set:?}").contains("private"));
    for (operation, opposite, password) in [(&set, &clear, "private"), (&clear, &set, "")] {
        let before = peers.clone();
        operation.apply(&mut peers, &device)?;
        assert!(peers[0] == first);
        assert_eq!(peers[1].extra["keep"], true);
        assert_eq!(peers[1].extra["encryptionPassword"], password);
        assert!(operation.matches(&before, &peers, &device)?);
        assert!(!opposite.matches(&before, &peers, &device)?);

        let mut changed = peers.clone();
        changed.swap(0, 1);
        assert!(!operation.matches(&before, &changed, &device)?);
        let mut changed = peers.clone();
        changed[1].extra.remove("keep");
        assert!(!operation.matches(&before, &changed, &device)?);
        let mut changed = peers.clone();
        changed[0]
            .extra
            .insert("encryptionPassword".into(), "changed".into());
        assert!(!operation.matches(&before, &changed, &device)?);
        assert!(!operation.matches(&before, &peers[1..], &device)?);
        let mut changed = peers.clone();
        changed[1].extra.remove("encryptionPassword");
        assert!(!operation.matches(&before, &changed, &device)?);
        changed[1]
            .extra
            .insert("encryptionPassword".into(), serde_json::Value::Null);
        assert!(operation.matches(&before, &changed, &device).is_err());
        let mut duplicate = peers.clone();
        duplicate.push(peers[1].clone());
        assert!(operation.matches(&before, &duplicate, &device).is_err());
        assert!(operation.matches(&duplicate, &peers, &device).is_err());
        assert!(operation.apply(&mut duplicate, &device).is_err());
    }
    Ok(())
}

#[test]
fn ignored_folder_extensions_are_observed_but_never_injected() -> crate::Result<()> {
    let mut folder = IgnoredFolder {
        id: FolderId::parse("folder")?,
        label: String::new(),
        time: String::new(),
        extra: BTreeMap::new(),
    };
    folder.validate_for_write()?;
    folder.extra.insert("unknown".into(), true.into());
    assert!(crate::DeviceAdvancedPatch::default()
        .ignored_folders(vec![folder])
        .validate_for_write()
        .is_err());
    Ok(())
}

#[tokio::test]
async fn password_lookup_distinguishes_absence_and_duplicate_native_records() -> crate::Result<()> {
    let device = DeviceId::parse(&["AAAAAAA"; 8].join("-"))?;
    let peer = FolderPeer {
        device_id: device.clone(),
        extra: BTreeMap::new(),
    };
    let check = |entry: &str| {
        let password = FolderPeerEncryption::Clear;
        let mut duplicate = [peer.clone(), peer.clone()];
        for error in [
            password.apply(&mut [], &device).unwrap_err(),
            password
                .matches(std::slice::from_ref(&peer), &[], &device)
                .unwrap_err(),
        ] {
            assert!(matches!(
                error,
                crate::Error::FolderPeerNotAssociated { .. }
            ));
            assert_eq!(error.location().entry(), entry);
            assert_eq!(error.location().parameter(), None);
        }
        for error in [
            password.apply(&mut duplicate, &device).unwrap_err(),
            password
                .matches(std::slice::from_ref(&peer), &duplicate, &device)
                .unwrap_err(),
        ] {
            assert!(matches!(
                error,
                crate::Error::InvalidResponse {
                    issue: crate::ResponseIssue::Decode,
                    ..
                }
            ));
            assert_eq!(error.location().entry(), entry);
            assert_eq!(error.location().parameter(), None);
        }
    };
    crate::error::at_entry!("FoldersClient::set_peer_encryption_password", async {
        check("FoldersClient::set_peer_encryption_password");
    })
    .await;
    crate::error::at_entry!("FoldersClient::change_peer_and_verify", async {
        check("FoldersClient::change_peer_and_verify");
    })
    .await;
    Ok(())
}
