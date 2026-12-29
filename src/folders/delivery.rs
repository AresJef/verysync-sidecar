//! Expected file batches and evidence recorded at each selected receiver.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    time::SystemTime,
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    CompletionSnapshot, DeviceId, Error, FolderId, OperationCompletion, ResourceFileState, Result,
};

/// A full file's expected length and SHA-256 within a delivery batch.
#[derive(Clone, Serialize)]
pub struct DeliveryFile {
    pub(crate) components: Vec<String>,
    pub(crate) bytes: u64,
    pub(crate) sha256: [u8; 32],
}

impl DeliveryFile {
    /// Record an expected portable folder-relative path and its content.
    /// Slash separates components. Dot segments, backslashes and empty
    /// components are rejected; individual targets can have stricter rules.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if a delivery component is invalid. Returns `LimitExceeded` when
    /// input exceeds its size budget.
    pub fn new(path: &crate::RelativeSubpath, bytes: u64, sha256: [u8; 32]) -> Result<Self> {
        let path = path.as_str();
        let components = path.split('/');
        let context = || crate::error::context!("DeliveryFile::new", Validate, Some("path"));
        if path.len() > 4096 {
            return Err(Error::LimitExceeded {
                resource: crate::LimitResource::PathBytes,
                limit: 4096,
                context: context(),
            });
        }
        if components.clone().take(129).count() > 128 {
            return Err(Error::LimitExceeded {
                resource: crate::LimitResource::InputItems,
                limit: 128,
                context: context(),
            });
        }
        if path.contains('\\') {
            return Err(Error::InvalidInput {
                reason: "delivery files require portable relative paths",
                issue: crate::InputIssue::Format,
                context: context(),
            });
        }
        Ok(Self {
            components: components.map(str::to_owned).collect(),
            bytes,
            sha256,
        })
    }

    /// Expected length in bytes, including zero for a real empty file.
    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Expected SHA-256 of the complete source file.
    pub fn sha256(&self) -> &[u8; 32] {
        &self.sha256
    }

    /// The exact portable relative components, in path order.
    pub fn components(&self) -> &[String] {
        &self.components
    }
}

impl fmt::Debug for DeliveryFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeliveryFile")
            .field("bytes", &self.bytes)
            .finish_non_exhaustive()
    }
}

/// One source folder, selected files and exact receiver registrations. The
/// engine can assign a different local folder ID to each join of a share.
#[derive(Clone)]
pub struct DeliveryBatch {
    pub(crate) source: DeviceId,
    pub(crate) folder: FolderId,
    pub(crate) files: Vec<DeliveryFile>,
    pub(crate) targets: BTreeMap<DeviceId, FolderId>,
    pub(crate) fingerprint: [u8; 32],
}

pub(crate) fn validate_delivery_files(
    files: &[DeliveryFile],
    context: crate::ErrorContext,
) -> Result<()> {
    if files.len() > 1024 {
        return Err(Error::LimitExceeded {
            resource: crate::LimitResource::InputItems,
            limit: 1024,
            context,
        });
    }
    let mut paths = BTreeSet::new();
    if files.is_empty() || files.iter().any(|file| !paths.insert(&file.components)) {
        return Err(Error::invalid_input(
            "delivery requires distinct, nonempty file selections",
            context,
        ));
    }
    Ok(())
}

impl DeliveryBatch {
    /// Select up to 1,024 distinct paths and 16 distinct receiving devices.
    /// Expectations must come from a trusted source. A later byte match does
    /// not establish which transport supplied those bytes or caused a write.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the delivery selection is empty or contains conflicting paths.
    /// Returns `LimitExceeded` when input exceeds its size budget.
    pub fn new(
        source: DeviceId,
        folder: FolderId,
        files: Vec<DeliveryFile>,
        recipients: impl IntoIterator<Item = (DeviceId, FolderId)>,
    ) -> Result<Self> {
        super::validate_write_id(
            &folder,
            crate::error::context!("DeliveryBatch::new", Validate, Some("folder")),
        )?;
        validate_delivery_files(
            &files,
            crate::error::context!("DeliveryBatch::new", Validate, Some("files")),
        )?;
        let at_recipients =
            || crate::error::context!("DeliveryBatch::new", Validate, Some("recipients"));
        let mut targets = BTreeMap::new();
        for (recipient, recipient_folder) in recipients {
            if targets.len() == 16 {
                return Err(Error::LimitExceeded {
                    resource: crate::LimitResource::InputItems,
                    limit: 16,
                    context: at_recipients(),
                });
            }
            super::validate_write_id(&recipient_folder, at_recipients())?;
            if recipient == source || targets.insert(recipient, recipient_folder).is_some() {
                return Err(Error::invalid_input(
                    "delivery receivers must be distinct from each other and the source",
                    at_recipients(),
                ));
            }
        }
        if targets.is_empty() {
            return Err(Error::invalid_input(
                "delivery requires at least one selected receiver",
                at_recipients(),
            ));
        }
        let bytes =
            serde_json::to_vec(&("verysync-delivery-v1", &source, &folder, &files, &targets))
                .map_err(|_| {
                    crate::Error::invalid_input(
                        "could not encode the delivery batch fingerprint",
                        crate::error::context!("DeliveryBatch::new", Validate, None),
                    )
                })?;
        Ok(Self {
            source,
            folder,
            files,
            targets,
            fingerprint: Sha256::digest(&bytes).into(),
        })
    }

    /// A content identity for this exact batch, including its selected targets.
    pub fn fingerprint(&self) -> &[u8; 32] {
        &self.fingerprint
    }

    /// The files in receipt-index order.
    pub fn files(&self) -> &[DeliveryFile] {
        &self.files
    }
}

impl fmt::Debug for DeliveryBatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeliveryBatch")
            .field("file_count", &self.files.len())
            .field("recipient_count", &self.targets.len())
            .finish_non_exhaustive()
    }
}

/// A receiving-end observation that the application chooses to trust. A
/// receipt carries no credentials or control authority. Its encoding does
/// not authenticate the person or service that produced it.
///
/// Load stored bytes with [Self::decode] so size and batch checks always run.
/// ```compile_fail,E0277
/// use verysync_sidecar::folders::DeliveryReceipt;
/// let _ = serde_json::from_slice::<DeliveryReceipt>(b"{}");
/// ```
#[derive(Clone, Serialize)]
#[must_use]
pub struct DeliveryReceipt {
    pub(crate) schema: u16,
    pub(crate) batch: [u8; 32],
    pub(crate) device: DeviceId,
    pub(crate) folder: FolderId,
    pub(crate) file: usize,
    pub(crate) started: SystemTime,
    pub(crate) finished: SystemTime,
    pub(crate) received: ResourceFileState,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireReceipt {
    schema: u16,
    batch: [u8; 32],
    device: DeviceId,
    folder: FolderId,
    file: usize,
    started: SystemTime,
    finished: SystemTime,
    received: ResourceFileState,
}

pub(crate) enum ReceiptField {
    Batch,
    File,
    Started,
    Finished,
}

impl DeliveryReceipt {
    /// Bind trusted receiving-side evidence to a selected file and recipient.
    /// The start and finish are the observation interval on a clock comparable
    /// with the caller's. An instantaneous reading can use the same time twice.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the witness does not match the selected batch entry.
    pub fn witnessed(
        batch: &DeliveryBatch,
        device: DeviceId,
        file: usize,
        started: SystemTime,
        finished: SystemTime,
        received: ResourceFileState,
    ) -> Result<Self> {
        let folder = batch
            .targets
            .get(&device)
            .ok_or_else(|| {
                crate::Error::invalid_input(
                    "the witness device is not a selected receiver",
                    crate::error::context!("DeliveryReceipt::witnessed", Validate, Some("device")),
                )
            })?
            .clone();
        let receipt = Self {
            schema: 1,
            batch: batch.fingerprint,
            device,
            folder,
            file,
            started,
            finished,
            received,
        };
        receipt.validate_for(batch, |field| match field {
            ReceiptField::File => {
                crate::error::context!("DeliveryReceipt::witnessed", Validate, Some("file"))
            }
            ReceiptField::Started => {
                crate::error::context!("DeliveryReceipt::witnessed", Validate, Some("started"))
            }
            ReceiptField::Finished => {
                crate::error::context!("DeliveryReceipt::witnessed", Validate, Some("finished"))
            }
            ReceiptField::Batch => {
                crate::error::context!("DeliveryReceipt::witnessed", Validate, Some("batch"))
            }
        })?;
        Ok(receipt)
    }

    /// Bounds of the recorded observation. Separate windows can reveal change.
    pub fn observation_interval(&self) -> (SystemTime, SystemTime) {
        (self.started, self.finished)
    }

    /// The selected receipt's complete file observation.
    pub fn received(&self) -> ResourceFileState {
        self.received
    }

    /// Store a versioned evidence record. Treat the bytes as application data.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if serialization fails or `LimitExceeded` if the receipt exceeds
    /// its byte budget.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let bytes = serde_json::to_vec(self).map_err(|_| {
            Error::invalid_input(
                "could not encode the delivery receipt",
                crate::error::context!("DeliveryReceipt::encode", Validate, None),
            )
        })?;
        Self::check_size(
            bytes.len(),
            crate::error::context!("DeliveryReceipt::encode", Validate, None),
        )?;
        Ok(bytes)
    }

    /// Read a versioned receipt and validate its batch, path index and receiver.
    /// The application still decides whether to trust its storage or producer.
    ///
    /// # Errors
    ///
    /// Returns `LimitExceeded` for oversized input or `InvalidInput` if the receipt is malformed,
    /// unsupported or internally inconsistent.
    pub fn decode(batch: &DeliveryBatch, bytes: &[u8]) -> Result<Self> {
        let at_bytes =
            || crate::error::context!("DeliveryReceipt::decode", Validate, Some("bytes"));
        Self::check_size(bytes.len(), at_bytes())?;
        let wire: WireReceipt = serde_json::from_slice(bytes).map_err(|_| {
            Error::invalid_input("the delivery receipt could not be decoded", at_bytes())
        })?;
        let receipt = Self {
            schema: wire.schema,
            batch: wire.batch,
            device: wire.device,
            folder: wire.folder,
            file: wire.file,
            started: wire.started,
            finished: wire.finished,
            received: wire.received,
        };
        receipt.validate_for(batch, |_| at_bytes())?;
        Ok(receipt)
    }

    pub(crate) fn validate_for(
        &self,
        batch: &DeliveryBatch,
        context: impl FnOnce(ReceiptField) -> crate::ErrorContext,
    ) -> Result<()> {
        let field = if self.schema != 1
            || self.batch != batch.fingerprint
            || batch.targets.get(&self.device) != Some(&self.folder)
        {
            ReceiptField::Batch
        } else if self.file >= batch.files.len() {
            ReceiptField::File
        } else if self.started < SystemTime::UNIX_EPOCH {
            ReceiptField::Started
        } else if self.finished < SystemTime::UNIX_EPOCH || self.started > self.finished {
            ReceiptField::Finished
        } else {
            return Ok(());
        };
        Err(Error::invalid_input(
            "the delivery receipt does not match this batch, receiver, file, or time interval",
            context(field),
        ))
    }
}

impl fmt::Debug for DeliveryReceipt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeliveryReceipt")
            .field("file_index", &self.file)
            .field("started", &self.started)
            .field("finished", &self.finished)
            .finish_non_exhaustive()
    }
}

/// How the receiving-side fact was supplied to this call.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum DeliveryEvidenceSource {
    /// The SDK read the exact resource through the selected receiver connection.
    RecipientRead,
    /// The caller supplied and trusts this witness.
    CallerWitness,
}

/// One qualifying receiving-end observation, retained alongside alternatives.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct DeliveryEvidence {
    /// Origin for this observation.
    pub source: DeliveryEvidenceSource,
    /// File fact, receiver identity, and time interval.
    pub receipt: DeliveryReceipt,
}

/// Current evidence for one file at the selected receiver.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum DeliveryFileOutcome {
    /// The latest qualified observation reports the exact expected bytes.
    Matched,
    /// The latest qualified observation reports absence or different content.
    Differs,
    /// Qualified, overlapping observations disagree about the same file.
    Conflicting,
    /// No qualifying receiving-side observation was available.
    Unobserved,
}

/// Giving progress or evidence for a file does not prove arrival at other peers.
#[derive(Debug)]
#[non_exhaustive]
#[must_use]
pub struct DeliveryFileReport {
    /// Position in the selected manifest.
    pub file_index: usize,
    /// Classification of the actual receiving-side evidence.
    pub outcome: DeliveryFileOutcome,
    /// All qualified observations used, including conflicts and earlier results.
    pub evidence: Vec<DeliveryEvidence>,
    /// Receiver read rejection if no safe conclusion could be drawn from that read.
    pub read_error: Option<Error>,
}

/// Evidence for one selected receiving device.
#[derive(Debug)]
#[non_exhaustive]
#[must_use]
pub struct DeliveryRecipientReport {
    /// Sender-side model progress, when available. It does not prove file bytes.
    pub source_progress: Option<CompletionSnapshot>,
    /// Independent report for every selected file.
    pub files: Vec<DeliveryFileReport>,
    /// A failure establishing or retaining the receiver's identity and scope.
    pub read_error: Option<Error>,
}

/// Read-only result for the exact delivery batch. The SDK does not start a
/// scan, issue a second transfer, or claim that it caused a pre-existing match.
#[non_exhaustive]
#[must_use]
pub struct DeliveryReport {
    /// The selected batch identity.
    pub batch_fingerprint: [u8; 32],
    /// Look up each receiving device here, then check each file's outcome.
    /// A peer can report full progress while a file still lacks byte evidence.
    pub recipients: BTreeMap<DeviceId, DeliveryRecipientReport>,
    /// Sender-side progress error; independent receiving-side evidence remains usable.
    pub source_progress_error: Option<Error>,
    /// The overall receiver observation ended before all selected reads returned.
    pub observation_error: Option<Error>,
}
crate::internal::redact::private_debug!(DeliveryReport);

/// Verification required for a scan requested to deliver a known file batch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum DeliveryVerification {
    /// Obtain an authorized receiving-side observation for every file
    /// before dispatching a scan whose effects need verification.
    RequireReceiverReads,
    /// Allow the scan to proceed when receiving-side observations are missing.
    BestEffort,
}

/// One source scan request and the receiving evidence that was available.
#[derive(Debug)]
#[non_exhaustive]
#[must_use]
pub struct DeliveryScanReport {
    /// Policy selected for missing recipient access.
    pub verification: DeliveryVerification,
    /// What was confirmed on the recipients before deciding whether to submit.
    pub before: DeliveryReport,
    /// Whether one source scan was dispatched, and which reply was available.
    pub write: crate::ManagementWriteEvidence,
    /// Original reply or preflight error. An inner empty value means the
    /// file state already matched everywhere without a new scan.
    pub original: Result<Option<crate::ResponseReceipt>>,
    /// Most recent receiving-side verification after submission, if available.
    pub observed: Option<DeliveryReport>,
    /// Why observation stopped before a complete batch could be verified.
    pub observation_error: Option<Error>,
}

impl DeliveryScanReport {
    /// Read the scan reply and the separately observed receiving-end effects.
    pub fn operation_summary(&self) -> crate::OperationSummary<'_, Option<&DeliveryReport>> {
        use crate::operation_summary::{summarize_management, OperationObservation};
        let observed = self.observed.as_ref().or_else(|| {
            (!self.write.dispatched && matches!(self.original, Ok(None))).then_some(&self.before)
        });
        summarize_management(
            self.write,
            self.completion(),
            OperationObservation::current_if(
                observed.is_some_and(DeliveryReport::has_verified_file_state),
            ),
            observed,
            self.original.as_ref().err(),
            self.observation_error.as_ref(),
        )
    }

    /// Classify actual recipient evidence independently of the scan reply.
    pub fn completion(&self) -> OperationCompletion {
        if let Some(observed) = &self.observed {
            return observed.completion();
        }
        if !self.write.dispatched && matches!(self.original, Ok(None)) {
            self.before.completion()
        } else if self.write.dispatched
            && !(self.write.response_complete
                && matches!(
                    self.original,
                    Err(Error::Authentication { .. } | Error::AccessDenied { .. })
                ))
        {
            OperationCompletion::Unconfirmed
        } else {
            OperationCompletion::GoalNotMet
        }
    }
}

impl DeliveryReport {
    fn has_verified_file_state(&self) -> bool {
        self.recipients.values().any(|recipient| {
            recipient.files.iter().any(|file| {
                matches!(
                    file.outcome,
                    DeliveryFileOutcome::Matched | DeliveryFileOutcome::Differs
                )
            })
        })
    }

    /// Read evidence for the selected batch. The query makes no modifying request.
    pub fn operation_summary(&self) -> crate::OperationSummary<'_, &[u8; 32]> {
        use crate::{OperationDispatch, OperationNextStep, OperationObservation, OperationReply};
        let completion = self.completion();
        let error = self.observation_error.as_ref().or_else(|| {
            self.recipients.values().find_map(|recipient| {
                recipient.read_error.as_ref().or_else(|| {
                    recipient
                        .files
                        .iter()
                        .find_map(|file| file.read_error.as_ref())
                })
            })
        });
        crate::OperationSummary {
            dispatch: OperationDispatch::NotApplicable,
            reply: OperationReply::NotApplicable,
            completion,
            observation: OperationObservation::current_if(self.has_verified_file_state()),
            effect: &self.batch_fingerprint,
            original_error: None,
            observation_error: error,
            persistence_error: None,
            next_step: if completion == OperationCompletion::Completed {
                OperationNextStep::Done
            } else if error.is_some_and(crate::operation_summary::access_refused) {
                OperationNextStep::CheckReadAccess
            } else {
                OperationNextStep::ObserveOriginal
            },
        }
    }

    /// Report completion only when every file matches at every selected receiver.
    pub fn completion(&self) -> OperationCompletion {
        let mut outcomes = self.recipients.values().flat_map(|peer| &peer.files);
        let mut matched = false;
        let mut differs = false;
        let mut unknown = false;
        for file in &mut outcomes {
            match file.outcome {
                DeliveryFileOutcome::Matched => matched = true,
                DeliveryFileOutcome::Differs => differs = true,
                DeliveryFileOutcome::Conflicting | DeliveryFileOutcome::Unobserved => {
                    unknown = true
                }
            }
        }
        if matched && (differs || unknown) {
            OperationCompletion::PartiallyCompleted
        } else if matched {
            OperationCompletion::Completed
        } else if differs && !unknown {
            OperationCompletion::GoalNotMet
        } else {
            OperationCompletion::Unconfirmed
        }
    }
}

pub(crate) fn reconcile_delivery(
    file: &DeliveryFile,
    evidence: &mut [DeliveryEvidence],
) -> DeliveryFileOutcome {
    evidence.sort_by_key(|item| item.receipt.finished);
    let Some(latest) = evidence.last().map(|item| &item.receipt) else {
        return DeliveryFileOutcome::Unobserved;
    };
    // Earlier non-overlapping observations can legitimately differ from later ones.
    if evidence.iter().any(|other| {
        other.receipt.finished >= latest.started && other.receipt.received != latest.received
    }) {
        return DeliveryFileOutcome::Conflicting;
    }
    match latest.received {
        ResourceFileState::Present { bytes, sha256 }
            if bytes == file.bytes && sha256 == file.sha256 =>
        {
            DeliveryFileOutcome::Matched
        }
        _ => DeliveryFileOutcome::Differs,
    }
}

impl DeliveryReceipt {
    fn check_size(size: usize, context: crate::ErrorContext) -> Result<()> {
        crate::internal::validate::bounded(
            size,
            crate::internal::limits::MAX_STANDARD_RECEIPT_BYTES,
            "the delivery receipt exceeds its size limit",
        )
        .map_err(|failure| {
            crate::core::bounded_input(
                failure,
                crate::LimitResource::ReceiptBytes,
                crate::InputIssue::Format,
                context,
            )
        })
    }
}
#[test]
fn delivery_receipt_rejects_pre_epoch_and_oversized_frames() -> Result<()> {
    let source = DeviceId::parse(&["AAAAAAA"; 8].join("-"))?;
    let recipient = DeviceId::parse(&["BBBBBBB"; 8].join("-"))?;
    let folder = FolderId::parse("test")?;
    let batch = DeliveryBatch::new(
        source,
        folder.clone(),
        vec![DeliveryFile::new(
            &crate::RelativeSubpath::parse("file")?,
            0,
            [0; 32],
        )?],
        [(recipient.clone(), folder)],
    )?;
    let epoch = SystemTime::UNIX_EPOCH;
    let record = |start| {
        DeliveryReceipt::witnessed(
            &batch,
            recipient.clone(),
            0,
            start,
            epoch,
            ResourceFileState::Missing,
        )
    };
    assert!(record(epoch - std::time::Duration::from_secs(1)).is_err());
    let mut bytes = record(epoch)?.encode()?;
    bytes.resize(8192, b' ');
    assert!(DeliveryReceipt::decode(&batch, &bytes).is_ok());
    bytes.push(b' ');
    assert!(matches!(
        DeliveryReceipt::decode(&batch, &bytes),
        Err(crate::Error::LimitExceeded {
            resource: crate::LimitResource::ReceiptBytes,
            limit: 8192,
            ..
        })
    ));
    let mut oversized = record(epoch)?;
    oversized.folder = FolderId::parse(&"x".repeat(8192))?;
    assert!(matches!(
        oversized.encode(),
        Err(crate::Error::LimitExceeded {
            resource: crate::LimitResource::ReceiptBytes,
            limit: 8192,
            ..
        })
    ));
    Ok(())
}

#[test]
fn batch_and_receipt_errors_identify_the_rejected_input() -> Result<()> {
    let source = DeviceId::parse(&["AAAAAAA"; 8].join("-"))?;
    let folder = FolderId::parse("test")?;
    let files = (0..1025)
        .map(|index| {
            DeliveryFile::new(
                &crate::RelativeSubpath::parse(&format!("file-{index}"))?,
                0,
                [0; 32],
            )
        })
        .collect::<Result<Vec<_>>>()?;
    let recipients = ('B'..='R')
        .map(|letter| {
            let group = letter.to_string().repeat(7);
            Ok((
                DeviceId::parse(&[group.as_str(); 8].join("-"))?,
                folder.clone(),
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    let batch =
        |files, recipients| DeliveryBatch::new(source.clone(), folder.clone(), files, recipients);
    let file = files[0].clone();
    let receiver = recipients[0].clone();
    for (error, argument, ceiling) in [
        (
            batch(files, vec![receiver.clone()]).unwrap_err(),
            "files",
            1024,
        ),
        (
            batch(vec![file.clone()], recipients).unwrap_err(),
            "recipients",
            16,
        ),
    ] {
        assert!(
            matches!(error, Error::LimitExceeded { resource: crate::LimitResource::InputItems, limit, .. } if limit == ceiling)
        );
        assert_eq!(error.location().entry(), "DeliveryBatch::new");
        assert_eq!(error.location().parameter(), Some(argument));
    }
    for (files, targets, argument) in [
        (vec![], vec![receiver.clone()], "files"),
        (vec![file.clone(); 2], vec![receiver.clone()], "files"),
        (vec![file.clone()], vec![], "recipients"),
        (vec![file.clone()], vec![receiver.clone(); 2], "recipients"),
        (
            vec![file.clone()],
            vec![(source.clone(), folder.clone())],
            "recipients",
        ),
    ] {
        let error = batch(files, targets).unwrap_err();
        assert!(matches!(error, Error::InvalidInput { .. }));
        assert_eq!(error.location().entry(), "DeliveryBatch::new");
        assert_eq!(error.location().parameter(), Some(argument));
    }
    let batch = batch(vec![file], vec![receiver.clone()])?;
    let epoch = SystemTime::UNIX_EPOCH;
    let witnessed = |index, started, finished| {
        DeliveryReceipt::witnessed(
            &batch,
            receiver.0.clone(),
            index,
            started,
            finished,
            ResourceFileState::Missing,
        )
    };
    let earlier = epoch - std::time::Duration::from_secs(1);
    for (index, start, end, argument) in [
        (1, epoch, epoch, "file"),
        (0, earlier, epoch, "started"),
        (0, epoch, earlier, "finished"),
        (
            0,
            epoch + std::time::Duration::from_secs(1),
            epoch,
            "finished",
        ),
    ] {
        let error = witnessed(index, start, end).unwrap_err();
        assert!(matches!(
            error,
            Error::InvalidInput {
                issue: crate::InputIssue::Format,
                ..
            }
        ));
        assert_eq!(error.location().entry(), "DeliveryReceipt::witnessed");
        assert_eq!(error.location().parameter(), Some(argument));
    }
    let receipt = witnessed(0, epoch, epoch)?;
    let mut frame = serde_json::to_value(&receipt).expect("serialize receipt");
    frame["file"] = 1.into();
    let invalid_index = frame.to_string();
    frame["file"] = 0.into();
    frame["extra"] = true.into();
    for bytes in [
        b"{".as_slice(),
        invalid_index.as_bytes(),
        frame.to_string().as_bytes(),
    ] {
        let error = DeliveryReceipt::decode(&batch, bytes).unwrap_err();
        assert!(matches!(
            error,
            Error::InvalidInput {
                issue: crate::InputIssue::Format,
                ..
            }
        ));
        assert_eq!(error.location().entry(), "DeliveryReceipt::decode");
        assert_eq!(error.location().parameter(), Some("bytes"));
    }
    let error = DeliveryReceipt::decode(&batch, &[0; 8193]).unwrap_err();
    assert!(matches!(
        error,
        Error::LimitExceeded {
            resource: crate::LimitResource::ReceiptBytes,
            limit: 8192,
            ..
        }
    ));
    assert_eq!(error.location().entry(), "DeliveryReceipt::decode");
    assert_eq!(error.location().parameter(), Some("bytes"));
    Ok(())
}
