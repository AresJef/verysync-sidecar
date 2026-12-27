//! Evidence from one explicitly requested kernel query or upgrade.

use crate::{DeviceId, Error, OperationDispatch, OperationReply, Result};
use serde::{Deserialize, Serialize};
use std::{
    fmt,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// The caller's selected route and action.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum UpgradeAction {
    /// Read the management upgrade provider's current candidate.
    ManagementCheck,
    /// Ask the running engine to install the provider's chosen release.
    ManagementProvider,
    /// Upload a verified fixed archive to the running engine.
    ManagementArchive,
    /// Ask the normally stopped engine's CLI to check its provider.
    CliCheck,
    /// Run the normally stopped engine's provider installation command.
    CliProvider,
    /// Run the normally stopped engine's installation command for a supplied URL.
    CliFromUrl,
}

impl UpgradeAction {
    pub(crate) fn is_query(self) -> bool {
        matches!(self, Self::ManagementCheck | Self::CliCheck)
    }
}

/// The furthest observed operation boundary. Preliminary management status reads
/// are outside this stage: it records the selected query or upgrade itself.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "stage", rename_all = "snake_case", from = "WireUpgradeDispatch")]
#[non_exhaustive]
pub enum UpgradeDispatch {
    /// The selected request or native command did not reach its dispatch step.
    Preparing,
    /// The request was handed to the HTTP client. Server receipt is unknown.
    Http {
        /// The status in the received headers, if seen.
        status: Option<u16>,
        /// The entire response fit the bound and was read.
        complete: bool,
    },
    /// The CLI worker reached native process creation without confirming
    /// a successfully contained helper. Partial native creation is possible.
    CliSpawnUnconfirmed,
    /// A successfully contained helper started. No exit was observed.
    CliStarted,
    /// The worker observed an actual child exit.
    CliExited {
        /// The exit code, if the operating system reported one.
        code: Option<i32>,
        /// Whether the helper and its contained descendants were confirmed out.
        tree_stopped: bool,
    },
}

// Serde ignores extra fields on internally tagged unit variants. Empty
// struct variants enforce the same strict field checks as payload variants.
#[derive(Deserialize)]
#[serde(tag = "stage", rename_all = "snake_case", deny_unknown_fields)]
enum WireUpgradeDispatch {
    Preparing {},
    Http {
        status: Option<u16>,
        complete: bool,
    },
    CliSpawnUnconfirmed {},
    CliStarted {},
    CliExited {
        code: Option<i32>,
        tree_stopped: bool,
    },
}

impl From<WireUpgradeDispatch> for UpgradeDispatch {
    fn from(value: WireUpgradeDispatch) -> Self {
        match value {
            WireUpgradeDispatch::Preparing {} => Self::Preparing,
            WireUpgradeDispatch::Http { status, complete } => Self::Http { status, complete },
            WireUpgradeDispatch::CliSpawnUnconfirmed {} => Self::CliSpawnUnconfirmed,
            WireUpgradeDispatch::CliStarted {} => Self::CliStarted,
            WireUpgradeDispatch::CliExited { code, tree_stopped } => {
                Self::CliExited { code, tree_stopped }
            }
        }
    }
}

impl UpgradeDispatch {
    pub(crate) fn operation_evidence(self) -> (OperationDispatch, OperationReply) {
        match self {
            Self::Preparing => (OperationDispatch::NotDispatched, OperationReply::Unobserved),
            Self::Http { status, complete } => (
                OperationDispatch::Dispatched,
                OperationReply::http(status, complete),
            ),
            Self::CliSpawnUnconfirmed => (
                OperationDispatch::PossiblyDispatched,
                OperationReply::Unobserved,
            ),
            Self::CliStarted => (OperationDispatch::Dispatched, OperationReply::Unobserved),
            Self::CliExited { code, tree_stopped } => (
                OperationDispatch::Dispatched,
                OperationReply::ProcessExit { code, tree_stopped },
            ),
        }
    }
}

/// What the initiating invocation can establish about its own result.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum UpgradeOutcome {
    /// The query returned a version result or a successful CLI check exit.
    Queried,
    /// No version result was established by the query.
    QueryFailed,
    /// The engine returned its known no-matching-release diagnostic.
    ReleaseUnavailable,
    /// The modifying operation stopped before it reached the dispatch step.
    NotSubmitted,
    /// A complete response expressly rejected the request.
    Rejected,
    /// The engine acknowledged restart or the CLI exited successfully.
    /// The new program file and a future startup require separate verification.
    Acknowledged,
    /// The SDK cannot confirm the outcome of a possible modification.
    Unknown,
}

/// A bounded, versioned summary of one attempt. It contains no credentials,
/// URLs, local paths, or authority to run another upgrade. The serialized
/// record is suitable for private storage as evidence.
#[derive(Clone, Serialize)]
#[must_use]
pub struct UpgradeReceipt {
    #[serde(flatten)]
    data: UpgradeReceiptData,
    #[serde(skip)]
    pub(crate) observation_scope: Option<crate::managed::UpgradeObservationScope>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct UpgradeReceiptData {
    schema_version: u16,
    operation_id: [u8; 16],
    device_id: DeviceId,
    action: UpgradeAction,
    started_at_unix_millis: u64,
    timeout_millis: u64,
    elapsed_millis: u64,
    dispatch: UpgradeDispatch,
    outcome: UpgradeOutcome,
    previous_program_sha256: Option<[u8; 32]>,
    owner_generation: Option<[u8; 32]>,
    archive_sha256: Option<[u8; 32]>,
    target_program_sha256: Option<[u8; 32]>,
}

impl UpgradeReceipt {
    /// Encode the versioned, bounded evidence for the application's private storage.
    /// This excludes the original owner handle and its executable location.
    ///
    /// # Errors
    ///
    /// Returns `EncodingFailed` if the upgrade record cannot be serialized.
    pub fn encode(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(&self.data).map_err(|source| crate::Error::EncodingFailed {
            source: crate::OpaqueError::new(source, crate::ErrorCategory::LocalSystem),
            context: crate::error::context!("UpgradeReceipt::encode", Persist),
        })
    }

    /// Reopen the stored evidence. The original process owner and executable
    /// position cannot be reconstructed from these bytes. A reopened receipt
    /// cannot authorize another installation or claim a same-attempt disk check.
    ///
    /// # Errors
    ///
    /// Returns `LimitExceeded` for oversized input or `InvalidInput` if the receipt is malformed,
    /// unsupported or internally inconsistent.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > crate::internal::limits::MAX_STANDARD_RECEIPT_BYTES {
            return Err(Error::LimitExceeded {
                resource: crate::LimitResource::ReceiptBytes,
                limit: crate::internal::limits::MAX_STANDARD_RECEIPT_BYTES,
                context: crate::error::context!("UpgradeReceipt::decode", Validate, Some("bytes")),
            });
        }
        let data: UpgradeReceiptData =
            serde_json::from_slice(bytes).map_err(|_| invalid_receipt())?;
        if data.schema_version != 1
            || matches!(data.dispatch, UpgradeDispatch::Http { status: Some(status), .. } if !(100..=999).contains(&status))
            || matches!(
                data.dispatch,
                UpgradeDispatch::Http {
                    status: None,
                    complete: true
                }
            )
            || (matches!(data.dispatch, UpgradeDispatch::Http { .. })
                && matches!(
                    data.action,
                    UpgradeAction::CliCheck
                        | UpgradeAction::CliProvider
                        | UpgradeAction::CliFromUrl
                ))
            || (matches!(
                data.dispatch,
                UpgradeDispatch::CliSpawnUnconfirmed
                    | UpgradeDispatch::CliStarted
                    | UpgradeDispatch::CliExited { .. }
            ) && matches!(
                data.action,
                UpgradeAction::ManagementCheck
                    | UpgradeAction::ManagementProvider
                    | UpgradeAction::ManagementArchive
            ))
        {
            return Err(invalid_receipt());
        }
        Ok(Self {
            data,
            observation_scope: None,
        })
    }

    /// The local correlation ID. It is not an engine task or idempotency key.
    pub fn operation_id(&self) -> [u8; 16] {
        self.data.operation_id
    }
    /// The device selected by the caller's connection or owning handle.
    pub fn device_id(&self) -> &DeviceId {
        &self.data.device_id
    }
    /// The selected operation.
    pub fn action(&self) -> UpgradeAction {
        self.data.action
    }
    /// Start time in Unix epoch milliseconds, or zero before the epoch.
    pub fn started_at_unix_millis(&self) -> u64 {
        self.data.started_at_unix_millis
    }
    /// The caller's time allowance in milliseconds. Contained cleanup can take longer.
    pub fn timeout_millis(&self) -> u64 {
        self.data.timeout_millis
    }
    /// Elapsed monotonic time observed before the receipt returned.
    pub fn elapsed_millis(&self) -> u64 {
        self.data.elapsed_millis
    }
    /// The observed dispatch and response boundary.
    pub fn dispatch(&self) -> UpgradeDispatch {
        self.data.dispatch
    }
    /// The original attempt's outcome, independent of any later observation.
    pub fn outcome(&self) -> UpgradeOutcome {
        self.data.outcome
    }
    /// The previous executable's verified digest, if the stopped CLI checked it.
    pub fn previous_program_sha256(&self) -> Option<[u8; 32]> {
        self.data.previous_program_sha256
    }
    /// Opaque ID of the original owned startup, when observed on that owner.
    pub fn owner_generation(&self) -> Option<[u8; 32]> {
        self.data.owner_generation
    }
    /// The selected fixed archive's catalog digest, before any validation.
    /// This identifies the archive, not the executable inside it.
    pub fn archive_sha256(&self) -> Option<[u8; 32]> {
        self.data.archive_sha256
    }
    /// The preselected target executable digest, distinct from the archive digest.
    pub fn target_program_sha256(&self) -> Option<[u8; 32]> {
        self.data.target_program_sha256
    }

    pub(crate) fn bind_observation(
        &mut self,
        generation: [u8; 32],
        scope: crate::managed::UpgradeObservationScope,
    ) {
        self.data.owner_generation = Some(generation);
        self.data.previous_program_sha256 = Some(scope.previous);
        self.data.target_program_sha256 = Some(scope.target);
        self.observation_scope = Some(scope);
    }
}

impl fmt::Debug for UpgradeReceipt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpgradeReceipt")
            .field("operation_id", &self.data.operation_id)
            .field("action", &self.data.action)
            .field("dispatch", &self.data.dispatch)
            .field("outcome", &self.data.outcome)
            .field("elapsed_millis", &self.data.elapsed_millis)
            .finish_non_exhaustive()
    }
}

fn invalid_receipt() -> Error {
    Error::InvalidInput {
        reason: "the upgrade receipt format or evidence is invalid",
        issue: crate::InputIssue::Format,
        context: crate::error::context!("UpgradeReceipt::decode", Validate, Some("bytes")),
    }
}

/// The receipt and the original result of the same call.
#[derive(Debug)]
#[must_use]
pub struct UpgradeOperationResult<T> {
    /// Evidence from the initiating operation.
    pub receipt: UpgradeReceipt,
    /// The same result contract and source errors as the original entry point.
    pub result: Result<T>,
}

/// Storage slot for a fixed upgrade workflow.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum UpgradeCheckpointStage {
    /// Saved before handing an upload to the transport. A later application
    /// can know the intent from this record and must treat submission as unknown.
    BeforeUpload,
    /// The initiating request reached the recorded boundary and returned.
    RequestFinished,
}

/// What a saved upgrade checkpoint can establish about the original request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct UpgradeRequestEvidence {
    /// Dispatch facts supported by this saved stage.
    pub dispatch: OperationDispatch,
    /// The original reply if it is available from a finished record.
    pub reply: OperationReply,
    /// The initiating call's final classification. A before-upload record cannot supply it.
    pub final_outcome: Option<UpgradeOutcome>,
}

impl UpgradeReceipt {
    /// Interpret a saved stage independently of a later disk comparison.
    ///
    /// Use the stage of the file the application actually saved. A
    /// before-upload checkpoint cannot establish whether the previous
    /// process submitted the request after saving it.
    pub fn request_evidence(&self, stage: UpgradeCheckpointStage) -> UpgradeRequestEvidence {
        let (dispatch, reply, final_outcome) = match stage {
            UpgradeCheckpointStage::BeforeUpload => (
                OperationDispatch::PossiblyDispatched,
                OperationReply::Unobserved,
                None,
            ),
            UpgradeCheckpointStage::RequestFinished => {
                let (dispatch, reply) = self.dispatch().operation_evidence();
                (dispatch, reply, Some(self.outcome()))
            }
        };
        UpgradeRequestEvidence {
            dispatch,
            reply,
            final_outcome,
        }
    }
}

/// Private storage evidence for one fixed upgrade workflow.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct UpgradeCheckpoint {
    /// Save each stage in its own slot, keyed by this receipt's operation ID.
    pub stage: UpgradeCheckpointStage,
    /// Bounded versioned record. It can be serialized with [UpgradeReceipt::encode].
    pub receipt: UpgradeReceipt,
}

#[derive(Clone)]
pub(crate) struct UpgradeProgress(Arc<Mutex<Progress>>);

struct Progress {
    dispatch: UpgradeDispatch,
    previous_program_sha256: Option<[u8; 32]>,
}

impl UpgradeProgress {
    pub(crate) fn dispatch(&self, dispatch: UpgradeDispatch) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).dispatch = dispatch;
    }

    pub(crate) fn verified_program(&self, sha: [u8; 32]) {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .previous_program_sha256 = Some(sha);
    }
}

pub(crate) struct UpgradeAttempt {
    pub(crate) deadline: Instant,
    start: Instant,
    receipt: UpgradeReceipt,
    pub(crate) progress: UpgradeProgress,
}

impl UpgradeAttempt {
    pub(crate) fn new(
        action: UpgradeAction,
        device_id: DeviceId,
        timeout: Duration,
    ) -> Result<Self> {
        let start = Instant::now();
        let deadline = start
            .checked_add(timeout)
            .filter(|_| !timeout.is_zero())
            .ok_or(Error::InvalidInput {
                reason: "upgrade deadline must be positive and representable",
                issue: crate::InputIssue::OutOfRange,
                context: crate::error::context!("UpgradesClient::upload_archive", Validate),
            })?;
        let mut operation_id = [0; 16];
        getrandom::fill(&mut operation_id).map_err(|source| Error::RuntimeUnavailable {
            kind: crate::RuntimeUnavailableKind::Entropy,
            source: Some(crate::OpaqueError::new(
                source,
                crate::ErrorCategory::LocalSystem,
            )),
            context: crate::error::context!("UpgradesClient::upload_archive", Dispatch),
        })?;
        Ok(Self {
            deadline,
            start,
            receipt: UpgradeReceipt {
                data: UpgradeReceiptData {
                    schema_version: 1,
                    operation_id,
                    device_id,
                    action,
                    started_at_unix_millis: milliseconds(
                        SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .unwrap_or_default(),
                    ),
                    timeout_millis: milliseconds(timeout),
                    elapsed_millis: 0,
                    dispatch: UpgradeDispatch::Preparing,
                    outcome: UpgradeOutcome::NotSubmitted,
                    previous_program_sha256: None,
                    owner_generation: None,
                    archive_sha256: None,
                    target_program_sha256: None,
                },
                observation_scope: None,
            },
            progress: UpgradeProgress(Arc::new(Mutex::new(Progress {
                dispatch: UpgradeDispatch::Preparing,
                previous_program_sha256: None,
            }))),
        })
    }

    pub(crate) fn repeat_read(&self) -> Self {
        debug_assert!(self.receipt.action().is_query());
        Self {
            deadline: self.deadline,
            start: self.start,
            receipt: self.receipt.clone(),
            progress: UpgradeProgress(Arc::new(Mutex::new(Progress {
                dispatch: UpgradeDispatch::Preparing,
                previous_program_sha256: None,
            }))),
        }
    }

    pub(crate) fn operation_id(&self) -> [u8; 16] {
        self.receipt.operation_id()
    }

    pub(crate) fn upload_error(&self, source: Error) -> Error {
        if matches!(self.dispatch(), UpgradeDispatch::Http { .. })
            && matches!(source, Error::Timeout { .. } | Error::Cancelled { .. })
        {
            Error::MutationOutcomeUnknown {
                operation: "upload fixed kernel upgrade",
                source: Box::new(source),
                context: crate::error::context!("UpgradesClient::upload_archive", Dispatch),
            }
        } else {
            source
        }
    }
    pub(crate) fn before_upload(&self) -> UpgradeCheckpoint {
        let mut receipt = self.receipt.clone();
        receipt.observation_scope = None;
        receipt.data.elapsed_millis = milliseconds(self.start.elapsed());
        UpgradeCheckpoint {
            stage: UpgradeCheckpointStage::BeforeUpload,
            receipt,
        }
    }

    pub(crate) fn set_owner_generation(&mut self, generation: [u8; 32]) {
        self.receipt.data.owner_generation = Some(generation);
    }

    pub(crate) fn set_archive(&mut self, sha256: [u8; 32]) {
        self.receipt.data.archive_sha256 = Some(sha256);
    }

    pub(crate) fn bind_observation(
        &mut self,
        generation: [u8; 32],
        scope: crate::managed::UpgradeObservationScope,
    ) {
        self.receipt.bind_observation(generation, scope);
    }

    pub(crate) fn dispatch(&self) -> UpgradeDispatch {
        self.progress
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .dispatch
    }

    pub(crate) fn finish<T>(
        mut self,
        result: Result<T>,
        classify: impl FnOnce(&T) -> UpgradeOutcome,
    ) -> UpgradeOperationResult<T> {
        use UpgradeOutcome::*;
        let progress = self.progress.0.lock().unwrap_or_else(|e| e.into_inner());
        let receipt = &mut self.receipt.data;
        receipt.dispatch = progress.dispatch;
        if progress.previous_program_sha256.is_some() {
            receipt.previous_program_sha256 = progress.previous_program_sha256;
        }
        receipt.elapsed_millis = milliseconds(self.start.elapsed());
        receipt.outcome = match &result {
            Ok(value) => classify(value),
            Err(Error::UpgradeReleaseUnavailable { .. }) => ReleaseUnavailable,
            Err(_) if receipt.action.is_query() => QueryFailed,
            Err(_) if receipt.dispatch == UpgradeDispatch::Preparing => NotSubmitted,
            Err(
                Error::Authentication { .. }
                | Error::AccessDenied { .. }
                | Error::LicenseRequired { .. },
            ) if matches!(
                receipt.dispatch,
                UpgradeDispatch::Http { complete: true, .. }
            ) =>
            {
                Rejected
            }
            Err(_) => Unknown,
        };
        UpgradeOperationResult {
            receipt: self.receipt,
            result,
        }
    }
}

impl UpgradeCheckpoint {
    pub(crate) fn finished(receipt: &UpgradeReceipt) -> Self {
        let mut receipt = receipt.clone();
        receipt.observation_scope = None;
        Self {
            stage: UpgradeCheckpointStage::RequestFinished,
            receipt,
        }
    }
}

fn milliseconds(duration: Duration) -> u64 {
    duration.as_millis().try_into().unwrap_or(u64::MAX)
}

#[test]
fn receipt_decode_separates_size_from_format() {
    let oversized = UpgradeReceipt::decode(&[0; 8193]).unwrap_err();
    let malformed = UpgradeReceipt::decode(b"[]").unwrap_err();
    assert!(matches!(
        oversized,
        Error::LimitExceeded {
            resource: crate::LimitResource::ReceiptBytes,
            limit: 8192,
            ..
        }
    ));
    assert!(matches!(
        malformed,
        Error::InvalidInput {
            issue: crate::InputIssue::Format,
            ..
        }
    ));
    for error in [oversized, malformed] {
        assert_eq!(error.location().entry(), "UpgradeReceipt::decode");
        assert_eq!(error.location().parameter(), Some("bytes"));
    }
}

#[test]
fn receipt_decode_rejects_extra_fields_on_dispatch_stages() -> Result<()> {
    let attempt = UpgradeAttempt::new(
        UpgradeAction::CliCheck,
        DeviceId::parse(&["AAAAAAA"; 8].join("-"))?,
        Duration::from_secs(10),
    )?;
    let mut wire = serde_json::to_value(&attempt.receipt.data).unwrap();
    for stage in ["preparing", "cli_spawn_unconfirmed", "cli_started"] {
        wire["dispatch"] = serde_json::json!({"stage":stage});
        let receipt = UpgradeReceipt::decode(&serde_json::to_vec(&wire).unwrap())?;
        assert_eq!(serde_json::to_value(&receipt.data).unwrap(), wire);
        wire["dispatch"]["status"] = 200.into();
        let error = UpgradeReceipt::decode(&serde_json::to_vec(&wire).unwrap()).unwrap_err();
        assert!(matches!(error, Error::InvalidInput { .. }));
        assert_eq!(error.location().entry(), "UpgradeReceipt::decode");
        assert_eq!(error.location().parameter(), Some("bytes"));
    }
    Ok(())
}
