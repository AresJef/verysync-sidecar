//! Matchable errors for control inputs and operations.

use std::fmt;

pub(crate) const GRACEFUL_SHUTDOWN_OPERATION: &str = "request graceful owned shutdown";

use crate::{DeviceId, FolderId};

/// The independent state-admission lock that refused an owned operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ManagedStateLock {
    /// Another operation holds the sidecar's private state lease.
    LibraryLease,
    /// The native `verysync.lock` is held independently of the sidecar lease.
    EngineLock,
}

use crate::internal::{
    http::pure_os_error,
    redact::{DiagnosticKind, Payload},
};
use crate::{
    OperationDiagnosticCause, OperationDispatch, OperationReply, PayloadState, SafeTextPreview,
};
use std::io;
/// Choose a recovery path before inspecting private evidence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ErrorCategory {
    /// Correct the supplied argument or combination of fields.
    Input,
    /// Reduce the resource named by the error or review its configured ceiling.
    Limit,
    /// A trust, integrity or ownership check refused the operation.
    Security,
    /// Check the credential and its access to this endpoint.
    Authentication,
    /// Verify entitlement for this operation on the selected instance.
    License,
    /// Refresh the resource before proposing another change.
    Conflict,
    /// Check the identifier against the current inventory.
    NotFound,
    /// Establish the required state before continuing.
    Precondition,
    /// Check engine version, target platform and enabled features.
    Compatibility,
    /// Inspect connection and reply evidence before considering a read retry.
    Transport,
    /// The operation ran out of time. Check submission separately.
    Timeout,
    /// The caller stopped waiting. Work may continue on the device.
    Cancelled,
    /// A write may have taken effect. Reconcile it with a fresh read.
    OutcomeUnknown,
    /// Inspect local runtime, process and filesystem diagnostics.
    LocalSystem,
    /// Check the host persistence hook and its last durable record.
    Callback,
}
/// Locate the phase that failed independently of whether a request was sent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ErrorStage {
    /// Checking supplied values and combinations.
    Validate,
    /// Checking target state or prerequisites for the requested operation.
    Preflight,
    /// Handing work to the transport or local execution mechanism.
    Dispatch,
    /// Reading a reply or its body.
    Receive,
    /// Comparing observed results with the requested identity or effect.
    Verify,
    /// Saving state, a receipt or another durable record.
    Persist,
    /// Releasing resources or removing temporary state.
    Cleanup,
    /// Watching for a transition or collecting evidence of progress.
    Observe,
}
/// How to correct the argument identified by the error location.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum InputIssue {
    /// Supply the required value.
    Missing,
    /// Use the syntax accepted by this entry point.
    Format,
    /// Choose a value within the documented bounds.
    OutOfRange,
    /// Remove a disallowed value or component.
    Forbidden,
    /// Change one of the mutually incompatible choices.
    Incompatible,
    /// Use a value that fits the destination representation.
    Overflow,
    /// Choose data that the target encoding can represent losslessly.
    Encoding,
}
/// Unit and resource to compare with the reported limit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum LimitResource {
    /// Bytes occupied by response headers.
    ResponseHeaderBytes,
    /// Number of response header fields.
    ResponseHeaderCount,
    /// Bytes buffered from a response body.
    ResponseBodyBytes,
    /// Bytes allowed for the file transfer.
    TransferBytes,
    /// Bytes allowed for event data.
    EventBytes,
    /// Bytes captured from a child program.
    ProcessOutputBytes,
    /// Bytes allowed for the program archive.
    ArchiveBytes,
    /// Number of members inspected in the archive.
    ArchiveEntries,
    /// Bytes allowed for the executable.
    ProgramBytes,
    /// Maximum nesting level while reading MessagePack.
    MessagePackDepth,
    /// Number of values allowed while reading MessagePack.
    MessagePackElements,
    /// Bytes allowed for private state data.
    StateBytes,
    /// Bytes allowed for cached content.
    CacheBytes,
    /// Bytes allowed for temporary staging data.
    StagingBytes,
    /// Number of entries inspected during inventory.
    InventoryEntries,
    /// Number of concurrent workers admitted.
    WorkerConcurrency,
    /// Encoded bytes allowed for a path.
    PathBytes,
    /// Encoded bytes allowed for a URL.
    UrlBytes,
    /// Bytes allowed for credential material.
    CredentialBytes,
    /// Bytes allowed for an identifier.
    IdentifierBytes,
    /// Bytes allowed for the supplied input.
    InputBytes,
    /// Number of items allowed in an input collection.
    InputItems,
    /// Bytes allowed for a serialized receipt.
    ReceiptBytes,
    /// Number of components in a raw request.
    RawComponents,
    /// Bytes allowed for raw query data.
    RawQueryBytes,
    /// Bytes allowed for raw request headers.
    RawHeaderBytes,
    /// Bytes allowed for a raw request body.
    RawBodyBytes,
    /// Number of events retained for diagnosis.
    DiagnosticEvents,
    /// Bytes available for diagnostic data.
    DiagnosticBytes,
    /// Number of detached process cleanup tasks admitted.
    DetachedReaperSlots,
}
/// Protection that blocked access or publication.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum SafetyRule {
    /// Automatic decoding would change the bytes being verified.
    TransparentDecoding,
    /// Choose a path whose components can be traversed safely.
    UnsafePath,
    /// The opened file could not be tied to the expected object.
    FileIdentity,
    /// Restrict access to the private object and its parent directories.
    Permissions,
    /// An archive entry failed extraction safety checks.
    ArchiveMember,
    /// The caller could not establish control of the selected resource.
    Ownership,
    /// Verify the state before allowing the operation to proceed.
    UnverifiedState,
}
/// Condition to establish before requesting the operation again.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Precondition {
    /// Check the backup and the destination selected for restoration.
    ArchiveRestore,
    /// Verify whether the target must be a file or a directory.
    TargetResourceKind,
    /// Check the source, destination and transfer requirements together.
    TransferContract,
    /// Inspect the cache marker and existing entries.
    CacheState,
    /// Confirm that the peer is paused before proceeding.
    PeerPauseUnobserved,
    /// Check the current account session on the selected device.
    AccountState,
    /// Establish the required observation before continuing.
    ObservationState,
    /// Use the resource or device to which the evidence belongs.
    BindingMismatch,
    /// Refresh the target and check its current state against this operation.
    IncompatibleState,
}
/// Why the reply could not establish the requested result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ResponseIssue {
    /// The response could not be decoded in the expected format.
    Decode,
    /// Decoded fields or types did not match the expected response.
    Shape,
    /// The reply omitted a generation needed to identify the state.
    MissingGeneration,
    /// The returned sequence violated the expected order.
    Ordering,
    /// The reply did not confirm the expected action.
    Acknowledgement,
    /// The amount of data did not match the required length.
    Length,
}
/// What changed between checks and needs a fresh read.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ChangeKind {
    /// Reload settings before applying a patch.
    Configuration,
    /// Check which generation now owns the observed state.
    Generation,
    /// Inspect the read stage and changed facts before introducing the folder again.
    Introduction {
        /// Observation in progress.
        stage: crate::FolderIntroductionReadStage,
        /// Facts that changed.
        changes: Vec<crate::FolderIntroductionChange>,
    },
    /// Refresh the selected resource before continuing.
    Resource,
}
/// Why the observer can no longer confirm a continuous result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ObservationIssue {
    /// A gap prevents pairing scan entry with its exit.
    ScanContinuity,
    /// The observer lost its connection to the target.
    Connection,
    /// The observed result could not be confirmed.
    Verification,
}
/// Which stored object needs verification or replacement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ArtifactKind {
    /// A cached program or its supporting metadata.
    Cache,
    /// The package containing the selected program.
    Archive,
    /// The program file itself, with its own digest.
    Executable,
    /// A private state snapshot or its manifest.
    Backup,
    /// The directory and records used by an owned instance.
    ManagedState,
    /// A saved operation record supplied for recovery.
    Receipt,
}
/// Which transport choice the current build or platform cannot use.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum UnsupportedTransportKind {
    /// Choose a supported management address on this platform.
    UnixSocketOnPlatform,
    /// Enable `tls` for an HTTPS management connection.
    TlsFeatureDisabled,
    /// Enable `tls` before constructing an HTTPS proxy.
    HttpsProxyRequiresTls,
    /// Enable `tls` before adding private trust roots.
    TrustedCertificatesRequireTls,
    /// Choose an HTTP or HTTPS endpoint to open in a browser.
    BrowserRequiresHttpUrl,
}
/// Local service that must be available to run the operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum RuntimeUnavailableKind {
    /// Run the operation on the caller’s Tokio runtime.
    TokioRuntime,
    /// The system could not supply randomness for this operation.
    Entropy,
    /// The worker stopped before it could return a result.
    WorkerInterrupted,
}
/// Where the underlying transport reported a failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum TransportKind {
    /// The connection could not be established.
    Connect,
    /// The transport reported a timeout. Check the outer operation separately.
    Timeout,
    /// Reading or writing the message body failed.
    Body,
    /// The transport could not process the request.
    Request,
    /// Check the TLS handshake and the configured trust policy.
    Tls,
    /// The transport supplied no more specific classification.
    Other,
}
/// Which host callback needs its durable record checked.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum CallbackKind {
    /// Saving progress for a control operation.
    ControlCheckpoint,
    /// Saving upgrade progress at the enclosed stage.
    UpgradeCheckpoint(crate::UpgradeCheckpointStage),
    /// Recording the result of a Local Sync operation.
    LocalSyncReceipt,
}

/// Public API identifiers identifying the operation and offending argument.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ErrorLocation {
    entry: &'static str,
    parameter: Option<&'static str>,
    field: Option<&'static str>,
    index: Option<usize>,
}
impl ErrorLocation {
    pub(crate) const fn new(entry: &'static str, parameter: Option<&'static str>) -> Self {
        Self {
            entry,
            parameter,
            field: None,
            index: None,
        }
    }
    /// Public operation name.
    pub fn entry(&self) -> &'static str {
        self.entry
    }
    /// Public parameter, if applicable.
    pub fn parameter(&self) -> Option<&'static str> {
        self.parameter
    }
    /// Public field, if applicable.
    pub fn field(&self) -> Option<&'static str> {
        self.field
    }
    /// Zero-based item position.
    pub fn index(&self) -> Option<usize> {
        self.index
    }
}

/// Evidence recorded at the operation boundary.
#[derive(Debug)]
pub struct ErrorContext {
    location: &'static ErrorLocation,
    stage: ErrorStage,
    evidence: Option<Box<Evidence>>,
}
#[derive(Debug, Default)]
struct Evidence {
    dispatch: Option<OperationDispatch>,
    reply: Option<OperationReply>,
    observed_status: Option<u16>,
    secondary_error: Option<Box<Error>>,
    detail: Option<ErrorLocation>,
}
#[derive(Clone, Copy)]
struct RequestEntry {
    location: &'static ErrorLocation,
    nested: bool,
}

tokio::task_local! {
    static REQUEST_ENTRY: Option<RequestEntry>;
}

fn active_request() -> Option<RequestEntry> {
    REQUEST_ENTRY.try_with(|entry| *entry).ok().flatten()
}

// A nested read can echo credentials held only by its enclosing workflow.
pub(crate) fn nested_request() -> bool {
    active_request().is_some_and(|entry| entry.nested)
}

// A public operation can perform nested identity reads, submissions and
// observations. Keep the caller's entry through those awaits without putting
// mutable attribution on a shared connection.
pub(crate) fn request_scope<T>(
    entry: &'static ErrorLocation,
    work: impl std::future::Future<Output = T>,
) -> impl std::future::Future<Output = T> {
    let outer = active_request();
    let entry = RequestEntry {
        location: outer.map_or(entry, |outer| outer.location),
        nested: outer.is_some(),
    };
    REQUEST_ENTRY.scope(Some(entry), work)
}

// Caller code may start an unrelated operation in the same Tokio task.
pub(crate) fn caller_scope<T>(
    work: impl std::future::Future<Output = T>,
) -> impl std::future::Future<Output = T> {
    REQUEST_ENTRY.scope(None, work)
}

macro_rules! at_entry {
    ($entry:literal, $work:expr $(,)?) => {{
        const ENTRY: $crate::ErrorLocation = $crate::ErrorLocation::new($entry, None);
        $crate::error::request_scope(&ENTRY, $work)
    }};
}
pub(crate) use at_entry;

impl ErrorContext {
    pub(crate) fn request(operation: &str, stage: ErrorStage) -> Self {
        // Background jobs and standalone builders run outside client methods.
        let location = active_request()
            .map(|entry| entry.location)
            .unwrap_or(match operation {
                "download fixed program" | "build download client" => {
                    &const { ErrorLocation::new("DownloadOptions::prepare", None) }
                }
                "request graceful owned shutdown" | "gracefully stop owned program" => {
                    &const { ErrorLocation::new("ManagedInstance::shutdown", None) }
                }
                "read engine events" => {
                    &const { ErrorLocation::new("SyncClient::subscribe_events", None) }
                }
                "read native Local Sync events" => {
                    &const { ErrorLocation::new("LocalSyncClient::subscribe_events", None) }
                }
                "read GUI CSRF cookie"
                | "log in to native GUI"
                | "read GUI-authenticated version"
                | "read GUI-authenticated identity" => {
                    &const { ErrorLocation::new("GuiSession::login", None) }
                }
                "read system status" => {
                    &const { ErrorLocation::new("Client::system_status", None) }
                }
                "download the verified single file" => {
                    &const { ErrorLocation::new("FilesClient::download_file_and_verify", None) }
                }
                _ => &const { ErrorLocation::new("Client", None) },
            });
        Self::new(location, stage)
    }

    pub(crate) fn current(mut self) -> Self {
        if let Some(entry) = active_request() {
            self.location = entry.location;
        }
        self
    }

    pub(crate) fn new(location: &'static ErrorLocation, stage: ErrorStage) -> Self {
        Self {
            location,
            stage,
            evidence: None,
        }
    }
    pub(crate) fn detail(mut self, field: Option<&'static str>, index: Option<usize>) -> Self {
        self.evidence.get_or_insert_with(Default::default).detail = Some(ErrorLocation {
            field,
            index,
            ..*self.location
        });
        self
    }
    fn evidence(&self) -> &Evidence {
        static EMPTY: Evidence = Evidence {
            dispatch: None,
            reply: None,
            observed_status: None,
            secondary_error: None,
            detail: None,
        };
        self.evidence.as_deref().unwrap_or(&EMPTY)
    }
}

// Promote static API names into a single location record without allocating
// on the input rejection path. Only item-specific evidence needs storage.
macro_rules! context {
    ($entry:literal,$stage:ident) => {
        // Parameter-free errors describe the active operation. Keep explicit
        // parameter locations bound to the public API that owns the argument.
        $crate::error::context!($entry, $stage, None).current()
    };
    ($entry:literal,$stage:ident,$parameter:expr) => {{
        const LOCATION: $crate::ErrorLocation = $crate::ErrorLocation::new($entry, $parameter);
        $crate::ErrorContext::new(&LOCATION, $crate::ErrorStage::$stage)
    }};
}
pub(crate) use context;

/// Full successful response, subject to the operation's own body limit.
#[derive(Clone, Eq, PartialEq)]
pub struct ResponseReceipt {
    status: u16,
    body: Vec<u8>,
}
impl ResponseReceipt {
    pub(crate) fn new(status: u16, body: Vec<u8>) -> Self {
        Self { status, body }
    }
    /// Actual HTTP status.
    pub fn status(&self) -> u16 {
        self.status
    }
    /// Original private bytes.
    pub fn body_bytes(&self) -> &[u8] {
        &self.body
    }
}

/// Bounded private response evidence.
#[derive(Clone, Eq, PartialEq)]
pub struct ResponseDiagnostic {
    status: u16,
    payload: Box<Payload>,
}
impl ResponseDiagnostic {
    pub(crate) fn incomplete(status: u16) -> Self {
        Self::partial(
            status,
            Payload::partial(
                DiagnosticKind::Response,
                &[],
                0,
                None,
                PayloadState::Incomplete,
            ),
        )
    }

    pub(crate) fn new(status: u16, body: impl AsRef<[u8]>) -> Self {
        Self::capture(status, body.as_ref(), None)
    }
    pub(crate) fn capture(status: u16, body: &[u8], keys: Option<&[&str]>) -> Self {
        Self {
            status,
            payload: Box::new(Payload::capture(DiagnosticKind::Response, body, keys)),
        }
    }
    pub(crate) fn partial(status: u16, payload: Payload) -> Self {
        Self {
            status,
            payload: Box::new(payload),
        }
    }
    pub(crate) fn retain(&mut self, limit: usize) {
        if self.body_bytes().len() > limit {
            self.payload.body_bytes = self.body_bytes()[..limit].into();
            if self.payload.state == PayloadState::Complete {
                self.payload.state = PayloadState::Truncated;
            }
        }
    }
    /// Actual HTTP status.
    pub fn status(&self) -> u16 {
        self.status
    }
}

/// Bounded private program output.
#[derive(Clone, Eq, PartialEq)]
pub struct ProcessDiagnostic {
    payload: Box<Payload>,
}
impl ProcessDiagnostic {
    pub(crate) fn tail(
        bytes: &[u8],
        observed: u64,
        original: Option<u64>,
        state: PayloadState,
    ) -> Self {
        Self {
            payload: Box::new(Payload::partial(
                DiagnosticKind::Process,
                bytes,
                observed,
                original,
                state,
            )),
        }
    }

    pub(crate) fn new(bytes: Vec<u8>) -> Self {
        Self {
            payload: Box::new(Payload::capture(DiagnosticKind::Process, &bytes, None)),
        }
    }
}
macro_rules! payload_accessors {
    ($name:ident) => {
        impl $name {
            /// Retained private bytes. These may contain credentials.
            pub fn body_bytes(&self) -> &[u8] {
                &self.payload.body_bytes
            }
            /// How much of the original body is available.
            pub fn state(&self) -> PayloadState {
                self.payload.state
            }
            /// Original size when known.
            pub fn original_len(&self) -> Option<u64> {
                self.payload.original_len
            }
            /// Byte count actually observed before retention limits.
            pub fn observed_len(&self) -> u64 {
                self.payload.observed_len
            }
            /// Whether known bytes were omitted.
            pub fn is_truncated(&self) -> bool {
                self.payload.is_truncated()
            }
            /// Whether all bytes are available.
            pub fn is_body_complete(&self) -> bool {
                self.payload.is_body_complete()
            }
            /// Request the independently sanitized preview.
            pub fn safe_text_preview(&self) -> SafeTextPreview {
                self.payload.preview.clone()
            }
        }
    };
}
payload_accessors!(ResponseDiagnostic);
payload_accessors!(ProcessDiagnostic);

/// The bounded version supplied by the peer, if available.
pub struct VersionDiagnostic(Box<Payload>);
impl VersionDiagnostic {
    pub(crate) fn capture(value: Option<&str>, keys: Option<&[&str]>) -> Self {
        let payload = match value {
            Some(text) => {
                let mut payload = Payload::capture(DiagnosticKind::Version, text.as_bytes(), keys);
                if payload.state == PayloadState::Truncated {
                    payload.body_bytes = crate::internal::redact::truncate_utf8_prefix(
                        text,
                        payload.body_bytes.len(),
                    )
                    .0
                    .as_bytes()
                    .into();
                }
                payload
            }
            None => Payload::partial(
                DiagnosticKind::Version,
                &[],
                0,
                None,
                PayloadState::Unavailable,
            ),
        };
        Self(Box::new(payload))
    }
    /// Explicitly inspect the private version prefix.
    pub fn as_str(&self) -> Option<&str> {
        if self.state() == PayloadState::Unavailable {
            return None;
        }
        std::str::from_utf8(&self.0.body_bytes).ok()
    }
    /// Completeness of the version.
    pub fn state(&self) -> PayloadState {
        self.0.state
    }
    /// Request the independently sanitized preview.
    pub fn safe_text_preview(&self) -> SafeTextPreview {
        self.0.preview.clone()
    }
}

/// A private dependency failure with a deliberately narrow source chain.
pub struct OpaqueError(Box<OpaqueCause>);
struct OpaqueCause {
    category: ErrorCategory,
    kind: Option<TransportKind>,
    inner: Box<dyn std::error::Error + Send + Sync>,
    io_kind: Option<io::ErrorKind>,
    os: Option<io::Error>,
    pub(crate) retry: crate::internal::retry::RetryFacts,
}
impl OpaqueError {
    pub(crate) fn retry_facts(&self) -> &crate::internal::retry::RetryFacts {
        &self.0.retry
    }

    pub(crate) fn new(
        error: impl std::error::Error + Send + Sync + 'static,
        category: ErrorCategory,
    ) -> Self {
        let inner: Box<dyn std::error::Error + Send + Sync> = Box::new(error);
        let io = inner.downcast_ref::<io::Error>();
        Self(Box::new(OpaqueCause {
            category,
            kind: None,
            io_kind: io.map(io::Error::kind),
            os: None,
            inner,
            retry: Default::default(),
        }))
    }
    pub(crate) fn network(error: reqwest::Error, tls: bool) -> Self {
        let kind = if tls {
            TransportKind::Tls
        } else if error.is_timeout() {
            TransportKind::Timeout
        } else if error.is_connect() {
            TransportKind::Connect
        } else if error.is_body() {
            TransportKind::Body
        } else if error.is_request() {
            TransportKind::Request
        } else {
            TransportKind::Other
        };
        let (retry, io_kind, os) = crate::internal::retry::capture(&error);
        Self(Box::new(OpaqueCause {
            category: if tls {
                ErrorCategory::Security
            } else {
                ErrorCategory::Transport
            },
            kind: Some(kind),
            inner: Box::new(error.without_url()),
            io_kind,
            os,
            retry,
        }))
    }
    /// Classification independent of dependency versions.
    pub fn category(&self) -> ErrorCategory {
        self.0.category
    }
    /// Transport phase when this was a network failure.
    pub fn transport_kind(&self) -> Option<TransportKind> {
        self.0.kind
    }
    /// Observed I/O classification even for wrapped failures.
    pub fn io_error_kind(&self) -> Option<io::ErrorKind> {
        self.0.io_kind.or_else(|| self.io().map(io::Error::kind))
    }
    /// Numeric operating system error when available.
    pub fn raw_os_error(&self) -> Option<i32> {
        self.io()?.raw_os_error()
    }
    fn io(&self) -> Option<&io::Error> {
        self.0.os.as_ref().or_else(|| {
            self.0
                .inner
                .downcast_ref::<io::Error>()
                .and_then(pure_os_error)
        })
    }
}
impl std::error::Error for OpaqueError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.io().map(|e| e as _)
    }
}

/// A caller-owned failure, formatted without exposing its contents.
pub struct CallbackError(Box<dyn std::error::Error + Send + Sync>);
impl CallbackError {
    /// Preserve a persistence error for downcasting.
    pub fn new<E: std::error::Error + Send + Sync + 'static>(error: E) -> Self {
        Self(Box::new(error))
    }
}
impl std::error::Error for CallbackError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.0.as_ref())
    }
}
impl fmt::Display for CallbackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("The persistence callback failed.")
    }
}
impl fmt::Display for OpaqueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("An underlying operation failed.")
    }
}
use crate::internal::redact::private_debug;
private_debug!(
    ResponseDiagnostic,
    ProcessDiagnostic,
    ResponseReceipt,
    VersionDiagnostic,
    OpaqueError,
    CallbackError
);
/// Decide what to do after a failed call without exposing private evidence.
///
/// Check [`Self::is_outcome_unknown`] first. Keep the outer error for recovery
/// and use [`Self::operation_cause`] for diagnosis. A write can time out
/// after dispatch, so [`Self::is_timeout`] and [`Self::is_outcome_unknown`] can both be true.
///
/// Use [`Self::location`] and [`Self::stage`] to find the failing input or phase.
/// Keep raw diagnostics and the standard error source chain private.
/// See [error handling](https://github.com/AresJef/verysync-sidecar/blob/v0.3.0/docs/public/error-handling.md).
#[non_exhaustive]
pub enum Error {
    /// Correct the argument named by the location. Use the issue to distinguish missing input
    /// from a malformed or incompatible value.
    InvalidInput {
        /// Static validation detail.
        reason: &'static str,
        /// Specific failure.
        issue: InputIssue,
        /// Evidence at the point of failure.
        context: ErrorContext,
    },
    /// Compare the named resource with its limit. Reduce the request or choose a supported
    /// bound before trying again.
    LimitExceeded {
        /// Bounded resource.
        resource: LimitResource,
        /// Configured bound.
        limit: usize,
        /// Evidence at the point of failure.
        context: ErrorContext,
    },
    /// Inspect the failed safety rule. Restore trust or ownership before continuing.
    SafetyRejected {
        /// Safety check that failed.
        rule: SafetyRule,
        /// Evidence at the point of failure.
        context: ErrorContext,
    },
    /// Check the server name and trust chain for this endpoint. Keep certificate verification
    /// enabled.
    TlsCertificateRejected {
        /// The original URL-redacted management transport error.
        source: Box<Error>,
        /// Evidence at the point of failure.
        context: ErrorContext,
    },
    /// The directory lacks the expected ownership evidence. Use the original private state or a
    /// fresh directory.
    UnmanagedState {
        /// Evidence at the point of failure.
        context: ErrorContext,
    },
    /// The requested peer ID identifies this device. Select a remote device.
    LocalDeviceProtected {
        /// Evidence at the point of failure.
        context: ErrorContext,
    },
    /// Inspect the condition and refresh the target. A repeated request cannot establish a
    /// missing prerequisite.
    PreconditionFailed {
        /// Static validation detail.
        reason: &'static str,
        /// Required condition.
        condition: Precondition,
        /// Evidence at the point of failure.
        context: ErrorContext,
    },
    /// Wait for the current activity to finish. If the folder is paused, decide whether to
    /// resume it before requesting a scan.
    ScanNotIdle {
        /// Evidence at the point of failure.
        context: ErrorContext,
    },
    /// The folder is paused. Resume it only if the requested activity should run.
    FolderPaused {
        /// Exact requested folder, omitted from ordinary formatting.
        id: FolderId,
        /// Evidence at the point of failure.
        context: ErrorContext,
    },
    /// Check the folder’s current shares before selecting this peer.
    FolderPeerNotAssociated {
        /// Evidence at the point of failure.
        context: ErrorContext,
    },
    /// Refresh ignored folders for this device. The selected folder is absent.
    FolderNotIgnored {
        /// Evidence at the point of failure.
        context: ErrorContext,
    },
    /// Refresh ignored devices before trying to remove this entry.
    DeviceNotIgnored {
        /// Evidence at the point of failure.
        context: ErrorContext,
    },
    /// Review the device’s existing shares before removing its registration to ignore future
    /// offers.
    ConfiguredDeviceCannotBeIgnored {
        /// Existing configured identity, omitted from ordinary formatting.
        id: DeviceId,
        /// Evidence at the point of failure.
        context: ErrorContext,
    },
    /// Check the checkpoint issue and its binding to the output. Preserve the partial download
    /// until you choose to resume or discard it.
    DownloadCheckpointRejected {
        /// Specific failure.
        issue: crate::managed::CheckpointIssue,
        /// Underlying failure.
        source: Option<io::Error>,
        /// Evidence at the point of failure.
        context: ErrorContext,
    },
    /// Restore the named runtime service before starting more work.
    RuntimeUnavailable {
        /// Failure classification.
        kind: RuntimeUnavailableKind,
        /// Underlying failure.
        source: Option<OpaqueError>,
        /// Evidence at the point of failure.
        context: ErrorContext,
    },
    /// The worker stopped without a result. Check any effects already recorded before
    /// resubmitting work.
    TaskFailed {
        /// Underlying failure.
        source: Option<OpaqueError>,
        /// Evidence at the point of failure.
        context: ErrorContext,
    },
    /// Inspect the operation and underlying I/O kind privately. Check permissions and available
    /// storage.
    LocalIo {
        /// The credential-free operation name.
        operation: &'static str,
        /// The original I/O error, available for explicit diagnosis.
        source: std::io::Error,
        /// Evidence at the point of failure.
        context: ErrorContext,
    },
    /// The request or stored record could not be encoded. Check the input at the reported
    /// stage.
    EncodingFailed {
        /// Underlying failure.
        source: OpaqueError,
        /// Evidence at the point of failure.
        context: ErrorContext,
    },
    /// Preserve the operation evidence and report the unexpected internal state before
    /// continuing.
    InternalInvariant {
        /// Evidence at the point of failure.
        context: ErrorContext,
    },
    /// Check the artifact kind and trusted digest. Keep the rejected object out of use.
    InvalidArtifact {
        /// Static validation detail.
        reason: &'static str,
        /// Failure classification.
        kind: ArtifactKind,
        /// Underlying failure.
        source: Option<OpaqueError>,
        /// Evidence at the point of failure.
        context: ErrorContext,
    },
    /// Inspect the exit code and private process diagnostic. Confirm tree exit and state
    /// release before reusing the directory.
    ManagedProcessExited {
        /// The credential-free stage that could not complete.
        operation: &'static str,
        /// Its actual normal exit code, absent for a signal termination.
        code: Option<i32>,
        /// Optional bounded private program output, omitted from Debug/Display.
        diagnostic: Option<ProcessDiagnostic>,
        /// Evidence at the point of failure.
        context: ErrorContext,
    },
    /// Inspect the managed operation’s stage and reason. Confirm ownership before attempting
    /// cleanup.
    ManagedFailure {
        /// A description excluding credentials and captured output.
        reason: &'static str,
        /// Evidence at the point of failure.
        context: ErrorContext,
    },
    /// Check the host store for a partial checkpoint and retain the original operation
    /// evidence.
    CallbackFailed {
        /// Failure classification.
        kind: CallbackKind,
        /// Underlying failure.
        source: CallbackError,
        /// Evidence at the point of failure.
        context: ErrorContext,
    },
    /// The persistence hook unwound. Inspect its last durable record before resuming.
    CallbackPanicked {
        /// Failure classification.
        kind: CallbackKind,
        /// Evidence at the point of failure.
        context: ErrorContext,
    },
    /// Check the transport kind against the platform and enabled features before connecting.
    UnsupportedTransport {
        /// Failure classification.
        kind: UnsupportedTransportKind,
        /// Evidence at the point of failure.
        context: ErrorContext,
    },
    /// Compare the reported version with the verified v2.33.2 baseline before choosing a
    /// program.
    IncompatibleVersion {
        /// Private bounded version evidence. Use the sanitized preview for display.
        actual: VersionDiagnostic,
        /// Evidence at the point of failure.
        context: ErrorContext,
    },
    /// The catalog has no entry for that version. Choose a listed release or verify a local
    /// executable.
    UnlistedProgramVersion {
        /// Evidence at the point of failure.
        context: ErrorContext,
    },
    /// Choose a listed OS, architecture and build combination. Selection makes no fallback
    /// guess.
    UnsupportedProgramTarget {
        /// Explicit requested tuple; no host-based fallback was applied.
        target: crate::ProgramTarget,
        /// Evidence at the point of failure.
        context: ErrorContext,
    },
    /// Inspect dispatch and reply evidence. Only consider retrying an eligible idempotent read.
    Transport {
        /// The operation that failed.
        operation: &'static str,
        /// The underlying transport error, without its request URL.
        source: OpaqueError,
        /// Evidence at the point of failure.
        context: ErrorContext,
    },
    /// Inspect the HTTP status and body completeness before acting on the reply.
    Http {
        /// Status and body, with the body excluded from debug output.
        response: ResponseDiagnostic,
        /// Evidence at the point of failure.
        context: ErrorContext,
    },
    /// VerySync reported an application failure. Inspect the operation and response even if
    /// HTTP succeeded.
    Api {
        /// The operation whose response contained the failure envelope.
        operation: &'static str,
        /// Exact status and bounded error body, omitted from ordinary logs.
        response: ResponseDiagnostic,
        /// Evidence at the point of failure.
        context: ErrorContext,
    },
    /// Check the response issue and retained evidence. A malformed reply cannot rule out a
    /// completed write.
    InvalidResponse {
        /// The operation whose response could not be decoded.
        operation: &'static str,
        /// Status and body, with the body excluded from debug output.
        response: Option<ResponseDiagnostic>,
        /// Failed validation.
        issue: ResponseIssue,
        /// Underlying decoding failure when available.
        source: Option<OpaqueError>,
        /// Evidence at the point of failure.
        context: ErrorContext,
    },
    /// Read current state. A new observation cannot recover a missing transition.
    ObservationLost {
        /// Specific failure.
        issue: ObservationIssue,
        /// Evidence at the point of failure.
        context: ErrorContext,
    },
    /// Read the stored ignore rules before editing again. Some submitted rules may already be
    /// present.
    IgnorePatternsRejected {
        /// Actual returned state and private parser diagnostic, hidden in Debug.
        snapshot: Box<crate::IgnoreSnapshot>,
        /// Evidence at the point of failure.
        context: ErrorContext,
    },
    /// Inspect the account service code separately from the HTTP status.
    OfficialAccountRejected {
        /// Exact native signed error code, including future codes.
        code: i64,
        /// Bounded private native envelope, excluded from ordinary formatting.
        response: ResponseDiagnostic,
        /// Evidence at the point of failure.
        context: ErrorContext,
    },
    /// The deadline elapsed. Check for an uncertain write before starting another request.
    Timeout {
        /// The operation that timed out.
        operation: &'static str,
        /// Network timeout source, absent for a local timer.
        source: Option<OpaqueError>,
        /// Evidence at the point of failure.
        context: ErrorContext,
    },
    /// Waiting stopped at the caller’s request. Verify any dispatched work independently.
    Cancelled {
        /// Operation in progress.
        operation: &'static str,
        /// Evidence at the point of failure.
        context: ErrorContext,
    },
    /// Check the credentials for the selected endpoint and inspect the returned status.
    Authentication {
        /// The HTTP authentication status.
        status: u16,
        /// Evidence at the point of failure.
        context: ErrorContext,
    },
    /// Verify that the authenticated caller may perform this action on the target.
    AccessDenied {
        /// Exact status and bounded body, omitted from ordinary Debug/Display.
        response: ResponseDiagnostic,
        /// Evidence at the point of failure.
        context: ErrorContext,
    },
    /// Check the sharing key and its permissions on this instance.
    ShareKeyRejected {
        /// Bounded original rejection payload, omitted from ordinary formatting.
        response: ResponseDiagnostic,
        /// Evidence at the point of failure.
        context: ErrorContext,
    },
    /// Check entitlement for this operation. The native license code is separate from the HTTP
    /// status.
    LicenseRequired {
        /// Actual engine rejection code: 3000 for Pro or 3001 for Local-API.
        code: i64,
        /// Original bounded response, hidden from ordinary formatting.
        response: ResponseDiagnostic,
        /// Evidence at the point of failure.
        context: ErrorContext,
    },
    /// Preserve this outer error and the receipt. Read the affected state before deciding what
    /// to do, even when the underlying cause is a timeout. Never replay the write blindly.
    MutationOutcomeUnknown {
        /// The attempted operation, without arguments or credentials.
        operation: &'static str,
        /// The bounded, credential-safe underlying failure.
        source: Box<Error>,
        /// Evidence at the point of failure.
        context: ErrorContext,
    },
    /// Stop writes and compare the actual device ID with a trusted record for the endpoint.
    IdentityMismatch {
        /// The identity supplied by the caller.
        expected: DeviceId,
        /// The identity returned by the authenticated target.
        actual: DeviceId,
        /// Evidence at the point of failure.
        context: ErrorContext,
    },
    /// Verify the folder ID and device. The reply identified a different folder.
    FolderIdentityMismatch {
        /// Requested opaque identifier, omitted from ordinary formatting.
        expected: FolderId,
        /// Actual response identifier, omitted from ordinary formatting.
        actual: FolderId,
        /// Evidence at the point of failure.
        context: ErrorContext,
    },
    /// Read the changed state again and rebuild the proposed operation against it.
    StateChanged {
        /// Failure classification.
        kind: ChangeKind,
        /// Evidence at the point of failure.
        context: ErrorContext,
    },
    /// Inspect the existing destination or choose another one. No replacement was requested.
    ResourceAlreadyExists {
        /// Evidence at the point of failure.
        context: ErrorContext,
    },
    /// Inspect the existing folder registration before selecting a new ID. No registration was
    /// submitted.
    FolderAlreadyExists {
        /// The existing opaque identifier.
        id: FolderId,
        /// Evidence at the point of failure.
        context: ErrorContext,
    },
    /// Review the folder already using this path. No registration was submitted.
    FolderPathAlreadyConfigured {
        /// The existing configuration using that path string.
        id: FolderId,
        /// Evidence at the point of failure.
        context: ErrorContext,
    },
    /// Review the existing peer before adding it again. No registration was submitted.
    DeviceAlreadyExists {
        /// Existing identity, omitted from ordinary formatting.
        id: DeviceId,
        /// Evidence at the point of failure.
        context: ErrorContext,
    },
    /// Check the existing share on the selected device. No duplicate share was requested.
    ShareAlreadyConfigured {
        /// Actual existing local registration ID.
        id: FolderId,
        /// Evidence at the point of failure.
        context: ErrorContext,
    },
    /// Verify the current source version before starting a new download. Keep the staging ID
    /// for diagnosis.
    DownloadSourceChanged {
        /// Identifier of the retained private download.
        staging_id: crate::managed::DownloadStagingId,
        /// Body requests made by this attempt before detecting the change.
        data_requests: u32,
        /// Evidence at the point of failure.
        context: ErrorContext,
    },
    /// Inspect which lock is held. Wait for its owner to release the state or choose a separate
    /// directory.
    ManagedStateInUse {
        /// Which independently checked lock refused admission.
        lock: ManagedStateLock,
        /// Evidence at the point of failure.
        context: ErrorContext,
    },
    /// Check the device, storage location and path for the missing file or folder.
    ResourceNotFound {
        /// Evidence at the point of failure.
        context: ErrorContext,
    },
    /// Check the folder ID against registrations on the selected device.
    FolderNotFound {
        /// The requested opaque identifier.
        id: FolderId,
        /// Evidence at the point of failure.
        context: ErrorContext,
    },
    /// Check the peer ID against devices registered on this instance.
    DeviceNotFound {
        /// Explicit requested identity, omitted from ordinary formatting.
        id: DeviceId,
        /// Evidence at the point of failure.
        context: ErrorContext,
    },
    /// Refresh pending offers before deciding whether to accept or ignore one.
    PendingOfferNotFound {
        /// Evidence at the point of failure.
        context: ErrorContext,
    },
    /// Prepare the selected asset in this cache before resolving it offline.
    CacheMiss {
        /// Evidence at the point of failure.
        context: ErrorContext,
    },
    /// Check the requested version and platform against the releases offered by this upgrade
    /// source.
    UpgradeReleaseUnavailable {
        /// Actual bounded provider refusal; private bytes require explicit inspection.
        response: ResponseDiagnostic,
        /// Evidence at the point of failure.
        context: ErrorContext,
    },
}
pub(crate) fn require_runtime(context: ErrorContext) -> Result<()> {
    tokio::runtime::Handle::try_current()
        .map(drop)
        .map_err(|source| Error::RuntimeUnavailable {
            kind: RuntimeUnavailableKind::TokioRuntime,
            source: Some(OpaqueError::new(source, ErrorCategory::LocalSystem)),
            context,
        })
}

impl Error {
    pub(crate) fn invalid_input(reason: &'static str, context: ErrorContext) -> Self {
        Self::InvalidInput {
            issue: InputIssue::Format,
            reason,
            context,
        }
    }

    pub(crate) fn local_io(
        operation: &'static str,
        source: io::Error,
        context: ErrorContext,
    ) -> Self {
        // Never expose a wrapped dependency through the public I/O field.
        let source = if pure_os_error(&source).is_some() {
            source
        } else {
            source.kind().into()
        };
        Self::LocalIo {
            operation,
            source,
            context,
        }
    }

    pub(crate) fn task_failed(source: tokio::task::JoinError, context: ErrorContext) -> Self {
        Self::TaskFailed {
            source: Some(OpaqueError::new(source, ErrorCategory::LocalSystem)),
            context,
        }
    }

    fn context(&self) -> &ErrorContext {
        match self {
            Self::InvalidInput { context, .. }
            | Self::LimitExceeded { context, .. }
            | Self::SafetyRejected { context, .. }
            | Self::TlsCertificateRejected { context, .. }
            | Self::UnmanagedState { context, .. }
            | Self::LocalDeviceProtected { context, .. }
            | Self::PreconditionFailed { context, .. }
            | Self::ScanNotIdle { context, .. }
            | Self::FolderPaused { context, .. }
            | Self::FolderPeerNotAssociated { context, .. }
            | Self::FolderNotIgnored { context, .. }
            | Self::DeviceNotIgnored { context, .. }
            | Self::ConfiguredDeviceCannotBeIgnored { context, .. }
            | Self::DownloadCheckpointRejected { context, .. }
            | Self::RuntimeUnavailable { context, .. }
            | Self::TaskFailed { context, .. }
            | Self::LocalIo { context, .. }
            | Self::EncodingFailed { context, .. }
            | Self::InternalInvariant { context, .. }
            | Self::InvalidArtifact { context, .. }
            | Self::ManagedProcessExited { context, .. }
            | Self::ManagedFailure { context, .. }
            | Self::CallbackFailed { context, .. }
            | Self::CallbackPanicked { context, .. }
            | Self::UnsupportedTransport { context, .. }
            | Self::IncompatibleVersion { context, .. }
            | Self::UnlistedProgramVersion { context, .. }
            | Self::UnsupportedProgramTarget { context, .. }
            | Self::Transport { context, .. }
            | Self::Http { context, .. }
            | Self::Api { context, .. }
            | Self::InvalidResponse { context, .. }
            | Self::ObservationLost { context, .. }
            | Self::IgnorePatternsRejected { context, .. }
            | Self::OfficialAccountRejected { context, .. }
            | Self::Timeout { context, .. }
            | Self::Cancelled { context, .. }
            | Self::Authentication { context, .. }
            | Self::AccessDenied { context, .. }
            | Self::ShareKeyRejected { context, .. }
            | Self::LicenseRequired { context, .. }
            | Self::MutationOutcomeUnknown { context, .. }
            | Self::IdentityMismatch { context, .. }
            | Self::FolderIdentityMismatch { context, .. }
            | Self::StateChanged { context, .. }
            | Self::ResourceAlreadyExists { context, .. }
            | Self::FolderAlreadyExists { context, .. }
            | Self::FolderPathAlreadyConfigured { context, .. }
            | Self::DeviceAlreadyExists { context, .. }
            | Self::ShareAlreadyConfigured { context, .. }
            | Self::DownloadSourceChanged { context, .. }
            | Self::ManagedStateInUse { context, .. }
            | Self::ResourceNotFound { context, .. }
            | Self::FolderNotFound { context, .. }
            | Self::DeviceNotFound { context, .. }
            | Self::PendingOfferNotFound { context, .. }
            | Self::CacheMiss { context, .. }
            | Self::UpgradeReleaseUnavailable { context, .. } => context,
        }
    }
    fn context_mut(&mut self) -> &mut ErrorContext {
        match self {
            Self::InvalidInput { context, .. }
            | Self::LimitExceeded { context, .. }
            | Self::SafetyRejected { context, .. }
            | Self::TlsCertificateRejected { context, .. }
            | Self::UnmanagedState { context, .. }
            | Self::LocalDeviceProtected { context, .. }
            | Self::PreconditionFailed { context, .. }
            | Self::ScanNotIdle { context, .. }
            | Self::FolderPaused { context, .. }
            | Self::FolderPeerNotAssociated { context, .. }
            | Self::FolderNotIgnored { context, .. }
            | Self::DeviceNotIgnored { context, .. }
            | Self::ConfiguredDeviceCannotBeIgnored { context, .. }
            | Self::DownloadCheckpointRejected { context, .. }
            | Self::RuntimeUnavailable { context, .. }
            | Self::TaskFailed { context, .. }
            | Self::LocalIo { context, .. }
            | Self::EncodingFailed { context, .. }
            | Self::InternalInvariant { context, .. }
            | Self::InvalidArtifact { context, .. }
            | Self::ManagedProcessExited { context, .. }
            | Self::ManagedFailure { context, .. }
            | Self::CallbackFailed { context, .. }
            | Self::CallbackPanicked { context, .. }
            | Self::UnsupportedTransport { context, .. }
            | Self::IncompatibleVersion { context, .. }
            | Self::UnlistedProgramVersion { context, .. }
            | Self::UnsupportedProgramTarget { context, .. }
            | Self::Transport { context, .. }
            | Self::Http { context, .. }
            | Self::Api { context, .. }
            | Self::InvalidResponse { context, .. }
            | Self::ObservationLost { context, .. }
            | Self::IgnorePatternsRejected { context, .. }
            | Self::OfficialAccountRejected { context, .. }
            | Self::Timeout { context, .. }
            | Self::Cancelled { context, .. }
            | Self::Authentication { context, .. }
            | Self::AccessDenied { context, .. }
            | Self::ShareKeyRejected { context, .. }
            | Self::LicenseRequired { context, .. }
            | Self::MutationOutcomeUnknown { context, .. }
            | Self::IdentityMismatch { context, .. }
            | Self::FolderIdentityMismatch { context, .. }
            | Self::StateChanged { context, .. }
            | Self::ResourceAlreadyExists { context, .. }
            | Self::FolderAlreadyExists { context, .. }
            | Self::FolderPathAlreadyConfigured { context, .. }
            | Self::DeviceAlreadyExists { context, .. }
            | Self::ShareAlreadyConfigured { context, .. }
            | Self::DownloadSourceChanged { context, .. }
            | Self::ManagedStateInUse { context, .. }
            | Self::ResourceNotFound { context, .. }
            | Self::FolderNotFound { context, .. }
            | Self::DeviceNotFound { context, .. }
            | Self::PendingOfferNotFound { context, .. }
            | Self::CacheMiss { context, .. }
            | Self::UpgradeReleaseUnavailable { context, .. } => context,
        }
    }
    /// Choose a recovery path from the outer error, preserving uncertain writes.
    pub fn category(&self) -> ErrorCategory {
        match self {
            Self::InvalidInput { .. } => ErrorCategory::Input,
            Self::LimitExceeded { .. } => ErrorCategory::Limit,
            Self::SafetyRejected { .. } => ErrorCategory::Security,
            Self::TlsCertificateRejected { .. } => ErrorCategory::Security,
            Self::UnmanagedState { .. } => ErrorCategory::Security,
            Self::LocalDeviceProtected { .. } => ErrorCategory::Security,
            Self::PreconditionFailed { .. } => ErrorCategory::Precondition,
            Self::ScanNotIdle { .. } => ErrorCategory::Precondition,
            Self::FolderPaused { .. } => ErrorCategory::Precondition,
            Self::FolderPeerNotAssociated { .. } => ErrorCategory::Precondition,
            Self::FolderNotIgnored { .. } => ErrorCategory::Precondition,
            Self::DeviceNotIgnored { .. } => ErrorCategory::Precondition,
            Self::ConfiguredDeviceCannotBeIgnored { .. } => ErrorCategory::Precondition,
            Self::DownloadCheckpointRejected { .. } => ErrorCategory::Precondition,
            Self::RuntimeUnavailable { .. } => ErrorCategory::LocalSystem,
            Self::TaskFailed { .. } => ErrorCategory::LocalSystem,
            Self::LocalIo { .. } => ErrorCategory::LocalSystem,
            Self::EncodingFailed { .. } => ErrorCategory::LocalSystem,
            Self::InternalInvariant { .. } => ErrorCategory::LocalSystem,
            Self::InvalidArtifact { .. } => ErrorCategory::LocalSystem,
            Self::ManagedProcessExited { .. } => ErrorCategory::LocalSystem,
            Self::ManagedFailure { .. } => ErrorCategory::LocalSystem,
            Self::CallbackFailed { .. } => ErrorCategory::Callback,
            Self::CallbackPanicked { .. } => ErrorCategory::Callback,
            Self::UnsupportedTransport { .. } => ErrorCategory::Compatibility,
            Self::IncompatibleVersion { .. } => ErrorCategory::Compatibility,
            Self::UnlistedProgramVersion { .. } => ErrorCategory::Compatibility,
            Self::UnsupportedProgramTarget { .. } => ErrorCategory::Compatibility,
            Self::Transport { .. } => ErrorCategory::Transport,
            Self::Http { .. } => ErrorCategory::Transport,
            Self::Api { .. } => ErrorCategory::Transport,
            Self::InvalidResponse { .. } => ErrorCategory::Transport,
            Self::ObservationLost { .. } => ErrorCategory::Transport,
            Self::IgnorePatternsRejected { .. } => ErrorCategory::Transport,
            Self::OfficialAccountRejected { .. } => ErrorCategory::Transport,
            Self::Timeout { .. } => ErrorCategory::Timeout,
            Self::Cancelled { .. } => ErrorCategory::Cancelled,
            Self::Authentication { .. } => ErrorCategory::Authentication,
            Self::AccessDenied { .. } => ErrorCategory::Authentication,
            Self::ShareKeyRejected { .. } => ErrorCategory::Authentication,
            Self::LicenseRequired { .. } => ErrorCategory::License,
            Self::MutationOutcomeUnknown { .. } => ErrorCategory::OutcomeUnknown,
            Self::IdentityMismatch { .. } => ErrorCategory::Conflict,
            Self::FolderIdentityMismatch { .. } => ErrorCategory::Conflict,
            Self::StateChanged { .. } => ErrorCategory::Conflict,
            Self::ResourceAlreadyExists { .. } => ErrorCategory::Conflict,
            Self::FolderAlreadyExists { .. } => ErrorCategory::Conflict,
            Self::FolderPathAlreadyConfigured { .. } => ErrorCategory::Conflict,
            Self::DeviceAlreadyExists { .. } => ErrorCategory::Conflict,
            Self::ShareAlreadyConfigured { .. } => ErrorCategory::Conflict,
            Self::DownloadSourceChanged { .. } => ErrorCategory::Conflict,
            Self::ManagedStateInUse { .. } => ErrorCategory::Conflict,
            Self::ResourceNotFound { .. } => ErrorCategory::NotFound,
            Self::FolderNotFound { .. } => ErrorCategory::NotFound,
            Self::DeviceNotFound { .. } => ErrorCategory::NotFound,
            Self::PendingOfferNotFound { .. } => ErrorCategory::NotFound,
            Self::CacheMiss { .. } => ErrorCategory::NotFound,
            Self::UpgradeReleaseUnavailable { .. } => ErrorCategory::NotFound,
        }
    }
}
impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::InvalidInput { .. } => "The supplied value cannot be used.",
            Self::LimitExceeded { .. } => "The operation exceeded its configured limit.",
            Self::SafetyRejected { .. } => "The operation failed a safety check.",
            Self::TlsCertificateRejected { .. } => "The selected endpoint's HTTPS certificate could not be verified. Check the address and trust settings before trying again.",
            Self::UnmanagedState { .. } => "The selected state directory is not recognized as belonging to this library. Use the original managed directory or a separate directory for a new instance.",
            Self::LocalDeviceProtected { .. } => "This operation changes a remote device. The selected ID belongs to the local device.",
            Self::PreconditionFailed { .. } => "A required condition was not met.",
            Self::ScanNotIdle { .. } => "The folder is not ready for a new scan. Check its status on the selected device. If it is paused, resume it only when you want scanning to continue. If it is busy, wait for the current activity to finish.",
            Self::FolderPaused { .. } => "This operation needs a running folder. The selected folder is paused.",
            Self::FolderPeerNotAssociated { .. } => "The selected folder is not shared with this device. Check the folder's sharing settings.",
            Self::FolderNotIgnored { .. } => "This folder is not on the ignore list for the selected device.",
            Self::DeviceNotIgnored { .. } => "This device is not on the ignore list.",
            Self::ConfiguredDeviceCannotBeIgnored { .. } => "The device is already registered. Review its shares and existing registration before deciding whether to remove it and ignore future offers.",
            Self::DownloadCheckpointRejected { issue, .. } => return fmt::Display::fmt(issue, formatter),
            Self::RuntimeUnavailable { .. } => "A required runtime service is unavailable.",
            Self::TaskFailed { .. } => "The background task stopped before returning its result.",
            Self::LocalIo { .. } => "A local file or system operation failed.",
            Self::EncodingFailed { .. } => "The operation data could not be encoded.",
            Self::InternalInvariant { .. } => "The operation reached an inconsistent internal state.",
            Self::InvalidArtifact { .. } => "The selected artifact failed verification.",
            Self::ManagedProcessExited { .. } => "The managed VerySync program exited.",
            Self::ManagedFailure { .. } => "The managed VerySync operation could not be completed.",
            Self::CallbackFailed { .. } => "The persistence callback failed.",
            Self::CallbackPanicked { .. } => "The persistence callback panicked.",
            Self::UnsupportedTransport { .. } => "This build cannot use the selected transport.",
            Self::IncompatibleVersion { .. } => "The selected VerySync version is outside the verified range.",
            Self::UnlistedProgramVersion { .. } => "The selected program version has no verified download in the catalog. Select a listed version or verify a local program explicitly.",
            Self::UnsupportedProgramTarget { .. } => "The catalog has no verified download for the selected system, processor and build. Review the supported targets.",
            Self::Transport { .. } => "The connection did not complete the request.",
            Self::Http { response, .. } =>
                return write!(formatter, "The request failed with HTTP {}. Check the service that received the request.", response.status()),
            Self::Api { .. } => "VerySync reported a problem with the request.",
            Self::InvalidResponse { .. } => "The reply could not be read.",
            Self::ObservationLost { .. } => "The operation can no longer be tracked. Read the current state.",
            Self::IgnorePatternsRejected { .. } => "VerySync rejected one or more ignore rules. Some rules may already be stored. Read the current rules before editing or restoring them.",
            Self::OfficialAccountRejected { code, .. } =>
                return write!(formatter, "VerySync reported a problem with the account request (code {code}). Check the account service before trying again."),
            Self::Timeout { .. } => "The operation exceeded its time limit.",
            Self::Cancelled { .. } => "You stopped waiting for VerySync. Check the last confirmed state.",
            Self::Authentication { status, .. } =>
                return write!(formatter, "VerySync declined authentication (HTTP {status}). Verify the credentials for the selected instance."),
            Self::AccessDenied { response, .. } =>
                return write!(formatter, "VerySync declined access (HTTP {}). Check the credentials and permissions for this request.", response.status()),
            Self::ShareKeyRejected { .. } => "VerySync declined the sharing key. Check the key and the permissions it grants on the selected instance.",
            Self::LicenseRequired { code, .. } => {
                let access = match code {
                    3000 => "VerySync Pro",
                    3001 => "permission to use this VerySync Local-API feature",
                    _ => "a VerySync feature license",
                };
                return write!(formatter, "This operation requires {access} (code {code}). Check the license on the selected instance.");
            }
            Self::MutationOutcomeUnknown { operation, .. } =>
                return explain_unknown_outcome(formatter, operation),
            Self::IdentityMismatch { .. } => "The connected device did not match the expected device. Verify the endpoint and device ID before making changes.",
            Self::FolderIdentityMismatch { .. } => "VerySync returned a different folder from the one requested. Verify the selected folder and device.",
            Self::StateChanged { .. } => "The state changed during the operation. Read it again before continuing.",
            Self::ResourceAlreadyExists { .. } => "The destination already exists. VerySync received no request to replace it. Choose another destination or review the existing file.",
            Self::FolderAlreadyExists { .. } => "This folder ID is already registered. No new registration was requested.",
            Self::FolderPathAlreadyConfigured { .. } => "The selected path is already registered. No new registration was requested.",
            Self::DeviceAlreadyExists { .. } => "This device is already registered. No new registration was requested.",
            Self::ShareAlreadyConfigured { .. } => "This share is already registered on the selected device. No new registration was requested.",
            Self::DownloadSourceChanged { .. } => "The source file changed. Check the selected version before preparing another download.",
            Self::ManagedStateInUse { lock, .. } => match lock {
                ManagedStateLock::LibraryLease => "Another library operation is using the selected state directory. Wait for that operation to finish or choose a separate directory.",
                ManagedStateLock::EngineLock => "A VerySync process is using the selected state directory. Verify which instance owns it before taking any action.",
            },
            Self::ResourceNotFound { .. } => "VerySync could not find the selected file or folder. Check the selected device, storage location and path.",
            Self::FolderNotFound { .. } => "The selected folder is not registered on this device. Check the device and folder ID.",
            Self::DeviceNotFound { .. } => "The selected device is not registered on this instance. Check the device ID.",
            Self::PendingOfferNotFound { .. } => "The selected offer is no longer available. Refresh the list of pending offers.",
            Self::CacheMiss { .. } => "The selected VerySync version is missing from the offline cache. Prepare that version before running offline.",
            Self::UpgradeReleaseUnavailable { .. } => "The upgrade source has no program that matches the requested version and target. Check the version and platform in the upgrade source.",
        };
        formatter.write_str(message)
    }
}
fn explain_unknown_outcome(formatter: &mut fmt::Formatter<'_>, operation: &str) -> fmt::Result {
    let message = match operation {
        "log in to native GUI" | "reconcile native GUI authentication" =>
            "VerySync may have signed you in. Check for an existing session on the selected instance before trying again.",
        "log out native GUI session" =>
            "VerySync may have ended the session. Check whether the session still works before trying again.",
        "set local GUI credentials" =>
            "VerySync may have changed the sign-in settings. Check the selected instance before trying again.",
        "rotate management API key" | "reconcile management API key rotation" =>
            "VerySync may have replaced the API key. Check which key works on the selected instance before requesting another change.",
        "upload file resource" | "write existing resource text" =>
            "The destination file may have changed. Compare its contents with your source on the selected device before trying again.",
        "move resource" | "copy resource" =>
            "Some files may have changed. Check the source and destination on the selected device before trying again.",
        "delete resource" =>
            "Some or all of the selected files may have been removed. Check what remains on the selected device before requesting another deletion.",
        "create resource directory" =>
            "The folder may already exist. Check the selected destination on the device before trying again.",
        "read back unregistered folder" =>
            "The original device acknowledged the request to unregister the folder. We could not confirm whether the folder is still registered. Check the folder list on that device before sending another removal request.",
        "restore archived directory versions" | "restore explicit file versions" =>
            "The restore may have written some files. Check the destination on the selected device and preserve any files you still need before trying again.",
        GRACEFUL_SHUTDOWN_OPERATION =>
            "VerySync may have stopped. Check whether the selected instance is still running before sending another shutdown request.",
        "request native restart" | "validate native restart acknowledgement" =>
            "VerySync may have stopped or restarted. Check whether the selected instance is running before sending another request.",
        "request server-selected upgrade" | "upload fixed kernel upgrade" | "run kernel CLI upgrade" =>
            "The upgrade may have started. Check the installed version and running program before trying again.",
        _ => "The request outcome is unknown. Check the affected state before trying again.",
    };
    formatter.write_str(message)
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Error({self})")
    }
}
impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::LocalIo { source, .. }
            | Self::DownloadCheckpointRejected {
                source: Some(source),
                ..
            } => pure_os_error(source).map(|e| e as _),
            Self::CallbackFailed { source, .. } => Some(source.0.as_ref()),
            Self::MutationOutcomeUnknown { source, .. }
            | Self::TlsCertificateRejected { source, .. } => Some(source.as_ref()),
            _ => self.opaque().map(|e| e as _),
        }
    }
}
impl Error {
    fn opaque(&self) -> Option<&OpaqueError> {
        match self {
            Self::Transport { source, .. } | Self::EncodingFailed { source, .. } => Some(source),
            Self::Timeout { source, .. }
            | Self::InvalidArtifact { source, .. }
            | Self::TaskFailed { source, .. }
            | Self::RuntimeUnavailable { source, .. }
            | Self::InvalidResponse { source, .. } => source.as_ref(),
            _ => None,
        }
    }
    /// Find the public entry and, when known, the offending argument, field or item.
    pub fn location(&self) -> &ErrorLocation {
        self.context()
            .evidence()
            .detail
            .as_ref()
            .unwrap_or(self.context().location)
    }
    /// Operation phase where progress stopped.
    pub fn stage(&self) -> ErrorStage {
        self.context().stage
    }
    // Each wrapper can have its own observation. Use the nearest explicit
    // evidence before inferring anything from the underlying diagnostic.
    fn observations(&self) -> impl Iterator<Item = &Evidence> {
        std::iter::successors(Some(self), |error| match error {
            Self::MutationOutcomeUnknown { source, .. } => Some(source.as_ref()),
            _ => None,
        })
        .map(|error| error.context().evidence())
    }

    /// Check whether work was handed off. Missing evidence does not prove non-submission.
    pub fn dispatch(&self) -> Option<OperationDispatch> {
        self.observations().find_map(|e| e.dispatch).or_else(|| {
            if self.http_status().is_some() {
                Some(OperationDispatch::Dispatched)
            } else if self.is_outcome_unknown() {
                Some(OperationDispatch::PossiblyDispatched)
            } else {
                None
            }
        })
    }
    /// Check status and reply completion independently of how much diagnostic text was kept.
    pub fn reply(&self) -> Option<OperationReply> {
        self.observations().find_map(|e| e.reply).or_else(|| {
            let status = self.http_status()?;
            Some(OperationReply::http(
                Some(status),
                matches!(self.operation_cause(), Self::Authentication { .. })
                    || self
                        .response()
                        .is_some_and(|r| r.state() != PayloadState::Incomplete),
            ))
        })
    }
    /// True for an outer `MutationOutcomeUnknown`. Reconcile the write before considering another.
    pub fn is_outcome_unknown(&self) -> bool {
        matches!(self, Self::MutationOutcomeUnknown { .. })
    }
    /// Borrow the cause beneath uncertain-write wrappers, or this error when unwrapped.
    pub fn operation_cause(&self) -> &Self {
        crate::operation_summary::operation_cause(self)
    }
    /// A transient network failure for an idempotent read only. Never retry a write based on this.
    pub fn is_transient_read_error(&self) -> bool {
        self.http_status().is_none_or(|s| s < 400) && crate::internal::retry::transient_read(self)
    }
    /// Whether the peer refused authentication, access or a required license.
    pub fn is_access_refused(&self) -> bool {
        crate::operation_summary::access_refused(self)
    }
    /// True when the underlying cause is `Timeout`, including inside an uncertain write.
    pub fn is_timeout(&self) -> bool {
        matches!(self.operation_cause(), Self::Timeout { .. })
    }
    /// True for an underlying `Cancelled`. The device may still be working.
    pub fn is_cancelled(&self) -> bool {
        matches!(self.operation_cause(), Self::Cancelled { .. })
    }
    /// True when the underlying persistence callback panicked, even inside an uncertain write.
    pub fn is_callback_panic(&self) -> bool {
        matches!(self.operation_cause(), Self::CallbackPanicked { .. })
    }
    /// Return the observed HTTP status, if any. Headers can arrive before a body fails.
    pub fn http_status(&self) -> Option<u16> {
        let cause = self.operation_cause();
        self.observations()
            .find_map(|e| e.observed_status)
            .or_else(|| match cause {
                Self::Authentication { status, .. } => Some(*status),
                _ => cause.response().map(ResponseDiagnostic::status),
            })
    }
    /// Bounded original response evidence.
    pub fn response(&self) -> Option<&ResponseDiagnostic> {
        match self.operation_cause() {
            Self::InvalidResponse { response, .. } => response.as_ref(),
            Self::AccessDenied { response, .. }
            | Self::Http { response, .. }
            | Self::Api { response, .. }
            | Self::LicenseRequired { response, .. }
            | Self::OfficialAccountRejected { response, .. }
            | Self::ShareKeyRejected { response, .. }
            | Self::UpgradeReleaseUnavailable { response, .. } => Some(response),
            _ => None,
        }
    }
    /// Bounded original process output.
    pub fn process_diagnostic(&self) -> Option<&ProcessDiagnostic> {
        match self.operation_cause() {
            Self::ManagedProcessExited { diagnostic, .. } => diagnostic.as_ref(),
            _ => None,
        }
    }
    /// An I/O leaf with no wrapped third-party payload.
    pub fn io_error(&self) -> Option<&io::Error> {
        match self.operation_cause() {
            Self::LocalIo { source, .. }
            | Self::DownloadCheckpointRejected {
                source: Some(source),
                ..
            } => pure_os_error(source),
            cause => cause.opaque()?.io(),
        }
    }
    /// Secondary failure encountered while collecting evidence.
    pub fn secondary_error(&self) -> Option<&Self> {
        self.context().evidence().secondary_error.as_deref()
    }
    /// Stable operation diagnostic classification.
    pub fn diagnostic_cause(&self) -> OperationDiagnosticCause {
        OperationDiagnosticCause::from_error(self)
    }
    pub(crate) fn observed(mut self, status: Option<u16>, complete: bool) -> Self {
        if let Some(status) = status {
            let context = self
                .context_mut()
                .evidence
                .get_or_insert_with(Default::default);
            context.observed_status = Some(status);
            context.reply = Some(OperationReply::http(Some(status), complete));
            context.dispatch = Some(OperationDispatch::Dispatched);
        }
        self
    }
    pub(crate) fn secondary(mut self, error: Option<Self>) -> Self {
        self.context_mut()
            .evidence
            .get_or_insert_with(Default::default)
            .secondary_error = error.map(Box::new);
        self
    }
}
/// Result of a control operation.
pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod contracts {
    use super::*;
    use std::error::Error as _;

    const SECRET: &str = "private-synthetic-value";
    fn context() -> ErrorContext {
        context!("Client::raw_request", Receive, Some("request"))
    }
    fn response() -> ResponseDiagnostic {
        ResponseDiagnostic::new(403, SECRET)
    }
    fn opaque() -> OpaqueError {
        OpaqueError::new(io::Error::other(SECRET), ErrorCategory::Transport)
    }
    fn timeout() -> Error {
        Error::Timeout {
            operation: SECRET,
            source: None,
            context: context(),
        }
    }

    #[test]
    fn every_failure_has_a_category_and_private_formatting() -> Result<()> {
        use crate::releases::{BuildVariant, ProgramArchitecture, ProgramOs};
        let device = DeviceId::parse(&["AAAAAAA"; 8].join("-"))?;
        let folder = FolderId::parse(SECRET)?;
        let cases = [
            (
                Error::InvalidInput {
                    reason: SECRET,
                    issue: InputIssue::Format,
                    context: context(),
                },
                ErrorCategory::Input,
            ),
            (
                Error::LimitExceeded {
                    resource: LimitResource::ResponseBodyBytes,
                    limit: 1,
                    context: context(),
                },
                ErrorCategory::Limit,
            ),
            (
                Error::SafetyRejected {
                    rule: SafetyRule::UnsafePath,
                    context: context(),
                },
                ErrorCategory::Security,
            ),
            (
                Error::TlsCertificateRejected {
                    source: Box::new(timeout()),
                    context: context(),
                },
                ErrorCategory::Security,
            ),
            (
                Error::UnmanagedState { context: context() },
                ErrorCategory::Security,
            ),
            (
                Error::LocalDeviceProtected { context: context() },
                ErrorCategory::Security,
            ),
            (
                Error::PreconditionFailed {
                    reason: SECRET,
                    condition: Precondition::BindingMismatch,
                    context: context(),
                },
                ErrorCategory::Precondition,
            ),
            (
                Error::ScanNotIdle { context: context() },
                ErrorCategory::Precondition,
            ),
            (
                Error::FolderPaused {
                    id: folder.clone(),
                    context: context(),
                },
                ErrorCategory::Precondition,
            ),
            (
                Error::FolderPeerNotAssociated { context: context() },
                ErrorCategory::Precondition,
            ),
            (
                Error::FolderNotIgnored { context: context() },
                ErrorCategory::Precondition,
            ),
            (
                Error::DeviceNotIgnored { context: context() },
                ErrorCategory::Precondition,
            ),
            (
                Error::ConfiguredDeviceCannotBeIgnored {
                    id: device.clone(),
                    context: context(),
                },
                ErrorCategory::Precondition,
            ),
            (
                Error::DownloadCheckpointRejected {
                    issue: crate::managed::CheckpointIssue::Missing,
                    source: None,
                    context: context(),
                },
                ErrorCategory::Precondition,
            ),
            (
                Error::RuntimeUnavailable {
                    kind: RuntimeUnavailableKind::Entropy,
                    source: None,
                    context: context(),
                },
                ErrorCategory::LocalSystem,
            ),
            (
                Error::TaskFailed {
                    source: None,
                    context: context(),
                },
                ErrorCategory::LocalSystem,
            ),
            (
                Error::LocalIo {
                    operation: SECRET,
                    source: io::Error::from_raw_os_error(28),
                    context: context(),
                },
                ErrorCategory::LocalSystem,
            ),
            (
                Error::EncodingFailed {
                    source: opaque(),
                    context: context(),
                },
                ErrorCategory::LocalSystem,
            ),
            (
                Error::InternalInvariant { context: context() },
                ErrorCategory::LocalSystem,
            ),
            (
                Error::InvalidArtifact {
                    reason: SECRET,
                    kind: ArtifactKind::Cache,
                    source: None,
                    context: context(),
                },
                ErrorCategory::LocalSystem,
            ),
            (
                Error::ManagedProcessExited {
                    operation: SECRET,
                    code: None,
                    diagnostic: None,
                    context: context(),
                },
                ErrorCategory::LocalSystem,
            ),
            (
                Error::ManagedFailure {
                    reason: SECRET,
                    context: context(),
                },
                ErrorCategory::LocalSystem,
            ),
            (
                Error::CallbackFailed {
                    kind: CallbackKind::ControlCheckpoint,
                    source: CallbackError::new(io::Error::other(SECRET)),
                    context: context(),
                },
                ErrorCategory::Callback,
            ),
            (
                Error::CallbackPanicked {
                    kind: CallbackKind::ControlCheckpoint,
                    context: context(),
                },
                ErrorCategory::Callback,
            ),
            (
                Error::UnsupportedTransport {
                    kind: UnsupportedTransportKind::TlsFeatureDisabled,
                    context: context(),
                },
                ErrorCategory::Compatibility,
            ),
            (
                Error::IncompatibleVersion {
                    actual: VersionDiagnostic::capture(Some(SECRET), None),
                    context: context(),
                },
                ErrorCategory::Compatibility,
            ),
            (
                Error::UnlistedProgramVersion { context: context() },
                ErrorCategory::Compatibility,
            ),
            (
                Error::UnsupportedProgramTarget {
                    target: crate::ProgramTarget::new(
                        ProgramOs::Linux,
                        ProgramArchitecture::Amd64,
                        BuildVariant::Standard,
                    ),
                    context: context(),
                },
                ErrorCategory::Compatibility,
            ),
            (
                Error::Transport {
                    operation: SECRET,
                    source: opaque(),
                    context: context(),
                },
                ErrorCategory::Transport,
            ),
            (
                Error::Http {
                    response: response(),
                    context: context(),
                },
                ErrorCategory::Transport,
            ),
            (
                Error::Api {
                    operation: SECRET,
                    response: response(),
                    context: context(),
                },
                ErrorCategory::Transport,
            ),
            (
                Error::InvalidResponse {
                    operation: SECRET,
                    response: None,
                    issue: ResponseIssue::Decode,
                    source: None,
                    context: context(),
                },
                ErrorCategory::Transport,
            ),
            (
                Error::ObservationLost {
                    issue: ObservationIssue::Connection,
                    context: context(),
                },
                ErrorCategory::Transport,
            ),
            (
                Error::IgnorePatternsRejected {
                    snapshot: Box::new(crate::IgnoreSnapshot {
                        patterns: None,
                        expanded_patterns: vec![],
                        parse_error: Some(SECRET.into()),
                        extra: Default::default(),
                    }),
                    context: context(),
                },
                ErrorCategory::Transport,
            ),
            (
                Error::OfficialAccountRejected {
                    code: 1,
                    response: response(),
                    context: context(),
                },
                ErrorCategory::Transport,
            ),
            (
                Error::Timeout {
                    operation: SECRET,
                    source: None,
                    context: context(),
                },
                ErrorCategory::Timeout,
            ),
            (
                Error::Cancelled {
                    operation: SECRET,
                    context: context(),
                },
                ErrorCategory::Cancelled,
            ),
            (
                Error::Authentication {
                    status: 1,
                    context: context(),
                },
                ErrorCategory::Authentication,
            ),
            (
                Error::AccessDenied {
                    response: response(),
                    context: context(),
                },
                ErrorCategory::Authentication,
            ),
            (
                Error::ShareKeyRejected {
                    response: response(),
                    context: context(),
                },
                ErrorCategory::Authentication,
            ),
            (
                Error::LicenseRequired {
                    code: 1,
                    response: response(),
                    context: context(),
                },
                ErrorCategory::License,
            ),
            (
                Error::MutationOutcomeUnknown {
                    operation: SECRET,
                    source: Box::new(timeout()),
                    context: context(),
                },
                ErrorCategory::OutcomeUnknown,
            ),
            (
                Error::IdentityMismatch {
                    expected: device.clone(),
                    actual: device.clone(),
                    context: context(),
                },
                ErrorCategory::Conflict,
            ),
            (
                Error::FolderIdentityMismatch {
                    expected: folder.clone(),
                    actual: folder.clone(),
                    context: context(),
                },
                ErrorCategory::Conflict,
            ),
            (
                Error::StateChanged {
                    kind: ChangeKind::Configuration,
                    context: context(),
                },
                ErrorCategory::Conflict,
            ),
            (
                Error::ResourceAlreadyExists { context: context() },
                ErrorCategory::Conflict,
            ),
            (
                Error::FolderAlreadyExists {
                    id: folder.clone(),
                    context: context(),
                },
                ErrorCategory::Conflict,
            ),
            (
                Error::FolderPathAlreadyConfigured {
                    id: folder.clone(),
                    context: context(),
                },
                ErrorCategory::Conflict,
            ),
            (
                Error::DeviceAlreadyExists {
                    id: device.clone(),
                    context: context(),
                },
                ErrorCategory::Conflict,
            ),
            (
                Error::ShareAlreadyConfigured {
                    id: folder.clone(),
                    context: context(),
                },
                ErrorCategory::Conflict,
            ),
            (
                Error::DownloadSourceChanged {
                    staging_id: crate::managed::DownloadStagingId::parse(&"a".repeat(32))?,
                    data_requests: 1,
                    context: context(),
                },
                ErrorCategory::Conflict,
            ),
            (
                Error::ManagedStateInUse {
                    lock: ManagedStateLock::LibraryLease,
                    context: context(),
                },
                ErrorCategory::Conflict,
            ),
            (
                Error::ResourceNotFound { context: context() },
                ErrorCategory::NotFound,
            ),
            (
                Error::FolderNotFound {
                    id: folder.clone(),
                    context: context(),
                },
                ErrorCategory::NotFound,
            ),
            (
                Error::DeviceNotFound {
                    id: device.clone(),
                    context: context(),
                },
                ErrorCategory::NotFound,
            ),
            (
                Error::PendingOfferNotFound { context: context() },
                ErrorCategory::NotFound,
            ),
            (
                Error::CacheMiss { context: context() },
                ErrorCategory::NotFound,
            ),
            (
                Error::UpgradeReleaseUnavailable {
                    response: response(),
                    context: context(),
                },
                ErrorCategory::NotFound,
            ),
        ];
        assert_eq!(cases.len(), 58);
        for (error, category) in cases {
            assert_eq!(error.category(), category);
            assert_eq!(error.location().entry(), "Client::raw_request");
            assert_eq!(error.location().parameter(), Some("request"));
            assert_eq!(error.stage(), ErrorStage::Receive);
            assert_eq!(
                error.dispatch(),
                if error.http_status().is_some() {
                    Some(OperationDispatch::Dispatched)
                } else if error.is_outcome_unknown() {
                    Some(OperationDispatch::PossiblyDispatched)
                } else {
                    None
                }
            );
            assert_eq!(
                error.diagnostic_cause(),
                OperationDiagnosticCause::from_error(&error)
            );
            assert!(!error.to_string().is_empty());
            assert!(!format!("{error} {error:#?}").contains(SECRET));
            assert!(!error.is_transient_read_error());
            assert_eq!(
                error.is_outcome_unknown(),
                category == ErrorCategory::OutcomeUnknown
            );
            assert_eq!(error.is_cancelled(), category == ErrorCategory::Cancelled);
            assert_eq!(
                error.is_callback_panic(),
                matches!(error, Error::CallbackPanicked { .. })
            );
        }
        Ok(())
    }
    #[test]
    fn io_leaf_and_caller_error_boundaries() {
        let hidden = opaque();
        assert!(hidden.source().is_none());
        let invalid = Error::LocalIo {
            operation: SECRET,
            source: io::Error::other(SECRET),
            context: context(),
        };
        assert!(invalid.io_error().is_none() && invalid.source().is_none());
        let error = Error::DownloadCheckpointRejected {
            issue: crate::managed::CheckpointIssue::Missing,
            source: Some(io::Error::from_raw_os_error(2)),
            context: context(),
        };
        assert_eq!(error.io_error().unwrap().raw_os_error(), Some(2));
        assert!(error.source().unwrap().is::<io::Error>());
        let error = Error::CallbackFailed {
            kind: CallbackKind::ControlCheckpoint,
            source: CallbackError::new(io::Error::other(SECRET)),
            context: context(),
        };
        assert_eq!(
            error
                .source()
                .unwrap()
                .downcast_ref::<io::Error>()
                .unwrap()
                .to_string(),
            SECRET
        );
        assert!(error.io_error().is_none());
        assert!(!error.is_transient_read_error());
    }

    #[test]
    fn public_locations_and_debug_do_not_reveal_private_inputs() -> Result<()> {
        use crate::raw::{RawMethod, RawRequest, RequestEffect};
        let error =
            RawRequest::new(RawMethod::Get, [SECRET, ".."], RequestEffect::ReadOnly).unwrap_err();
        assert_eq!(error.location().entry(), "RawRequest::new");
        assert_eq!(error.location().parameter(), Some("components"));
        assert_eq!(error.location().index(), Some(1));
        let invalid = crate::GuiCredentials::new(SECRET, "").unwrap_err();
        assert_eq!(invalid.location().parameter(), Some("password"));
        let endpoint =
            crate::ManagementEndpoint::http(&format!("https://example.invalid/{SECRET}"))?;
        let path = crate::TargetPath::remote(crate::PathStyle::Unix, SECRET).unwrap();
        let key = crate::ApiKey::new(SECRET)?;
        let credentials = crate::GuiCredentials::new(SECRET, SECRET)?;
        let options = crate::OperationOptions::new(
            crate::NonZeroTimeout::new(std::time::Duration::from_secs(1)).unwrap(),
        );
        let debug = format!(
            "{endpoint:?} {path:?} {key:?} {credentials:?} {options:?} {error:?} {invalid:?}"
        );
        assert!(debug.contains("[REDACTED]"));
        assert!(!debug.contains(SECRET));
        Ok(())
    }

    #[tokio::test]
    async fn shared_request_descriptions_never_select_a_raw_entry() {
        for description in [
            "raw management request",
            "execute raw Local-API request",
            "unrecognized operation",
            "read system status",
        ] {
            let request = || {
                ErrorContext::request(description, ErrorStage::Receive)
                    .location
                    .entry()
            };
            assert_ne!(request(), "Client::raw_request");
            at_entry!("AdminClient::request_pro_trial", async {
                assert_eq!(request(), "AdminClient::request_pro_trial");
                at_entry!("Client::system_status", async {
                    assert_eq!(request(), "AdminClient::request_pro_trial");
                })
                .await;
                caller_scope(async {
                    at_entry!("Client::raw_request", async {
                        assert_eq!(request(), "Client::raw_request");
                    })
                    .await;
                })
                .await;
            })
            .await;
        }
    }

    #[test]
    fn nested_unknown_outcomes_keep_the_nearest_observed_reply() {
        let wrap = |source| crate::client::mutation_error("write", true, source);
        let inner = wrap(timeout().observed(Some(503), false));
        let middle = wrap(inner).observed(Some(502), false);
        let outer = wrap(middle);
        assert_eq!(outer.http_status(), Some(502));
        assert_eq!(
            outer.reply(),
            Some(OperationReply::HttpHeaders { status: 502 })
        );
        assert_eq!(
            outer.operation_cause().reply(),
            Some(OperationReply::HttpHeaders { status: 503 })
        );
        assert_eq!(outer.dispatch(), Some(OperationDispatch::Dispatched));
        let truncated = wrap(Error::Http {
            response: ResponseDiagnostic::new(503, vec![b'x'; 5000]),
            context: context(),
        });
        assert_eq!(
            truncated.reply(),
            Some(OperationReply::HttpComplete { status: Some(503) })
        );
    }

    #[test]
    fn receipts_and_diagnostics_have_independent_retention() {
        let bytes = format!("{} {} {}", "x".repeat(504), SECRET, "y".repeat(9000));
        let receipt = ResponseReceipt::new(201, bytes.as_bytes().to_vec());
        assert_eq!(receipt.body_bytes(), bytes.as_bytes());
        let mut diagnostic =
            ResponseDiagnostic::capture(403, receipt.body_bytes(), Some(&["private", SECRET]));
        assert_eq!(diagnostic.body_bytes(), &receipt.body_bytes()[..4096]);
        let preview = diagnostic.safe_text_preview();
        assert!(!preview.as_str().contains("private"));
        assert!(preview.is_truncated());
        assert!(!format!("{receipt:?} {diagnostic:?} {preview:?}").contains(SECRET));
        diagnostic.retain(1);
        assert_eq!(diagnostic.original_len(), Some(bytes.len() as u64));
        assert_eq!(diagnostic.state(), PayloadState::Truncated);
        assert_eq!(diagnostic.observed_len(), bytes.len() as u64);
        let refused = Error::AccessDenied {
            response: diagnostic,
            context: context(),
        }
        .secondary(Some(timeout()));
        assert!(refused.is_access_refused());
        assert!(refused.secondary_error().unwrap().is_timeout());
        assert_eq!(
            refused.reply(),
            Some(OperationReply::HttpComplete { status: Some(403) })
        );
        assert_eq!(refused.response().unwrap().body_bytes(), b"x");
        let proxy =
            ResponseDiagnostic::capture(500, b"https://user:private@proxy.invalid", Some(&[]));
        assert_eq!(proxy.safe_text_preview().as_str(), "[REDACTED]");
    }

    #[tokio::test]
    async fn network_timeout_keeps_source_and_headers_while_local_timer_has_no_source() {
        let listener = crate::internal::test_net::bind_loopback_excluding_default_async()
            .await
            .unwrap();
        let request = reqwest::Client::builder()
            .no_proxy()
            .build()
            .unwrap()
            .get(format!("http://{}", listener.local_addr().unwrap()))
            .timeout(std::time::Duration::from_millis(100));
        let failure = request.send().await.unwrap_err();
        let error = crate::internal::http::transport_error("read status", failure);
        assert!(error.is_timeout() && error.is_transient_read_error());
        assert!(error.source().unwrap().is::<OpaqueError>());
        let denied = error.observed(Some(403), false);
        assert!(!denied.is_transient_read_error());
        assert_eq!(
            denied.reply(),
            Some(OperationReply::HttpHeaders { status: 403 })
        );
        let context = crate::OperationOptions::new(
            crate::NonZeroTimeout::new(std::time::Duration::from_millis(100)).unwrap(),
        )
        .start()
        .unwrap();
        let error = context
            .wait::<()>(context.deadline, "read status", async {
                crate::internal::http::note_headers(503);
                std::future::pending().await
            })
            .await
            .unwrap_err();
        assert!(error.is_timeout() && error.source().is_none());
        assert_eq!(error.http_status(), Some(503));
        assert!(!error.is_transient_read_error());
        let join = tokio::spawn(std::future::pending::<()>());
        join.abort();
        assert!(matches!(
            Error::task_failed(
                join.await.unwrap_err(),
                crate::error::context!("FilesClient::download_resource", Persist)
            ),
            Error::TaskFailed { .. }
        ));
    }
    #[tokio::test]
    async fn login_cancellation_preserves_refusal_and_a_single_secondary_error() -> Result<()> {
        use crate::GuiLoginPhase;
        for status in [401, 403] {
            let headers = crate::internal::http::ObservedHeaders::default();
            let (cancel, signal) = tokio::sync::watch::channel(false);
            let wait = crate::OperationOptions::new(
                crate::NonZeroTimeout::new(std::time::Duration::from_secs(1)).unwrap(),
            )
            .cancel_wait_on(signal)
            .start()?;
            let error = wait
                .wait::<()>(wait.deadline, "login", async {
                    headers.observe_headers(status);
                    cancel.send_replace(true);
                    std::future::pending().await
                })
                .await
                .unwrap_err();
            let failure = crate::GuiLoginError::interrupted(
                GuiLoginPhase::LoginOutcomeUnknown,
                &headers,
                error,
            );
            assert_eq!(failure.phase(), GuiLoginPhase::LoginRejected);
            assert!(!failure.session_may_have_been_issued());
            assert!(std::ptr::eq(
                failure.rejection_body_error().unwrap(),
                failure.cause().secondary_error().unwrap()
            ));
            let cause = Error::from(failure);
            assert_eq!(cause.reply(), Some(OperationReply::HttpHeaders { status }));
            assert!(cause.secondary_error().unwrap().is_cancelled());
            if status == 403 {
                assert_eq!(cause.response().unwrap().state(), PayloadState::Incomplete);
            } else {
                assert!(matches!(cause, Error::Authentication { status: 401, .. }));
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn checkpoint_callbacks_keep_borrows_and_original_errors() -> Result<()> {
        use std::time::Duration;
        let device = crate::DeviceId::parse(&["AAAAAAA"; 8].join("-"))?;
        let peer = crate::DeviceId::parse(&["BBBBBBB"; 8].join("-"))?;
        let mut receipt = crate::ControlOperationReceipt::for_device_removal(
            device.clone(),
            "v2.33.2",
            peer,
            None,
            context!("DevicesClient::prepare_removal", Validate, Some("mode")),
        )?;
        let mut calls = 0;
        {
            let mut sink = crate::operation::CheckpointSink::new(|_| {
                calls += 1;
                std::future::ready(SECRET.parse::<u8>().map(drop))
            });
            let failure = sink.persist(receipt.clone()).await.unwrap_err();
            assert!(failure.source().unwrap().is::<std::num::ParseIntError>());
        }
        assert_eq!(calls, 1);
        let mut panic_sink =
            crate::operation::CheckpointSink::new(|_| -> std::future::Ready<io::Result<()>> {
                panic!("private callback")
            });
        assert!(panic_sink
            .persist(receipt.clone())
            .await
            .unwrap_err()
            .is_callback_panic());
        let timeout = Duration::from_secs(1);
        let attempt = crate::upgrade_receipt::UpgradeAttempt::new(
            crate::UpgradeAction::ManagementArchive,
            device,
            timeout,
        )?;
        let options = crate::OperationOptions::new(crate::NonZeroTimeout::new(timeout).unwrap())
            .save_upgrade_checkpoints(|_| async { SECRET.parse::<u8>().map(drop) });
        let wait = options.clone().start()?;
        let failure = wait
            .save_upgrade(wait.deadline, || attempt.before_upload())
            .await
            .unwrap_err();
        assert!(failure.source().unwrap().is::<std::num::ParseIntError>());

        receipt.note_submission(
            crate::ControlSubmission::PossiblySubmitted,
            Some(403),
            Duration::ZERO,
        );
        let report = crate::ControlOperationResult {
            receipt,
            result: Ok(()),
        };
        for response in [
            response(),
            ResponseDiagnostic::new(403, vec![0; 5000]),
            ResponseDiagnostic::incomplete(403),
        ] {
            let expected = match response.state() {
                PayloadState::Complete | PayloadState::Truncated => {
                    OperationReply::HttpComplete { status: Some(403) }
                }
                PayloadState::Incomplete => OperationReply::HttpHeaders { status: 403 },
                PayloadState::Unavailable | PayloadState::Redacted => {
                    panic!("expected captured response")
                }
            };
            let error = Error::AccessDenied {
                response,
                context: context(),
            };
            assert_eq!(
                report.request_evidence(Some(&error)),
                (OperationDispatch::Dispatched, expected)
            );
        }
        Ok(())
    }
}
