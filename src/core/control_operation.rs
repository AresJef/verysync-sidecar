//! Durable, read-only descriptions of explicitly selected control mutations.

use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    DeviceId, Error, GuiListenAddress, GuiListenerPatch, GuiSocketPermissions, ManagementEndpoint,
    PathStyle, Result, TargetPath,
};

const SCHEMA_VERSION: u16 = 1;
use crate::internal::limits::MAX_STANDARD_RECEIPT_BYTES as MAX_RECEIPT_BYTES;

/// What the initiating application could establish about a write.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "state",
    rename_all = "snake_case",
    from = "WireControlSubmission"
)]
#[non_exhaustive]
pub enum ControlSubmission {
    /// The intent was created before the transport checkpoint.
    Prepared,
    /// The initiating call finished before handing a write to its transport.
    NotSubmitted,
    /// The write could have been sent. Check the target with a fresh read.
    ///
    /// This also represents the conservative checkpoint saved just before a
    /// write, if the initiating process exited or could not save its outcome.
    PossiblySubmitted,
    /// A complete native acknowledgement was received for the request.
    Acknowledged {
        /// The actual HTTP status of the completed acknowledgement.
        status: u16,
    },
}

// Serde ignores extra fields on internally tagged unit variants. Empty
// struct variants enforce the same strict field checks as payload variants.
#[derive(Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
enum WireControlSubmission {
    Prepared {},
    NotSubmitted {},
    PossiblySubmitted {},
    Acknowledged { status: u16 },
}

impl From<WireControlSubmission> for ControlSubmission {
    fn from(value: WireControlSubmission) -> Self {
        match value {
            WireControlSubmission::Prepared {} => Self::Prepared,
            WireControlSubmission::NotSubmitted {} => Self::NotSubmitted,
            WireControlSubmission::PossiblySubmitted {} => Self::PossiblySubmitted,
            WireControlSubmission::Acknowledged { status } => Self::Acknowledged { status },
        }
    }
}

/// The named control action recorded by a receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ControlOperationKind {
    /// Change one or more native GUI listener fields.
    GuiListenerChange,
    /// Unregister one remote device, optionally after observing a disconnect.
    DeviceRemoval,
}

/// Stages preceding the single DELETE in a device-removal operation.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct DeviceRemovalProgress {
    /// Checkpoint for the optional peer pause. No entry means no PATCH was needed.
    pub pause_request: Option<ControlSubmission>,
    /// Native pause response status, if response headers were observed.
    pub pause_response_status: Option<u16>,
    /// Whether native connections showed an entry for this peer with connected=false.
    pub disconnection_observed: bool,
}

/// A redacted event that can be sent to the caller's own logging facility.
#[derive(Clone, Eq, PartialEq, Serialize)]
pub struct ControlOperationEvent {
    /// Local correlation ID. It is not a native task ID or deduplication key.
    pub operation_id: String,
    /// The selected action.
    pub kind: ControlOperationKind,
    /// Submission evidence at this point in the operation.
    pub submission: ControlSubmission,
    /// Time when the intent was prepared, in Unix epoch milliseconds.
    pub started_at_unix_millis: u64,
    /// Elapsed time observed by the initiating call.
    pub elapsed_millis: u64,
    /// Actual status if HTTP response headers were seen.
    pub response_status: Option<u16>,
    /// Earlier device-removal stages, if this event concerns device removal.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_removal: Option<DeviceRemovalProgress>,
}
crate::internal::redact::private_debug!(ControlOperationEvent);

/// A single-use prepared action. It can be executed only with its original
/// management endpoint and matching device identity and engine version.
///
/// A reopened receipt cannot be converted into this type.
#[must_use]
pub struct PreparedControlOperation {
    pub(crate) endpoint: ManagementEndpoint,
    pub(crate) receipt: ControlOperationReceipt,
}

impl PreparedControlOperation {
    /// Borrow the intent for private storage or a redacted log event.
    pub fn receipt(&self) -> &ControlOperationReceipt {
        &self.receipt
    }
}

impl fmt::Debug for PreparedControlOperation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedControlOperation")
            .field("receipt", &self.receipt)
            .finish_non_exhaustive()
    }
}

/// The original result and the durable evidence from the same initiating call.
#[derive(Debug)]
pub struct ControlOperationResult<T> {
    /// Receipt for this attempt. Keep it if the result is uncertain.
    pub receipt: ControlOperationReceipt,
    /// The same operation result and error contract as the original write API.
    pub result: Result<T>,
}

impl<T> ControlOperationResult<T> {
    pub(crate) fn request_evidence(
        &self,
        original_error: Option<&Error>,
    ) -> (crate::OperationDispatch, crate::OperationReply) {
        use crate::{OperationDispatch, OperationReply};
        let submission = self.receipt.submission();
        let status = self.receipt.response_status();
        let complete = matches!(submission, ControlSubmission::Acknowledged { .. })
            || original_error.is_some_and(|source| {
                matches!(source.reply(),Some(OperationReply::HttpComplete{status:Some(received)}) if Some(received)==status)
            });
        let dispatch = match submission {
            ControlSubmission::Prepared | ControlSubmission::NotSubmitted => {
                OperationDispatch::NotDispatched
            }
            ControlSubmission::PossiblySubmitted if status.is_none() => {
                OperationDispatch::PossiblyDispatched
            }
            _ => OperationDispatch::Dispatched,
        };
        (dispatch, OperationReply::http(status, complete))
    }
}

/// A bounded, versioned private receipt for an explicitly initiated mutation.
///
/// It contains the selected settings and device identity needed for a later
/// observation. Store it privately. It carries no management credentials,
/// trusted endpoint, process handle or permission to send a write.
#[derive(Clone)]
#[must_use]
pub struct ControlOperationReceipt(ReceiptData);

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ReceiptData {
    schema_version: u16,
    operation_id: String,
    device_id: DeviceId,
    version_fingerprint: [u8; 32],
    started_at_unix_millis: u64,
    elapsed_millis: u64,
    submission: ControlSubmission,
    response_status: Option<u16>,
    intent: ControlIntent,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum ControlIntent {
    GuiListenerChange {
        unix: bool,
        fields: ListenerFields,
    },
    DeviceRemoval {
        peer: DeviceId,
        disconnect_timeout: Option<Duration>,
        progress: DeviceRemovalProgress,
    },
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ListenerFields {
    #[serde(skip_serializing_if = "Option::is_none")]
    enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    address: Option<String>,
    #[serde(rename = "useTLS", skip_serializing_if = "Option::is_none")]
    use_tls: Option<bool>,
    #[serde(
        rename = "unixSocketPermissions",
        skip_serializing_if = "Option::is_none"
    )]
    socket_permissions: Option<String>,
}

impl ListenerFields {
    fn patch(&self, style: PathStyle) -> Result<GuiListenerPatch> {
        let mut patch = GuiListenerPatch::default();
        if let Some(value) = self.enabled {
            patch = patch.enabled(value);
        }
        if let Some(value) = &self.address {
            let address = if style == PathStyle::Unix && value.starts_with('/') {
                GuiListenAddress::unix_socket(TargetPath::remote(style, value.clone())?)?
            } else {
                GuiListenAddress::tcp(value)?
            };
            patch = patch.address(address);
        }
        if let Some(value) = self.use_tls {
            patch = patch.use_tls(value);
        }
        if let Some(value) = &self.socket_permissions {
            let mode = if value.is_empty() {
                GuiSocketPermissions::NativeDefault
            } else {
                let number = u16::from_str_radix(value, 8).map_err(|_| invalid_receipt())?;
                if value != &format!("{number:04o}") {
                    return Err(invalid_receipt());
                }
                GuiSocketPermissions::Mode(number)
            };
            patch = patch.unix_socket_permissions(mode);
        }
        // Use the existing typed validation for empty patches, permissions,
        // and target-specific paths in both the write and recovery directions.
        patch.body(style)?;
        Ok(patch)
    }
}

impl ControlOperationReceipt {
    /// Local operation ID for matching caller logs and private evidence.
    pub fn id(&self) -> &str {
        &self.0.operation_id
    }

    /// Device identity selected while this intent was prepared.
    pub fn target_device_id(&self) -> &DeviceId {
        &self.0.device_id
    }

    /// Original submission evidence. A subsequent read does not change it.
    /// For device removal this describes the DELETE. Check the separate progress
    /// if the caller also requested pause and disconnect.
    pub fn submission(&self) -> ControlSubmission {
        self.0.submission
    }

    /// HTTP response status, available even if the response body was incomplete.
    pub fn response_status(&self) -> Option<u16> {
        self.0.response_status
    }

    /// Return the removal stages that precede the DELETE for this receipt.
    pub fn device_removal_progress(&self) -> Option<DeviceRemovalProgress> {
        match self.0.intent {
            ControlIntent::DeviceRemoval { progress, .. } => Some(progress),
            ControlIntent::GuiListenerChange { .. } => None,
        }
    }

    /// Identify the recorded action without decoding text or making any calls.
    pub fn kind(&self) -> ControlOperationKind {
        match self.0.intent {
            ControlIntent::GuiListenerChange { .. } => ControlOperationKind::GuiListenerChange,
            ControlIntent::DeviceRemoval { .. } => ControlOperationKind::DeviceRemoval,
        }
    }

    /// Prepare a redacted log record without taking over the caller's logging.
    pub fn log_event(&self) -> ControlOperationEvent {
        ControlOperationEvent {
            operation_id: self.id().to_owned(),
            kind: self.kind(),
            submission: self.submission(),
            started_at_unix_millis: self.0.started_at_unix_millis,
            elapsed_millis: self.0.elapsed_millis,
            response_status: self.response_status(),
            device_removal: self.device_removal_progress(),
        }
    }

    /// Encode a versioned receipt for the caller's private storage.
    ///
    /// # Errors
    ///
    /// Returns `EncodingFailed` if serialization fails or `LimitExceeded` if the encoded data
    /// exceeds its byte budget.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let bytes = serde_json::to_vec(&self.0).map_err(|source| crate::Error::EncodingFailed {
            source: crate::OpaqueError::new(source, crate::ErrorCategory::LocalSystem),
            context: crate::error::context!("ControlOperationReceipt::encode", Persist),
        })?;
        if bytes.len() > MAX_RECEIPT_BYTES {
            return Err(Error::LimitExceeded {
                resource: crate::LimitResource::ReceiptBytes,
                limit: MAX_RECEIPT_BYTES,
                context: crate::error::context!("ControlOperationReceipt::encode", Persist),
            });
        }
        Ok(bytes)
    }

    /// Reopen a receipt after enforcing the version, size and field contracts.
    /// This does not open an endpoint or authorize a control request.
    ///
    /// # Errors
    ///
    /// Returns `LimitExceeded` for oversized input or `InvalidInput` if the receipt is malformed,
    /// unsupported or internally inconsistent.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_RECEIPT_BYTES {
            return Err(Error::LimitExceeded {
                resource: crate::LimitResource::ReceiptBytes,
                limit: MAX_RECEIPT_BYTES,
                context: crate::error::context!(
                    "ControlOperationReceipt::decode",
                    Validate,
                    Some("bytes")
                ),
            });
        }
        if bytes
            .iter()
            .copied()
            .find(|byte| !byte.is_ascii_whitespace())
            != Some(b'{')
        {
            return Err(invalid_receipt());
        }
        let data: ReceiptData = serde_json::from_slice(bytes).map_err(|_| invalid_receipt())?;
        if data.schema_version != SCHEMA_VERSION {
            return Err(Error::InvalidInput {
                reason: "control operation receipt uses an unsupported version",
                issue: crate::InputIssue::Format,
                context: crate::error::context!(
                    "ControlOperationReceipt::decode",
                    Validate,
                    Some("bytes")
                ),
            });
        }
        let id_is_valid = data.operation_id.len() == 32
            && data
                .operation_id
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
        let status_is_valid = valid_response_status(data.submission, data.response_status);
        if !id_is_valid || !status_is_valid {
            return Err(invalid_receipt());
        }
        let receipt = Self(data);
        match &receipt.0.intent {
            ControlIntent::GuiListenerChange { .. } => {
                receipt.gui_listener_patch().map_err(|error| {
                    crate::core::validation_at(
                        error,
                        crate::error::context!(
                            "ControlOperationReceipt::decode",
                            Validate,
                            Some("bytes")
                        ),
                    )
                })?;
            }
            ControlIntent::DeviceRemoval {
                peer,
                disconnect_timeout,
                progress,
            } => {
                if peer == receipt.target_device_id()
                    || disconnect_timeout.is_some_and(|timeout| timeout.is_zero())
                    || (disconnect_timeout.is_none()
                        && (progress.pause_request.is_some() || progress.disconnection_observed))
                    || (progress.disconnection_observed
                        && progress.pause_request.is_some_and(|state| {
                            !matches!(state, ControlSubmission::Acknowledged { .. })
                        }))
                    || !valid_response_status(
                        progress
                            .pause_request
                            .unwrap_or(ControlSubmission::NotSubmitted),
                        progress.pause_response_status,
                    )
                    || (disconnect_timeout.is_some()
                        && !progress.disconnection_observed
                        && matches!(
                            receipt.submission(),
                            ControlSubmission::PossiblySubmitted
                                | ControlSubmission::Acknowledged { .. }
                        ))
                {
                    return Err(invalid_receipt());
                }
            }
        }
        Ok(receipt)
    }

    pub(crate) fn for_gui_listener(
        device_id: DeviceId,
        version: &str,
        patch: &GuiListenerPatch,
        style: PathStyle,
    ) -> Result<Self> {
        let fields = serde_json::from_value(patch.body(style)?).map_err(|_| invalid_receipt())?;
        Self::new(
            device_id,
            version,
            ControlIntent::GuiListenerChange {
                unix: style == PathStyle::Unix,
                fields,
            },
        )
    }

    pub(crate) fn for_device_removal(
        device_id: DeviceId,
        version: &str,
        peer: DeviceId,
        disconnect_timeout: Option<Duration>,
        mode_context: crate::ErrorContext,
    ) -> Result<Self> {
        if device_id == peer {
            return Err(Error::LocalDeviceProtected {
                context: crate::error::context!("DevicesClient::prepare_removal", Preflight),
            });
        }
        if disconnect_timeout.is_some_and(|timeout| timeout.is_zero()) {
            return Err(invalid_removal_deadline(mode_context));
        }
        Self::new(
            device_id,
            version,
            ControlIntent::DeviceRemoval {
                peer,
                disconnect_timeout,
                progress: DeviceRemovalProgress {
                    pause_request: disconnect_timeout.map(|_| ControlSubmission::Prepared),
                    pause_response_status: None,
                    disconnection_observed: false,
                },
            },
        )
    }

    fn new(device_id: DeviceId, version: &str, intent: ControlIntent) -> Result<Self> {
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes).map_err(|source| Error::RuntimeUnavailable {
            kind: crate::RuntimeUnavailableKind::Entropy,
            source: Some(crate::OpaqueError::new(
                source,
                crate::ErrorCategory::LocalSystem,
            )),
            context: match &intent {
                ControlIntent::GuiListenerChange { .. } => {
                    crate::error::context!("AdminClient::prepare_gui_listener_change", Preflight)
                }
                ControlIntent::DeviceRemoval { .. } => {
                    crate::error::context!("DevicesClient::prepare_removal", Preflight)
                }
            },
        })?;
        let receipt = Self(ReceiptData {
            schema_version: SCHEMA_VERSION,
            operation_id: crate::internal::hex_digest::encode_lower(&bytes),
            device_id,
            version_fingerprint: version_fingerprint(version),
            started_at_unix_millis: milliseconds(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default(),
            ),
            elapsed_millis: 0,
            submission: ControlSubmission::Prepared,
            response_status: None,
            intent,
        });
        receipt.encode()?;
        Ok(receipt)
    }

    pub(crate) fn version_fingerprint(&self) -> &[u8; 32] {
        &self.0.version_fingerprint
    }

    pub(crate) fn gui_listener_patch(&self) -> Result<GuiListenerPatch> {
        match &self.0.intent {
            ControlIntent::GuiListenerChange { unix, fields } => fields.patch(if *unix {
                PathStyle::Unix
            } else {
                PathStyle::Windows
            }),
            ControlIntent::DeviceRemoval { .. } => Err(invalid_receipt()),
        }
    }

    pub(crate) fn device_removal_intent(&self) -> Result<(&DeviceId, Option<Duration>)> {
        match &self.0.intent {
            ControlIntent::DeviceRemoval {
                peer,
                disconnect_timeout,
                ..
            } => Ok((peer, *disconnect_timeout)),
            ControlIntent::GuiListenerChange { .. } => Err(invalid_receipt()),
        }
    }

    pub(crate) fn note_device_removal_progress(&mut self, observed: DeviceRemovalProgress) {
        if let ControlIntent::DeviceRemoval { progress, .. } = &mut self.0.intent {
            *progress = observed;
        }
    }

    pub(crate) fn note_submission(
        &mut self,
        submission: ControlSubmission,
        response_status: Option<u16>,
        elapsed: Duration,
    ) {
        self.0.elapsed_millis = milliseconds(elapsed);
        self.0.submission = submission;
        self.0.response_status = response_status;
    }
}

impl fmt::Debug for ControlOperationReceipt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ControlOperationReceipt")
            .field("schema_version", &self.0.schema_version)
            .field("event", &self.log_event())
            .finish_non_exhaustive()
    }
}

pub(crate) fn version_fingerprint(version: &str) -> [u8; 32] {
    Sha256::digest(version.as_bytes()).into()
}

fn milliseconds(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

fn valid_response_status(submission: ControlSubmission, status: Option<u16>) -> bool {
    if !status.is_none_or(|received| (100..=599).contains(&received)) {
        return false;
    }
    match submission {
        ControlSubmission::Prepared | ControlSubmission::NotSubmitted => status.is_none(),
        ControlSubmission::Acknowledged { status: received } => {
            (200..300).contains(&received) && status == Some(received)
        }
        ControlSubmission::PossiblySubmitted => true,
    }
}

pub(crate) fn invalid_removal_deadline(context: crate::ErrorContext) -> Error {
    Error::InvalidInput {
        reason: "device disconnect/removal deadline must be positive and representable",
        issue: crate::InputIssue::OutOfRange,
        context,
    }
}

fn invalid_receipt() -> Error {
    Error::InvalidInput {
        reason: "the control operation receipt is damaged or contains unsupported fields",
        issue: crate::InputIssue::Format,
        context: crate::error::context!("ControlOperationReceipt::decode", Validate, Some("bytes")),
    }
}

#[test]
fn receipt_limits_precede_decoding_and_cover_encoding() -> Result<()> {
    let error = ControlOperationReceipt::decode(&vec![0; 8193]).unwrap_err();
    assert_eq!(error.location().parameter(), Some("bytes"));
    assert!(matches!(
        error,
        Error::LimitExceeded {
            resource: crate::LimitResource::ReceiptBytes,
            limit: 8192,
            ..
        }
    ));
    let mut receipt = ControlOperationReceipt::for_device_removal(
        DeviceId::parse(&["AAAAAAA"; 8].join("-"))?,
        "v2.33.2",
        DeviceId::parse(&["BBBBBBB"; 8].join("-"))?,
        None,
        crate::error::context!("DevicesClient::prepare_removal", Validate, Some("mode")),
    )?;
    let mut wire: serde_json::Value = serde_json::from_slice(&receipt.encode()?).unwrap();
    wire["unknown"] = true.into();
    assert!(ControlOperationReceipt::decode(&serde_json::to_vec(&wire).unwrap()).is_err());
    receipt.0.operation_id = "a".repeat(8192);
    let error = receipt.encode().unwrap_err();
    assert_eq!(error.location().entry(), "ControlOperationReceipt::encode");
    assert!(matches!(
        error,
        Error::LimitExceeded {
            resource: crate::LimitResource::ReceiptBytes,
            limit: 8192,
            ..
        }
    ));
    Ok(())
}

#[test]
fn receipt_decode_checks_submission_fields_and_attributes_listener_errors() -> Result<()> {
    use serde_json::{json, Value};

    fn assert_invalid(wire: &Value) {
        let error =
            ControlOperationReceipt::decode(&serde_json::to_vec(wire).unwrap()).unwrap_err();
        assert!(matches!(error, Error::InvalidInput { .. }));
        assert_eq!(error.location().entry(), "ControlOperationReceipt::decode");
        assert_eq!(error.location().parameter(), Some("bytes"));
    }

    let device = DeviceId::parse(&["AAAAAAA"; 8].join("-"))?;
    let gui = ControlOperationReceipt::for_gui_listener(
        device.clone(),
        "v2.33.2",
        &GuiListenerPatch::default().enabled(true),
        PathStyle::Unix,
    )?;
    let removal = ControlOperationReceipt::for_device_removal(
        device,
        "v2.33.2",
        DeviceId::parse(&["BBBBBBB"; 8].join("-"))?,
        Some(Duration::from_secs(10)),
        crate::error::context!("DevicesClient::prepare_removal", Validate, Some("mode")),
    )?;
    let mut gui_wire = serde_json::to_value(&gui.0).unwrap();
    for fields in [json!({}), json!({"address":"bad"})] {
        gui_wire["intent"]["fields"] = fields;
        assert_invalid(&gui_wire);
    }

    for (receipt, submission, response) in [
        (gui, "/submission", "/response_status"),
        (
            removal,
            "/intent/progress/pause_request",
            "/intent/progress/pause_response_status",
        ),
    ] {
        let bytes = receipt.encode()?;
        assert_eq!(ControlOperationReceipt::decode(&bytes)?.encode()?, bytes);
        let mut wire: Value = serde_json::from_slice(&bytes).unwrap();
        for invalid in [
            json!({"state":"prepared","status":200}),
            json!({"state":"not_submitted","extra":1}),
            json!({"state":"possibly_submitted","status":200}),
        ] {
            *wire.pointer_mut(submission).unwrap() = invalid;
            assert_invalid(&wire);
        }
        *wire.pointer_mut(response).unwrap() = 200.into();
        *wire.pointer_mut(submission).unwrap() = json!({"state":"acknowledged","status":200});
        let reopened = ControlOperationReceipt::decode(&serde_json::to_vec(&wire).unwrap())?;
        assert_eq!(serde_json::to_value(&reopened.0).unwrap(), wire);
        for invalid in [
            json!({"state":"acknowledged"}),
            json!({"state":"acknowledged","status":"200"}),
            json!({"state":"acknowledged","status":200,"extra":1}),
            json!({"state":"accepted","status":200}),
            json!({"state":"rejected","status":200}),
        ] {
            *wire.pointer_mut(submission).unwrap() = invalid;
            assert_invalid(&wire);
        }
    }
    Ok(())
}
