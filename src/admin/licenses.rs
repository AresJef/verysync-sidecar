//! Native license observations and explicitly selected license requests.
use crate::{Error, ManagementWriteEvidence, OperationCompletion, Result as SdkResult};
use serde::Deserialize;
use std::{collections::BTreeMap, fmt};

/// Comparison of a reported expiry with one caller-supplied Unix-second value.
/// This is not a verdict about signatures, scope, machine binding or revocation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LicenseExpiry {
    /// The native zero expiry uses the fixed GUI's permanent-license convention.
    Perpetual,
    /// The reported nonzero expiry is later than the supplied reference.
    NotExpired,
    /// The reported nonzero expiry is at or before the supplied reference.
    Expired,
}

/// One native license record. Unreported fields stay absent; unknown data and
/// subjects remain explicit, private observations rather than inferred rights.
#[derive(Clone, Deserialize)]
pub struct LicenseRecord {
    subject: String,
    #[serde(rename = "expire")]
    expires: Option<i64>,
    issued_at: Option<i64>,
    trial: Option<bool>,
    #[serde(flatten)]
    extra: BTreeMap<String, serde_json::Value>,
}
impl LicenseRecord {
    /// Exact native subject. Only the literal `Pro` has a fixed-GUI mapping here.
    pub fn subject(&self) -> &str {
        &self.subject
    }
    /// Whether the subject is exactly `Pro`, independent of actual applicability.
    pub fn is_pro(&self) -> bool {
        self.subject == "Pro"
    }
    /// Exact optional native expiry in Unix seconds; zero is kept as zero.
    pub fn expires_unix_seconds(&self) -> Option<i64> {
        self.expires
    }
    /// Exact optional native issue time in Unix seconds.
    pub fn issued_unix_seconds(&self) -> Option<i64> {
        self.issued_at
    }
    /// Explicit native trial flag; absence is not a fabricated false value.
    pub fn trial(&self) -> Option<bool> {
        self.trial
    }
    /// Compare the reported expiry with an explicit reference. No controller or
    /// target clock is read and no licensed control is enabled or exercised.
    pub fn expiry_at(&self, unix_seconds: i64) -> Option<LicenseExpiry> {
        self.expires.map(|expiry| {
            if expiry == 0 {
                LicenseExpiry::Perpetual
            } else if expiry > unix_seconds {
                LicenseExpiry::NotExpired
            } else {
                LicenseExpiry::Expired
            }
        })
    }
    /// Explicit private fields, potentially including signed authorization data.
    pub fn extra(&self) -> &BTreeMap<String, serde_json::Value> {
        &self.extra
    }
}
impl fmt::Debug for LicenseRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LicenseRecord")
            .field("extra_field_count", &self.extra.len())
            .finish_non_exhaustive()
    }
}

/// Preserve the native collection container without converting opaque map keys
/// into list indexes. Nonempty licensed list/map shapes have synthetic contract
/// coverage; real authorized schema/effect validation remains separate.
#[derive(Clone, Deserialize)]
#[serde(untagged)]
pub enum LicenseEntries {
    /// Explicit native list order.
    List(Vec<LicenseRecord>),
    /// Explicit native opaque keys; keys and values can contain private context.
    Map(BTreeMap<String, LicenseRecord>),
    /// An explicitly reported null container, distinct from an absent field.
    Null,
}
impl fmt::Debug for LicenseEntries {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::List(v) => f
                .debug_struct("LicenseEntries::List")
                .field("count", &v.len())
                .finish(),
            Self::Map(v) => f
                .debug_struct("LicenseEntries::Map")
                .field("count", &v.len())
                .finish(),
            Self::Null => f.write_str("LicenseEntries::Null"),
        }
    }
}

/// Fresh native `myLicense` data, independent of account state and Pro controls.
#[derive(Clone)]
pub struct LicenseStatus {
    licenses: Option<LicenseEntries>,
    extra: BTreeMap<String, serde_json::Value>,
}
impl TryFrom<BTreeMap<String, serde_json::Value>> for LicenseStatus {
    type Error = crate::Error;
    fn try_from(mut value: BTreeMap<String, serde_json::Value>) -> Result<Self, Self::Error> {
        let licenses = value
            .remove("licenses")
            .map(serde_json::from_value)
            .transpose()
            .map_err(|_| crate::Error::InvalidInput {
                issue: crate::InputIssue::Format,
                reason: "VerySync returned license entries in an unexpected format.",
                context: crate::error::context!("LicenseStatus::try_from", Validate, Some("value")),
            })?;
        Ok(Self {
            licenses,
            extra: value,
        })
    }
}
impl LicenseStatus {
    /// Reported collection; absence is not a positive/negative entitlement check.
    pub fn licenses(&self) -> Option<&LicenseEntries> {
        self.licenses.as_ref()
    }
    /// Explicit private native metadata. Debug omits values and personal bindings.
    pub fn extra(&self) -> &BTreeMap<String, serde_json::Value> {
        &self.extra
    }

    /// Classify the reported Pro records at the given Unix second. This
    /// observes the license data only. Each paid capability needs its own check.
    pub fn pro_at(&self, unix_seconds: i64) -> ProLicenseObservation {
        let records: Box<dyn Iterator<Item = &LicenseRecord> + '_> = match self.licenses() {
            Some(LicenseEntries::List(records)) => Box::new(records.iter()),
            Some(LicenseEntries::Map(records)) => Box::new(records.values()),
            _ => return ProLicenseObservation::Unconfirmed,
        };
        let mut active_trial = false;
        let mut missing_flag = false;
        let mut unknown_expiry = false;
        for record in records.filter(|record| record.is_pro()) {
            match record.expiry_at(unix_seconds) {
                Some(LicenseExpiry::Expired) => {}
                None => unknown_expiry = true,
                Some(LicenseExpiry::Perpetual | LicenseExpiry::NotExpired) => {
                    match record.trial() {
                        Some(false) => return ProLicenseObservation::NonTrial,
                        Some(true) => active_trial = true,
                        None => missing_flag = true,
                    }
                }
            }
        }
        match (active_trial, missing_flag, unknown_expiry) {
            (true, _, _) => ProLicenseObservation::Trial,
            (_, true, _) => ProLicenseObservation::ActiveWithoutTrialFlag,
            (_, _, true) => ProLicenseObservation::Unconfirmed,
            _ => ProLicenseObservation::NoActiveRecord,
        }
    }
}
impl fmt::Debug for LicenseStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LicenseStatus")
            .field("licenses", &self.licenses)
            .field("extra_field_count", &self.extra.len())
            .finish_non_exhaustive()
    }
}

/// The explicit changing license request selected by the caller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LicenseRequestKind {
    /// Ask the native core to refresh its license data.
    Refresh,
    /// Explicitly request a Pro trial; this can consume trial eligibility.
    ProTrial,
}

/// What the device's license record says at one supplied time.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ProLicenseObservation {
    /// A current record explicitly reports a non-trial Pro license.
    NonTrial,
    /// A current record explicitly reports a Pro trial.
    Trial,
    /// A current Pro record omits the trial flag.
    ActiveWithoutTrialFlag,
    /// The returned collection contains no current Pro record.
    NoActiveRecord,
    /// The collection or expiry evidence is insufficient.
    Unconfirmed,
}

impl fmt::Display for ProLicenseObservation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NonTrial => "The device reports an active non-trial Pro record.",
            Self::Trial => "The device reports an active Pro trial record.",
            Self::ActiveWithoutTrialFlag => {
                "The device reports an active Pro record with no trial designation."
            }
            Self::NoActiveRecord => "The device reports no active Pro record at the selected time.",
            Self::Unconfirmed => {
                "The available license records do not establish the current Pro status."
            }
        })
    }
}

/// Original reply and independent native license snapshots for one request.
#[derive(Debug)]
#[non_exhaustive]
#[must_use]
pub struct LicenseWorkflowReport {
    /// Requested native operation. A trial request is distinct from a refresh.
    pub request: LicenseRequestKind,
    /// Dispatch, status and response completeness for this one request.
    pub write: ManagementWriteEvidence,
    /// Original acknowledgement or preflight/dispatch failure.
    pub original: SdkResult<crate::ResponseReceipt>,
    /// License data before dispatch, when available.
    pub before: Option<LicenseStatus>,
    /// Current license data read after the original request.
    pub observed: Option<LicenseStatus>,
    /// The reason the SDK could not read back the current data.
    pub observation_error: Option<Error>,
    /// Classification of the later records at the supplied Unix second.
    pub current_pro: Option<ProLicenseObservation>,
}

impl LicenseWorkflowReport {
    /// Summarize the acknowledgement and readback. A successful refresh does
    /// not imply a positive Pro observation. A trial request also needs a
    /// current trial record to meet its goal.
    pub fn completion(&self) -> OperationCompletion {
        if !self.write.dispatched
            || matches!(
                self.original,
                Err(Error::Authentication { .. }
                    | Error::AccessDenied { .. }
                    | Error::LicenseRequired { .. })
            )
        {
            OperationCompletion::GoalNotMet
        } else if self.original.is_err() {
            OperationCompletion::Unconfirmed
        } else if self.observed.is_some()
            && (self.request == LicenseRequestKind::Refresh
                || self.current_pro == Some(ProLicenseObservation::Trial))
        {
            OperationCompletion::Completed
        } else {
            OperationCompletion::PartiallyCompleted
        }
    }
}

impl fmt::Display for LicenseWorkflowReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.original {
            Ok(_) => f.write_str("VerySync acknowledged the license request.")?,
            Err(source) if !self.write.dispatched => write!(
                f,
                "The call ended before sending a license request. {source}"
            )?,
            Err(source) => write!(f, "{source}")?,
        }
        if let Some(current) = self.current_pro {
            write!(f, " {current}")?;
        } else if self.observation_error.is_some() {
            f.write_str(" The SDK could not read back the license data. Check the selected device's license before trying again.")?;
        }
        Ok(())
    }
}
/// A native acknowledgement plus a fresh license observation, without a promise
/// that a trial was issued, a signature is valid or any paid feature now works.
#[derive(Debug)]
pub struct LicenseChange {
    /// Actual explicit request kind.
    pub request: LicenseRequestKind,
    /// Actual identity-checked post-request metadata.
    pub status: LicenseStatus,
    /// Bounded private acknowledgement bytes, omitted by ordinary formatting.
    pub acknowledgement: crate::ResponseReceipt,
}

#[derive(Deserialize)]
#[serde(transparent)]
struct WireLicenseStatus(BTreeMap<String, serde_json::Value>);
impl<'de> Deserialize<'de> for LicenseStatus {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let wire = WireLicenseStatus::deserialize(deserializer)?;
        Self::try_from(wire.0).map_err(serde::de::Error::custom)
    }
}
impl LicenseStatus {
    /// Parse an object returned by the engine.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the supplied status document cannot be decoded.
    pub fn parse_status(text: &str) -> crate::Result<Self> {
        serde_json::from_str(text).map_err(|_| crate::Error::InvalidInput {
            reason: "invalid native status object",
            issue: crate::InputIssue::Format,
            context: crate::error::context!("LicenseStatus::parse_status", Validate, Some("text")),
        })
    }
}
#[test]
fn status_parser_requires_an_object() {
    assert!(LicenseStatus::parse_status("{}").is_ok());
    for (error, entry) in [
        (
            LicenseStatus::parse_status("[]").unwrap_err(),
            "LicenseStatus::parse_status",
        ),
        (
            "[]".parse::<LicenseStatus>().unwrap_err(),
            "LicenseStatus::from_str",
        ),
    ] {
        assert!(matches!(
            error,
            crate::Error::InvalidInput {
                issue: crate::InputIssue::Format,
                ..
            }
        ));
        assert_eq!(error.location().entry(), entry);
        assert_eq!(error.location().parameter(), Some("text"));
    }
}

impl std::str::FromStr for LicenseStatus {
    type Err = crate::Error;
    fn from_str(text: &str) -> crate::Result<Self> {
        Self::parse_status(text).map_err(|error| {
            crate::core::validation_at(
                error,
                crate::error::context!("LicenseStatus::from_str", Validate, Some("text")),
            )
        })
    }
}
