//! Official VerySync accounts, separate from local GUI authentication.
use crate::{Error, ManagementWriteEvidence, OperationCompletion, Result};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fmt};

/// Explicit credentials sent to the selected core's official-account login.
/// The native core can contact VerySync's account service and persist a session.
/// Ordinary formatting omits both values; this is not a GUI cookie or API key.
#[derive(Serialize)]
pub struct OfficialAccountCredentials {
    pub(crate) username: String,
    pub(crate) password: String,
}
impl OfficialAccountCredentials {
    /// Preserve a nonblank username of at most 1024 bytes and a nonempty password
    /// of at most 4096 bytes. Usernames cannot contain controls; passwords cannot
    /// contain NUL. No trimming, hashing, login, registration or consent occurs.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the supplied account credentials are empty or malformed. Returns
    /// `LimitExceeded` when input exceeds its size budget.
    pub fn new(username: impl Into<String>, password: impl Into<String>) -> Result<Self> {
        let (username, password) = (username.into(), password.into());
        for (value, limit, invalid, context) in [
            (
                &username,
                1024,
                username.trim().is_empty() || username.chars().any(char::is_control),
                crate::error::context!(
                    "OfficialAccountCredentials::new",
                    Validate,
                    Some("username")
                ),
            ),
            (
                &password,
                4096,
                password.is_empty() || password.contains('\0'),
                crate::error::context!(
                    "OfficialAccountCredentials::new",
                    Validate,
                    Some("password")
                ),
            ),
        ] {
            if value.len() > limit {
                return Err(Error::LimitExceeded {
                    resource: crate::LimitResource::CredentialBytes,
                    limit,
                    context,
                });
            }
            if invalid {
                return Err(Error::InvalidInput {
                    reason: "official account credentials are blank or contain invalid controls",
                    issue: if value.is_empty() {
                        crate::InputIssue::Missing
                    } else {
                        crate::InputIssue::Format
                    },
                    context,
                });
            }
        }
        Ok(Self { username, password })
    }
}
impl fmt::Debug for OfficialAccountCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OfficialAccountCredentials")
            .finish_non_exhaustive()
    }
}

/// An observed native official-account state, independent of GUI authentication.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OfficialAccountState {
    /// The native account object is empty or explicitly reports a nonpositive UID.
    LoggedOut,
    /// The native account reports a positive UID, matching the fixed GUI's test.
    /// This is not proof that a cloud token is still valid or a license applies.
    LoggedIn,
    /// A nonempty future account shape has no usable UID.
    Unknown,
}

/// A fresh identity-checked account object reported by the native core.
/// Personal identifiers and unmodeled session values require explicit access.
#[derive(Clone)]
pub struct OfficialAccountStatus {
    user_id: Option<i64>,
    extra: BTreeMap<String, serde_json::Value>,
}
impl TryFrom<BTreeMap<String, serde_json::Value>> for OfficialAccountStatus {
    type Error = crate::Error;
    fn try_from(
        mut value: BTreeMap<String, serde_json::Value>,
    ) -> std::result::Result<Self, Self::Error> {
        let invalid = || crate::Error::InvalidInput {
            issue: crate::InputIssue::Format,
            reason: "VerySync did not provide a valid numeric account ID.",
            context: crate::error::context!(
                "OfficialAccountStatus::try_from",
                Validate,
                Some("value")
            ),
        };
        let user_id = match value.remove("uid") {
            None => None,
            Some(serde_json::Value::Null) => {
                value.insert("uid".to_owned(), serde_json::Value::Null);
                None
            }
            Some(serde_json::Value::Number(n)) => Some(n.as_i64().ok_or_else(invalid)?),
            Some(_) => return Err(invalid()),
        };
        Ok(Self {
            user_id,
            extra: value,
        })
    }
}
impl OfficialAccountStatus {
    /// Classify only the reported UID/empty-object conditions, without a cloud call.
    pub fn state(&self) -> OfficialAccountState {
        match self.user_id {
            Some(id) if id > 0 => OfficialAccountState::LoggedIn,
            Some(_) => OfficialAccountState::LoggedOut,
            None if self.extra.is_empty() => OfficialAccountState::LoggedOut,
            None => OfficialAccountState::Unknown,
        }
    }
    /// Explicitly inspect the native personal UID; absent is not a fabricated zero.
    pub fn user_id(&self) -> Option<i64> {
        self.user_id
    }
    /// Explicit private native fields, potentially including session data.
    pub fn extra(&self) -> &BTreeMap<String, serde_json::Value> {
        &self.extra
    }
}
impl fmt::Debug for OfficialAccountStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OfficialAccountStatus")
            .field("state", &self.state())
            .field("extra_field_count", &self.extra.len())
            .finish_non_exhaustive()
    }
}

/// One native account acknowledgement followed by a fresh account observation.
/// HTTP acknowledgement is separate from the observed requested state, live
/// cloud authentication, license refresh and persistence across a restart.
#[derive(Debug)]
pub struct OfficialAccountChange {
    /// Actual identity-checked post-request account state.
    pub status: OfficialAccountStatus,
    /// Whether readback reports LoggedIn for login or LoggedOut for logout.
    pub expected_state_matches: bool,
    /// Bounded private native response bytes, omitted by ordinary formatting.
    pub acknowledgement: crate::ResponseReceipt,
}

/// The result of changing the account reported by the selected VerySync device.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum OfficialAccountWorkflowOutcome {
    /// The selected account state already matched and no request was needed.
    AlreadyMatches,
    /// The device now reports the requested state and, when given, account ID.
    CurrentMatches,
    /// The device reports another account or a different state.
    CurrentDiffers,
    /// The workflow stopped before submitting an account change.
    NotSubmitted,
    /// A complete reply reported a refusal.
    Rejected,
    /// There is insufficient evidence to confirm the requested state.
    Unconfirmed,
}

/// The original request, its response boundary, and the selected device's
/// current official account. The report contains no credentials or replay authority.
#[derive(Debug)]
#[non_exhaustive]
#[must_use]
pub struct OfficialAccountWorkflowReport {
    /// Local account state requested by the application.
    pub expected_state: OfficialAccountState,
    /// What the SDK could verify.
    pub outcome: OfficialAccountWorkflowOutcome,
    /// Dispatch and response facts about the one optional native request.
    pub write: ManagementWriteEvidence,
    /// Preflight failure, complete acknowledgement or original dispatch error.
    pub original: Option<Result<crate::ResponseReceipt>>,
    /// Device account snapshot before any request.
    pub before: Option<OfficialAccountStatus>,
    /// Authenticated account readback after the request, if available.
    pub observed: Option<OfficialAccountStatus>,
    /// Reason no trustworthy account readback was available.
    pub observation_error: Option<Error>,
}

impl OfficialAccountWorkflowReport {
    /// Read the device account snapshot. This does not verify provider-wide revocation.
    pub fn operation_summary(&self) -> crate::OperationSummary<'_, OfficialAccountWorkflowOutcome> {
        use crate::operation_summary::{summarize_management, OperationObservation};
        summarize_management(
            self.write,
            self.completion(),
            OperationObservation::current_if(matches!(
                self.outcome,
                OfficialAccountWorkflowOutcome::AlreadyMatches
                    | OfficialAccountWorkflowOutcome::CurrentMatches
                    | OfficialAccountWorkflowOutcome::CurrentDiffers
            )),
            self.outcome,
            self.original
                .as_ref()
                .and_then(|reply| reply.as_ref().err()),
            self.observation_error.as_ref(),
        )
    }

    /// Summarize the selected device's account state without asserting a live
    /// provider session or any paid rights.
    pub fn completion(&self) -> OperationCompletion {
        match self.outcome {
            OfficialAccountWorkflowOutcome::AlreadyMatches
            | OfficialAccountWorkflowOutcome::CurrentMatches => OperationCompletion::Completed,
            OfficialAccountWorkflowOutcome::Unconfirmed => OperationCompletion::Unconfirmed,
            _ => OperationCompletion::GoalNotMet,
        }
    }
}

impl fmt::Display for OfficialAccountWorkflowReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = match self.outcome {
            OfficialAccountWorkflowOutcome::AlreadyMatches => "The selected device already reports the requested account state.",
            OfficialAccountWorkflowOutcome::CurrentMatches => "The selected device now reports the requested account state.",
            OfficialAccountWorkflowOutcome::CurrentDiffers => "The selected device reports a different account or sign-in state. Check its account settings before trying again.",
            OfficialAccountWorkflowOutcome::NotSubmitted => "The call ended before sending an account change.",
            OfficialAccountWorkflowOutcome::Rejected => "VerySync declined the account change. Check the sign-in details and permissions for this device.",
            OfficialAccountWorkflowOutcome::Unconfirmed => "The requested account state could not be confirmed. Check the account on the selected device before trying again.",
        };
        f.write_str(state)?;
        if self.outcome == OfficialAccountWorkflowOutcome::NotSubmitted {
            if let Some(Err(source)) = &self.original {
                write!(f, " {source}")?;
            }
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(transparent)]
struct WireOfficialAccountStatus(BTreeMap<String, serde_json::Value>);
impl<'de> Deserialize<'de> for OfficialAccountStatus {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let wire = WireOfficialAccountStatus::deserialize(deserializer)?;
        Self::try_from(wire.0).map_err(serde::de::Error::custom)
    }
}
impl OfficialAccountStatus {
    /// Parse an object returned by the engine.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the supplied status document cannot be decoded.
    pub fn parse_status(text: &str) -> crate::Result<Self> {
        serde_json::from_str(text).map_err(|_| crate::Error::InvalidInput {
            reason: "invalid native status object",
            issue: crate::InputIssue::Format,
            context: crate::error::context!(
                "OfficialAccountStatus::parse_status",
                Validate,
                Some("text")
            ),
        })
    }
}
#[test]
fn status_parser_requires_an_object() {
    assert!(OfficialAccountStatus::parse_status("{}").is_ok());
    for (error, entry) in [
        (
            OfficialAccountStatus::parse_status("[]").unwrap_err(),
            "OfficialAccountStatus::parse_status",
        ),
        (
            "[]".parse::<OfficialAccountStatus>().unwrap_err(),
            "OfficialAccountStatus::from_str",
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

impl std::str::FromStr for OfficialAccountStatus {
    type Err = crate::Error;
    fn from_str(text: &str) -> crate::Result<Self> {
        Self::parse_status(text).map_err(|error| {
            crate::core::validation_at(
                error,
                crate::error::context!("OfficialAccountStatus::from_str", Validate, Some("text")),
            )
        })
    }
}
