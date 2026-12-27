//! Explicit management credentials and device identity values.

use std::fmt;

use reqwest::header::HeaderValue;

use crate::{
    internal::{redact, validate},
    Error, Result,
};

/// A management API key whose debug representation is always redacted.
///
/// Cloning a key shares its header storage. The library does not install a
/// global credential provider or look up credentials in ambient configuration.
#[derive(Clone)]
pub struct ApiKey(HeaderValue);

impl ApiKey {
    /// Explicitly generate 32 cryptographically random bytes as an ASCII key.
    /// This performs no request or credential change and installs no provider.
    ///
    /// # Errors
    ///
    /// Returns `RuntimeUnavailable` if the system cannot supply random bytes.
    pub fn generate() -> Result<Self> {
        let mut bytes = [0u8; 32];
        getrandom::fill(&mut bytes).map_err(|source| Error::RuntimeUnavailable {
            kind: crate::RuntimeUnavailableKind::Entropy,
            source: Some(crate::OpaqueError::new(
                source,
                crate::ErrorCategory::LocalSystem,
            )),
            context: crate::error::context!("ApiKey::generate", Validate),
        })?;
        let value: String = crate::internal::hex_digest::encode_lower(&bytes);
        Self::new(&value)
    }

    /// Validate a nonempty ASCII key without control characters.
    ///
    /// Invalid values are not included in errors. The key is sent only as a
    /// sensitive `X-API-Key` header on the explicit management connection.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the key is empty, non-ASCII or contains control characters.
    /// Returns `LimitExceeded` when input exceeds its size budget.
    pub fn new(value: &str) -> Result<Self> {
        validate::api_key(value).map_err(|failure| {
            super::bounded_input(
                failure,
                crate::LimitResource::CredentialBytes,
                crate::InputIssue::Format,
                crate::error::context!("ApiKey::new", Validate, Some("value")),
            )
        })?;
        let mut header = HeaderValue::from_str(value).map_err(|_| Error::InvalidInput {
            reason: "API key is not a valid HTTP header value",
            issue: crate::InputIssue::Format,
            context: crate::error::context!("ApiKey::new", Validate, Some("value")),
        })?;
        header.set_sensitive(true);
        Ok(Self(header))
    }

    pub(crate) fn secret(&self) -> Option<&str> {
        self.0.to_str().ok()
    }
    pub(crate) fn header(&self) -> HeaderValue {
        self.0.clone()
    }

    pub(crate) fn redact(&self, text: &str) -> String {
        match self.0.to_str() {
            Ok(key) => redact::redact_secrets(text, &[key]),
            Err(_) => redact::REDACTED_MARKER.to_owned(),
        }
    }
}

impl fmt::Debug for ApiKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "ApiKey({})", redact::REDACTED_MARKER)
    }
}

/// A device identity in the engine's uppercase, hyphenated character layout.
///
/// Parsing checks the eight groups of seven Base32 characters. It does not
/// claim to verify the underlying device certificate or its cryptographic key.
#[derive(Clone, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct DeviceId(String);
crate::internal::redact::private_debug!(DeviceId);

impl DeviceId {
    /// Parse the canonical character layout without changing the supplied ID.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` unless the ID contains eight groups of seven uppercase Base32
    /// characters separated by hyphens.
    pub fn parse(value: &str) -> Result<Self> {
        if value.len() != 63
            || value.split('-').count() != 8
            || value.split('-').any(|part| {
                part.len() != 7
                    || !part
                        .bytes()
                        .all(|b| b.is_ascii_uppercase() || (b'2'..=b'7').contains(&b))
            })
        {
            return Err(Error::InvalidInput {
                reason: "device ID must have eight groups of seven uppercase Base32 characters",
                issue: crate::InputIssue::Format,
                context: crate::error::context!("DeviceId::parse", Validate, Some("value")),
            });
        }
        Ok(Self(value.to_owned()))
    }

    /// Borrow the unchanged canonical string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::str::FromStr for DeviceId {
    type Err = Error;
    fn from_str(value: &str) -> Result<Self> {
        Self::parse(value)
    }
}

impl serde::Serialize for DeviceId {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}
impl<'de> serde::Deserialize<'de> for DeviceId {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let value = <String as serde::Deserialize>::deserialize(deserializer)?;
        Self::parse(&value).map_err(serde::de::Error::custom)
    }
}
