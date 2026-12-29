//! Native minimum-free-space settings with explicit decimal units.
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Units used by the native configuration; decimal byte units are not KiB/MiB.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DiskSpaceUnit {
    /// Percentage of the target volume.
    #[serde(rename = "%")]
    Percent,
    /// Decimal kilobytes.
    #[serde(rename = "kB")]
    Kilobytes,
    /// Decimal megabytes.
    #[serde(rename = "MB")]
    Megabytes,
    /// Decimal gigabytes.
    #[serde(rename = "GB")]
    Gigabytes,
    /// Decimal terabytes.
    #[serde(rename = "TB")]
    Terabytes,
    /// Unrecognized readback. Only the empty unit with a zero threshold is writable.
    #[serde(untagged)]
    Unknown(String),
}
impl fmt::Debug for DiskSpaceUnit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Percent => "DiskSpaceUnit::Percent",
            Self::Kilobytes => "DiskSpaceUnit::Kilobytes",
            Self::Megabytes => "DiskSpaceUnit::Megabytes",
            Self::Gigabytes => "DiskSpaceUnit::Gigabytes",
            Self::Terabytes => "DiskSpaceUnit::Terabytes",
            Self::Unknown(_) => "DiskSpaceUnit::Unknown([REDACTED])",
        })
    }
}

/// Minimum free space on a target volume. Zero requests the native disabled policy.
/// This value neither measures the controller disk nor reserves storage.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DiskFreeRequirement {
    #[serde(serialize_with = "serialize_value")]
    value: f64,
    unit: DiskSpaceUnit,
}

fn serialize_value<S: serde::Serializer>(
    value: &f64,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    // Go emits integral float64 settings as JSON integers. Preserve that wire
    // shape so exact configuration reconciliation does not invent a mismatch.
    if *value >= 0.0 && *value <= 9_007_199_254_740_992.0 && value.fract() == 0.0 {
        serializer.serialize_u64(*value as u64)
    } else {
        serializer.serialize_f64(*value)
    }
}
impl DiskFreeRequirement {
    /// Construct a finite nonnegative threshold; percentages cannot exceed 100.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the threshold is negative or nonfinite, exceeds 100 percent, or
    /// uses an unsupported unit.
    pub fn new(value: f64, unit: DiskSpaceUnit) -> Result<Self> {
        let requirement = Self { value, unit };
        requirement.validate()?;
        Ok(requirement)
    }
    /// Actual native numeric value, without converting decimal units.
    pub fn value(&self) -> f64 {
        self.value
    }
    /// Actual native unit, retaining unknown future values.
    pub fn unit(&self) -> &DiskSpaceUnit {
        &self.unit
    }
    pub(crate) fn validate(&self) -> Result<()> {
        if !self.value.is_finite()
            || self.value < 0.0
            || (self.unit == DiskSpaceUnit::Percent && self.value > 100.0)
        {
            return Err(Error::InvalidInput {
                reason: "disk free threshold must be finite, nonnegative and at most 100 percent",
                issue: crate::InputIssue::OutOfRange,
                context: crate::error::context!(
                    "DiskFreeRequirement::new",
                    Validate,
                    Some("value")
                ),
            });
        }
        if matches!(&self.unit, DiskSpaceUnit::Unknown(unit) if !unit.is_empty() || self.value != 0.0)
        {
            return Err(Error::InvalidInput {
                reason: "disk free requirement must use a known unit and a valid finite threshold",
                issue: crate::InputIssue::Format,
                context: crate::error::context!("DiskFreeRequirement::new", Validate, Some("unit")),
            });
        }
        Ok(())
    }
}

impl super::FolderDefaultsPatch {
    /// Count selected wire fields, including explicit clears.
    pub fn selected_field_count(&self) -> usize {
        usize::from(self.label.is_some())
            + usize::from(self.paused.is_some())
            + usize::from(self.pull_order.is_some())
            + usize::from(self.selective_enabled.is_some())
            + self
                .advanced
                .as_ref()
                .map_or(0, |patch| patch.selected_field_count())
            + self.scan.selected_field_count()
    }
    /// Whether no fields were selected.
    pub fn is_empty(&self) -> bool {
        self.selected_field_count() == 0
    }
    /// Select an empty string for label. Omitting this field leaves it unchanged.
    pub fn clear_label(self) -> Self {
        self.label("")
    }
    /// Validate all selected fields before submission.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for an invalid field selection or incompatible values.
    pub fn validate(&self) -> crate::Result<()> {
        self.validate_submission().map_err(|error| {
            crate::core::validation_at(
                error,
                crate::error::context!("FolderDefaultsPatch::validate", Validate),
            )
        })
    }
    fn validate_submission(&self) -> crate::Result<()> {
        if let Some(patch) = &self.advanced {
            patch.validate_for_write()?;
        }
        self.validate_fields()?;
        crate::admin::preferences::validate_patch_budget(self)
    }
}

impl super::GeneralOptionsPatch {
    /// Count selected wire fields, including explicit clears.
    pub fn selected_field_count(&self) -> usize {
        usize::from(self.keep_temporaries_hours.is_some())
            + usize::from(self.progress_update_interval_seconds.is_some())
            + usize::from(self.max_folder_concurrency.is_some())
            + usize::from(self.max_dial_concurrent.is_some())
            + usize::from(self.max_concurrent_incoming_request_kib.is_some())
            + usize::from(self.set_low_priority.is_some())
            + usize::from(self.disable_system_sleep_on_sync.is_some())
            + usize::from(self.min_home_disk_free.is_some())
            + usize::from(self.temp_index_min_blocks.is_some())
            + usize::from(self.overwrite_remote_device_names_on_connect.is_some())
            + usize::from(self.send_full_index_on_upgrade.is_some())
            + usize::from(self.traffic_class.is_some())
    }
    /// Whether no fields were selected.
    pub fn is_empty(&self) -> bool {
        self.selected_field_count() == 0
    }
    /// Validate all selected fields before submission.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for an invalid field selection or incompatible values.
    pub fn validate(&self) -> crate::Result<()> {
        self.validate_submission().map_err(|error| {
            crate::core::validation_at(
                error,
                crate::error::context!("GeneralOptionsPatch::validate", Validate),
            )
        })
    }
    fn validate_submission(&self) -> crate::Result<()> {
        crate::admin::preferences::validate_patch(self)?;
        self.validate_fields()
    }
}

#[test]
fn disk_threshold_readback_cannot_bypass_write_checks() {
    for wire in [
        serde_json::json!({"value":-1,"unit":"GB"}),
        serde_json::json!({"value":101,"unit":"%"}),
        serde_json::json!({"value":1,"unit":"future"}),
    ] {
        let requirement: DiskFreeRequirement = serde_json::from_value(wire).unwrap();
        assert!(super::GeneralOptionsPatch::default()
            .min_home_disk_free(requirement)
            .validate()
            .is_err());
    }
}
