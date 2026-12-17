//! GUI preferences share the existing single-write reload reconciliation.
use crate::{GuiPreferences, Result};

impl crate::admin::AdminClient<'_> {
    /// Read actual preferences, without exposing GUI credentials through this DTO.
    pub async fn gui_preferences(self) -> Result<GuiPreferences> {
        GuiPreferences::from_auth(&self.gui_authentication().await?)
    }
}
