//! GUI preferences share the existing single-write reload reconciliation.
use crate::{GuiPreferences, Result};

impl crate::admin::AdminClient<'_> {
    /// Read actual preferences, without exposing GUI credentials through this DTO.
    /// Use `gui_authentication` to check the sign-in mode separately.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn gui_preferences(self) -> Result<GuiPreferences> {
        crate::error::at_entry!("AdminClient::gui_preferences", async move {
            GuiPreferences::from_auth(&self.gui_authentication().await?)
        })
        .await
    }
}
