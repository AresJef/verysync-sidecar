//! Native LDAP settings, separate from actual GUI session authentication.
use crate::{LdapConfiguration, Result};

impl crate::admin::AdminClient<'_> {
    /// Read actual native directory settings. This does not connect to LDAP.
    /// Verify sign-in separately with a GUI session after reviewing the server and transport.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn ldap_configuration(self) -> Result<LdapConfiguration> {
        crate::error::at_entry!("AdminClient::ldap_configuration", async move {
            self.0
                .connection
                .get_json("read native LDAP configuration", "rest/config/ldap")
                .await
        })
        .await
    }
}
