//! Native LDAP settings, separate from actual GUI session authentication.
use crate::{LdapConfiguration, Result};

impl crate::admin::AdminClient<'_> {
    /// Read actual native directory settings. This does not connect to LDAP.
    pub async fn ldap_configuration(self) -> Result<LdapConfiguration> {
        self.0
            .connection
            .get_json("read native LDAP configuration", "rest/config/ldap")
            .await
    }
}
