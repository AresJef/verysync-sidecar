# Official VerySync accounts

Use these methods for the VerySync cloud account associated with the selected
instance. Use `GuiSession` for sign-in to the instance's management interface.
Read the cloud-account state to see whether the selected instance reports an
account. If the result of a login is uncertain, read that state before trying
again. Verify trial and licensed features through their own license results.

`admin().official_account_status()` reads the selected core's official-account object
with a fresh device identity check. `admin().login_official_account()` submits explicit
username/password credentials once; `admin().logout_official_account()` explicitly
changes the official-account session through the native GET endpoint. Login can
contact VerySync's account service and persist a native session. These operations
use the existing authenticated management connection.

```rust,no_run
use verysync_sidecar::{admin::OfficialAccountChange, admin::OfficialAccountCredentials, Client};

async fn log_in(
    client: &Client,
    credentials: &OfficialAccountCredentials,
) -> verysync_sidecar::Result<OfficialAccountChange> {
    client.admin().login_official_account(credentials).await
}
```

Check `expected_state_matches` and the returned `status`. A local UID
cannot establish whether the provider still accepts a token.

An empty account object or an explicitly nonpositive UID reports `LoggedOut`.
A positive UID reports `LoggedIn`, matching the fixed GUI's state test. A
nonempty future object without a usable UID reports `Unknown`; a null UID is
preserved in explicit extra data. Missing/null/nonobject account containers and
invalid UID types are response errors. The SDK does not coerce missing state to
an authenticated session or a successful logout.

The native acknowledgement is preserved as bounded private bytes. A successful
HTTP status is separate from the fresh observed state and
`expected_state_matches`. The fixed baseline can return HTTP 200 with a nested
`error` object. `Error::OfficialAccountRejected` preserves its signed native code
and private envelope. Code 5000 includes upstream network/service failures and
must not be classified automatically as an incorrect password or a rejected
management API key. Malformed acknowledgements and failed post-request reads
remain unknown mutation outcomes. No changing request is retried, reversed or
silently followed by license refresh, trial activation or restart.

Use `admin().login_official_account_and_verify` and `admin().logout_official_account_and_verify`
to keep the original reply and current account state in one report under a
single deadline. Supply a positive UID when you know the account expected on
the device. The SDK can then recognize an account that already matches, and
refuses to sign out a different account. Without an expected UID, a new
unacknowledged login can leave the selected account uncertain even if a later
read reports an active account. With `None`, an existing login blocks a
new login, while logout can affect any current account. Inspect `outcome`,
`original` and `observation_error` in the report before another request.

Credentials preserve input spelling. Usernames must be nonblank, at most 1024
UTF-8 bytes and contain no control characters; passwords must be nonempty, at
most 4096 bytes and contain no NUL. These are SDK input bounds. Ordinary Debug
and error formatting omit username/password, personal UIDs, session metadata and
native response text. Inspect explicit accessors and response bytes only when
needed. The core owns any persisted credentials/tokens.

Official accounts, GUI cookie login/logout, API-key authentication and licensed
entitlements have separate APIs and acceptance conditions. The SDK does not
register a cloud account or accept its terms. Official logout is not a claim
that every remote token has been revoked or that all commercial entitlements
have changed.

The isolated native case verifies an empty account, explicit empty-session
logout, actual code-5000 upstream failure while the test proxy refuses external
forwarding, unchanged GUI/configuration and identity, retained sample data,
empty state after explicit restart and normal owned exit. It does not send real
user credentials. Synthetic transport cases cover positive UID receipt shapes,
unknown/malformed state, mismatched readback, identity changes and single-request
semantics.

The released 0.1.0 crate with official VerySync v2.33.2 also passed a separate
live test with a dedicated ordinary cloud account. The test verified sign-in,
rejection of a wrong password by the account service (code 2404), the same
session after restart, and sign-out followed by an empty account state.
The blocked-network check above has its own code-5000 outcome. Pro entitlement,
trial activation, licensed tunnel sessions and enterprise control remain
separate positive cases.
