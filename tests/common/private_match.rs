use verysync_sidecar::folders::FolderState;

#[allow(dead_code, reason = "Sync diagnostics only use the state label")]
pub fn require(matches: bool, role: &'static str) -> Result<(), &'static str> {
    if matches {
        Ok(())
    } else {
        Err(role)
    }
}

/// Return only static protocol labels, never an engine-provided unknown value.
#[allow(dead_code, reason = "Some fixture targets only compare private bytes")]
pub fn folder_state_label(state: &FolderState) -> &'static str {
    // as_str borrows its receiver, so take the label from a static known state.
    static KNOWN: &[FolderState] = &[
        FolderState::Idle,
        FolderState::Scanning,
        FolderState::ScanWaiting,
        FolderState::Syncing,
        FolderState::SyncWaiting,
        FolderState::Cleaning,
        FolderState::CleanWaiting,
        FolderState::Paused,
        FolderState::Error,
    ];
    KNOWN
        .iter()
        .find(|known| *known == state)
        .map_or("unknown", FolderState::as_str)
}
