//! Bounded MessagePack reads for isolated native state.
use std::{
    fs::File,
    io::{self, Read},
    path::Path,
};

/// Keep raw bytes for before/after comparisons.
///
/// # Errors
///
/// Returns an error if the settings file cannot be read or exceeds one MiB.
pub fn bytes(state: &Path) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    const LIMIT: u64 = 1024 * 1024;
    File::open(state.join("setting.dat"))?
        .take(LIMIT + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > LIMIT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "setting.dat exceeds observation bound",
        ));
    }
    Ok(bytes)
}

/// Leave version-specific schema checks to each caller.
///
/// # Errors
///
/// Returns an error if the bounded settings read or MessagePack decoding fails.
pub fn read(state: &Path) -> io::Result<rmpv::Value> {
    rmpv::decode::read_value(&mut io::Cursor::new(bytes(state)?))
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

/// Read the private GUI credential from the fixture's numeric fields.
///
/// # Errors
///
/// Returns an error if the GUI credential is absent or is not a string.
pub fn credential(config: &rmpv::Value) -> io::Result<&str> {
    config["4"]["6"]
        .as_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "private fixture key missing"))
}
