//! Inputs shared by isolated program fixtures.
/// Test fixture result.
pub type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// Decode a pinned SHA-256 digest without slicing UTF-8.
///
/// # Errors
///
/// Returns an error if the digest is not exactly 64 hexadecimal digits.
pub fn decode_sha256(hex: &str) -> TestResult<[u8; 32]> {
    if hex.len() != 64 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("expected 64 ASCII hexadecimal SHA-256 digits".into());
    }
    let mut digest = [0; 32];
    for (byte, pair) in digest.iter_mut().zip(hex.as_bytes().as_chunks::<2>().0) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair)?, 16)?;
    }
    Ok(digest)
}
