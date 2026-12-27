pub(crate) fn encode_into<'a>(bytes: &[u8], buffer: &'a mut [u8]) -> &'a str {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let out = &mut buffer[..bytes.len() * 2];
    for (byte, pair) in bytes.iter().zip(out.as_chunks_mut::<2>().0) {
        pair[0] = HEX[usize::from(byte >> 4)];
        pair[1] = HEX[usize::from(byte & 15)];
    }
    std::str::from_utf8(out).expect("hex digits are ASCII")
}
pub(crate) fn encode_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    let mut buffer = [0; 128];
    for chunk in bytes.chunks(64) {
        out.push_str(encode_into(chunk, &mut buffer))
    }
    out
}
pub(crate) fn decode_fixed<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != N.checked_mul(2)? || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut bytes = [0; N];
    for (byte, pair) in bytes.iter_mut().zip(text.as_bytes().as_chunks::<2>().0) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(bytes)
}

// Read one extra byte to distinguish a growing file from an exact match.
// The digest is usable only when the returned length is within the bound.
pub(crate) fn sha256_file_bounded(
    file: &mut std::fs::File,
    max_bytes: u64,
) -> std::io::Result<(u64, [u8; 32])> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let mut input = file.take(max_bytes.saturating_add(1));
    let mut hash = Sha256::new();
    let mut buffer = [0; 64 * 1024];
    let mut total = 0;
    loop {
        let n = input.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        hash.update(&buffer[..n]);
    }
    Ok((total, hash.finalize().into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fixed_width_hex_is_ascii_and_unsigned() {
        let bytes = [0xab; 145];
        assert_eq!(encode_lower(&bytes), "ab".repeat(145));
        assert_eq!(decode_fixed::<145>(&"aB".repeat(145)), Some(bytes));
        for invalid in ["+1", "\u{e9}", "1", "zz", "012"] {
            assert_eq!(decode_fixed::<1>(invalid), None);
        }
    }

    #[test]
    fn hashing_stops_after_one_overflow_byte() -> std::io::Result<()> {
        use std::io::{Seek, Write};
        let mut file = tempfile::tempfile()?;
        file.write_all(&[42; 65539])?;
        file.rewind()?;
        let (count, _) = sha256_file_bounded(&mut file, 65536)?;
        assert_eq!(count, 65537);
        assert_eq!(file.stream_position()?, count);
        Ok(())
    }
}
