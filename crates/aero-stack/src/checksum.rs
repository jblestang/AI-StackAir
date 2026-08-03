//! ISO Fletcher-16 Checksum implementation for CLNP, ES-IS, and COTP protocols.

/// Computes the Fletcher-16 checksum over a byte slice according to ISO 8473 / ISO 8073.
///
/// Returns `(c0, c1)` pair.
pub fn fletcher16(data: &[u8]) -> (u8, u8) {
    let mut c0: u32 = 0;
    let mut c1: u32 = 0;

    for &byte in data {
        c0 = (c0 + byte as u32) % 255;
        c1 = (c1 + c0) % 255;
    }

    (c0 as u8, c1 as u8)
}

/// Verifies if the Fletcher-16 checksum of a complete header (with checksum bytes included) is valid.
///
/// In ISO protocols, a valid checksum results in `c0 == 0` and `c1 == 0` modulo 255.
pub fn verify_fletcher16(data: &[u8]) -> bool {
    if data.is_empty() {
        return false;
    }
    let (c0, c1) = fletcher16(data);
    c0 == 0 && c1 == 0
}

/// Computes and writes the 2-byte Fletcher-16 checksum into `checksum_offset` and `checksum_offset + 1`.
///
/// Per ISO 8473 §7.5:
/// `x = ((L - p) * c0 - c1) mod 255`
/// `y = ((p - L - 1) * c0 + c1) mod 255`
/// where L is the total header length, p is 1-based index of the first checksum byte.
pub fn calculate_fletcher16_bytes(header: &mut [u8], checksum_offset: usize) {
    let l = header.len();
    if checksum_offset + 1 >= l {
        return;
    }

    // Zero out checksum bytes before calculation
    header[checksum_offset] = 0;
    header[checksum_offset + 1] = 0;

    let p = checksum_offset + 1; // 1-based index

    let mut c0: u32 = 0;
    let mut c1: u32 = 0;

    for &b in header.iter() {
        c0 = (c0 + b as u32) % 255;
        c1 = (c1 + c0) % 255;
    }

    let p_i32 = p as i32;
    let l_i32 = l as i32;
    let c0_i32 = c0 as i32;
    let c1_i32 = c1 as i32;

    let mut x = ((l_i32 - p_i32) * c0_i32 - c1_i32) % 255;
    if x <= 0 {
        x += 255;
    }

    let mut y = ((p_i32 - l_i32 - 1) * c0_i32 + c1_i32) % 255;
    if y <= 0 {
        y += 255;
    }

    header[checksum_offset] = x as u8;
    header[checksum_offset + 1] = y as u8;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fletcher16_calculation_and_verification() {
        let mut header = [0x81, 0x14, 0x01, 0x1c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        calculate_fletcher16_bytes(&mut header, 4);
        assert!(verify_fletcher16(&header));
    }
}
