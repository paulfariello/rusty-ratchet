pub fn unhex(hex: &str) -> Vec<u8> {
    assert!(hex.len().is_multiple_of(2), "odd hex length");
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("valid hex"))
        .collect()
}

pub fn unhex_array<const N: usize>(hex: &str) -> [u8; N] {
    unhex(hex).try_into().expect("hex of the expected length")
}

/// libsignal's `TEST_ARRAY_16*` and `TEST_ARRAY_32*` inputs: consecutive bytes from `offset`.
pub fn test_array_16(offset: u8) -> [u8; 16] {
    std::array::from_fn(|i| offset + i as u8)
}

pub fn test_array_32(offset: u8) -> [u8; 32] {
    std::array::from_fn(|i| offset + i as u8)
}

pub fn tohex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Drop wipes the secrets `Zeroize` wipes; memory after a drop cannot be read without unsafe code.
pub fn assert_zeroize_on_drop<T: zeroize::Zeroize + zeroize::ZeroizeOnDrop>() {}
