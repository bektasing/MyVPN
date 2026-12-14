use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use zeroize::Zeroize;

pub const WG_KEY_BYTE_LEN: usize = 32;
pub const WG_KEY_BASE64_LEN: usize = 44;

/// Validates that a WireGuard key is a canonical 32-byte standard base64 string.
/// Never echoes the raw input in error messages so secret keys cannot leak into logs.
pub fn validate_wg_key_format(raw: &str) -> Result<(), &'static str> {
    let trimmed = raw.trim();
    if trimmed.len() != WG_KEY_BASE64_LEN {
        return Err("expected a 44-character standard base64-encoded 32-byte WireGuard key");
    }

    let mut decoded = [0u8; WG_KEY_BYTE_LEN + 4];
    let decoded_len = STANDARD
        .decode_slice(trimmed.as_bytes(), &mut decoded)
        .map_err(|_| "invalid base64 encoding for WireGuard key")?;

    let is_valid_len = decoded_len == WG_KEY_BYTE_LEN;
    decoded.zeroize();

    if !is_valid_len {
        return Err("decoded WireGuard key must be exactly 32 bytes");
    }

    Ok(())
}

/// Wrapper for sensitive WireGuard key material (PrivateKey, PresharedKey).
///
/// - Never reveals key contents in `Debug` or `Display` output.
/// - Zeroizes underlying memory on drop.
/// - Compares in constant time for equal-length values.
#[derive(Clone)]
pub struct SecretKey(String);

impl SecretKey {
    /// Parses and validates a WireGuard base64 secret key.
    pub fn parse(raw: &str) -> Result<Self, &'static str> {
        let trimmed = raw.trim();
        validate_wg_key_format(trimmed)?;
        Ok(Self(trimmed.to_owned()))
    }

    /// Exposes the underlying secret value only at explicit trust boundaries
    /// (e.g. writing a `0600` config file).
    pub fn expose_secret(&self) -> &str {
        &self.0
    }
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl fmt::Display for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl PartialEq for SecretKey {
    fn eq(&self, other: &Self) -> bool {
        let a = self.0.as_bytes();
        let b = other.0.as_bytes();
        if a.len() != b.len() {
            return false;
        }
        let mut diff = 0u8;
        for (&x, &y) in a.iter().zip(b.iter()) {
            diff |= x ^ y;
        }
        diff == 0
    }
}

impl Eq for SecretKey {}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID_KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

    #[test]
    fn valid_key_parses_and_redacts_debug_and_display() {
        let key = SecretKey::parse(VALID_KEY).expect("valid 32-byte key");
        assert_eq!(format!("{key:?}"), "[REDACTED]");
        assert_eq!(format!("{key:#?}"), "[REDACTED]");
        assert_eq!(format!("{key}"), "[REDACTED]");
        assert!(!format!("{key:?}").contains("AAAA"));
        assert_eq!(key.expose_secret(), VALID_KEY);
    }

    #[test]
    fn invalid_key_rejected_without_leaking_input() {
        let bad = "super-secret-invalid-key-value";
        let err = SecretKey::parse(bad).unwrap_err();
        assert!(!err.contains(bad));
    }

    #[test]
    fn wrong_length_base64_rejected() {
        // 16 bytes base64
        let short = "AAAAAAAAAAAAAAAAAAAAAA==";
        assert!(SecretKey::parse(short).is_err());
    }
}
