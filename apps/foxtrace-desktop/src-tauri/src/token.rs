//! Cryptographically secure ephemeral bearer token generation using
//! Windows `BCryptGenRandom`.

use std::io;

pub const TOKEN_BYTES: usize = 32;

/// Generates a 256-bit random token and returns it encoded as 64 lowercase hex characters.
pub fn generate_ephemeral_token_hex() -> io::Result<String> {
    let bytes = generate_token_bytes()?;
    Ok(hex::encode(bytes))
}

/// Generates 32 cryptographically secure random bytes via Windows `BCryptGenRandom`.
pub fn generate_token_bytes() -> io::Result<[u8; TOKEN_BYTES]> {
    let mut buf = [0u8; TOKEN_BYTES];
    #[cfg(windows)]
    {
        use windows_sys::Win32::Security::Cryptography::{
            BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        };
        // SAFETY: `buf` is a valid mutable 32-byte array and `BCRYPT_USE_SYSTEM_PREFERRED_RNG`
        // requires a null algorithm handle.
        let status = unsafe {
            BCryptGenRandom(
                std::ptr::null_mut(),
                buf.as_mut_ptr(),
                buf.len() as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status != 0 {
            return Err(io::Error::other(format!(
                "BCryptGenRandom failed with NTSTATUS 0x{status:08x}"
            )));
        }
        Ok(buf)
    }
    #[cfg(not(windows))]
    {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "FoxTrace desktop token generation targets Windows BCryptGenRandom",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::generate_ephemeral_token_hex;

    #[cfg(windows)]
    #[test]
    fn generates_distinct_64_char_hex_tokens() {
        let a = generate_ephemeral_token_hex();
        let b = generate_ephemeral_token_hex();
        assert!(a.is_ok(), "token a failed: {:?}", a.err());
        assert!(b.is_ok(), "token b failed: {:?}", b.err());
        if let (Ok(ta), Ok(tb)) = (a, b) {
            assert_eq!(ta.len(), 64);
            assert_eq!(tb.len(), 64);
            assert_ne!(ta, tb);
            assert!(ta.chars().all(|c| c.is_ascii_hexdigit()));
        }
    }
}
