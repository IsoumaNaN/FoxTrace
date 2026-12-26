use std::fs;
use std::io;
use std::path::Path;

use crate::fs_util::atomic_write_file;
use crate::ipc::LOCAL_IPC_TOKEN_SIZE;

const MAX_TOKEN_FILE_BYTES: u64 = 4096;

/// Generate a 256-bit cryptographically secure random token using Windows BCryptGenRandom.
pub fn generate_token() -> io::Result<[u8; LOCAL_IPC_TOKEN_SIZE]> {
    let mut buf = [0u8; LOCAL_IPC_TOKEN_SIZE];
    #[cfg(windows)]
    {
        use windows_sys::Win32::Security::Cryptography::{
            BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        };
        // SAFETY: `buf` is a valid mutable byte slice of length 32, and
        // BCRYPT_USE_SYSTEM_PREFERRED_RNG requires a null algorithm handle.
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
    }
    #[cfg(not(windows))]
    {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "FoxTrace token generator targets Windows BCryptGenRandom",
        ));
    }
    Ok(buf)
}

/// Constant-time 32-byte token comparison preventing timing side-channels.
#[must_use]
pub fn constant_time_eq(a: &[u8; LOCAL_IPC_TOKEN_SIZE], b: &[u8; LOCAL_IPC_TOKEN_SIZE]) -> bool {
    let mut diff: u8 = 0;
    for i in 0..LOCAL_IPC_TOKEN_SIZE {
        diff |= std::hint::black_box(a[i] ^ b[i]);
    }
    std::hint::black_box(diff) == 0
}

pub fn write_token_file(path: &Path, token: &[u8; LOCAL_IPC_TOKEN_SIZE]) -> io::Result<()> {
    let encoded = hex::encode(token);
    atomic_write_file(path, encoded.as_bytes())
}

pub fn load_token_file(path: &Path) -> io::Result<[u8; LOCAL_IPC_TOKEN_SIZE]> {
    let meta = fs::metadata(path)?;
    if meta.len() > MAX_TOKEN_FILE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "token file {} size {} exceeds limit {MAX_TOKEN_FILE_BYTES}",
                path.display(),
                meta.len()
            ),
        ));
    }
    let raw = fs::read_to_string(path)?;
    let trimmed = raw.trim();
    let decoded = hex::decode(trimmed).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid hex token in {}: {e}", path.display()),
        )
    })?;
    if decoded.len() != LOCAL_IPC_TOKEN_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "token in {} has length {}, expected {LOCAL_IPC_TOKEN_SIZE}",
                path.display(),
                decoded.len()
            ),
        ));
    }
    let mut out = [0u8; LOCAL_IPC_TOKEN_SIZE];
    out.copy_from_slice(&decoded);
    Ok(out)
}
