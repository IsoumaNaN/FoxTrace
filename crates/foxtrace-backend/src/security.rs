use std::fs;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::error::ApiError;

/// Constant-time comparison of variable-length strings by comparing their SHA-256 digests
/// using `foxtrace_proto::constant_time_eq` (fixed 32 bytes, avoiding length timing leaks).
#[must_use]
pub fn constant_time_str_eq(a: &str, b: &str) -> bool {
    let ha: [u8; 32] = Sha256::digest(a.as_bytes()).into();
    let hb: [u8; 32] = Sha256::digest(b.as_bytes()).into();
    foxtrace_proto::constant_time_eq(&ha, &hb)
}

/// Validates that a bind host resolves strictly to a loopback IP (`127.0.0.1` or `::1`).
pub fn validate_loopback_host(host: &str) -> Result<IpAddr, ApiError> {
    let ip: IpAddr = host.parse().map_err(|_| {
        ApiError::BadRequest(format!(
            "invalid bind host '{host}': must be loopback IP 127.0.0.1 or ::1"
        ))
    })?;
    if !ip.is_loopback() {
        return Err(ApiError::BadRequest(format!(
            "refusing to bind non-loopback address '{ip}': FoxTrace backend is strictly loopback-only"
        )));
    }
    Ok(ip)
}

/// Validates CORS `Origin` headers strictly against local desktop/loopback origins.
#[must_use]
pub fn is_allowed_loopback_origin(origin: &str) -> bool {
    if origin == "tauri://localhost" || origin == "http://tauri.localhost" {
        return true;
    }
    let Some(rest) = origin.strip_prefix("http://") else {
        return false;
    };
    if rest == "localhost" || rest == "127.0.0.1" || rest == "[::1]" {
        return true;
    }
    for prefix in ["localhost:", "127.0.0.1:", "[::1]:"] {
        if let Some(port_str) = rest.strip_prefix(prefix) {
            return !port_str.is_empty()
                && port_str.len() <= 5
                && port_str.bytes().all(|b| b.is_ascii_digit())
                && port_str.parse::<u16>().is_ok();
        }
    }
    false
}

/// Validates session directory IDs (`^[A-Za-z0-9_-]{1,64}$`), preventing path traversal.
pub fn validate_session_id(id: &str) -> Result<(), ApiError> {
    if id.is_empty() || id.len() > 64 {
        return Err(ApiError::BadRequest(
            "session id must be 1..=64 ASCII alphanumeric, '_' or '-' characters".to_owned(),
        ));
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(ApiError::BadRequest(format!(
            "invalid characters in session id '{id}'"
        )));
    }
    Ok(())
}

/// Validates lowercase 64-character hex SHA-256 digests (`^[0-9a-f]{64}$`).
pub fn validate_sha256(sha: &str) -> Result<(), ApiError> {
    if sha.len() != 64 || !sha.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(ApiError::BadRequest(format!(
            "invalid sha256 digest '{sha}': expected 64 lowercase hex characters"
        )));
    }
    Ok(())
}

/// Resolves an existing session directory strictly contained inside `sessions_dir`.
pub fn resolve_existing_session_dir(
    sessions_dir: &Path,
    session_id: &str,
) -> Result<PathBuf, ApiError> {
    validate_session_id(session_id)?;
    let candidate = sessions_dir.join(session_id);
    if !candidate.is_dir() {
        return Err(ApiError::NotFound(format!(
            "session '{session_id}' not found"
        )));
    }
    let root_canon = fs::canonicalize(sessions_dir)?;
    let cand_canon = fs::canonicalize(&candidate)?;
    if !cand_canon.starts_with(&root_canon) {
        return Err(ApiError::BadRequest(
            "session directory escapes configured sessions root".to_owned(),
        ));
    }
    Ok(cand_canon)
}

/// Resolves a read-only blob path `blobs/<aa>/<sha256>.bin` strictly inside `<session_dir>/blobs/`.
pub fn resolve_blob_path(session_dir: &Path, sha256: &str) -> Result<PathBuf, ApiError> {
    validate_sha256(sha256)?;
    let prefix = &sha256[..2];
    let blobs_root = session_dir.join("blobs");
    let candidate = blobs_root.join(prefix).join(format!("{sha256}.bin"));
    if !candidate.is_file() {
        return Err(ApiError::NotFound(format!("artifact blob '{sha256}' not found")));
    }
    let root_canon = fs::canonicalize(&blobs_root)?;
    let cand_canon = fs::canonicalize(&candidate)?;
    if !cand_canon.starts_with(&root_canon) {
        return Err(ApiError::BadRequest(
            "artifact blob escapes session blobs directory".to_owned(),
        ));
    }
    Ok(cand_canon)
}

/// Atomically writes JSON to `target` via `foxtrace_proto::atomic_write_file`
/// (sibling temp file + `sync_all` + Windows `MoveFileExW`). Never writes into `blobs/` or evidence logs.
pub fn atomic_write_json<T: Serialize>(target: &Path, value: &T) -> io::Result<()> {
    let bytes = serde_json::to_vec_pretty(value)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    foxtrace_proto::atomic_write_file(target, &bytes)
}
