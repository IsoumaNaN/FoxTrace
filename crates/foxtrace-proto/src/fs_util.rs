//! Atomic local filesystem helpers and Windows QPC monotonic clock.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Return a monotonically increasing timestamp in nanoseconds using Windows
/// `QueryPerformanceCounter` (matching C++ `FoxTracePolicy.h`).
#[must_use]
pub fn monotonic_time_ns() -> u64 {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Performance::{
            QueryPerformanceCounter, QueryPerformanceFrequency,
        };
        let mut freq: i64 = 0;
        let mut counter: i64 = 0;
        // SAFETY: Both pointers refer to valid local `i64` variables.
        let ok_freq = unsafe { QueryPerformanceFrequency(&mut freq) };
        // SAFETY: `counter` refers to a valid local `i64` variable.
        let ok_cnt = unsafe { QueryPerformanceCounter(&mut counter) };
        if ok_freq == 0 || ok_cnt == 0 || freq <= 0 || counter <= 0 {
            return 0;
        }
        let ns = (counter as u128).saturating_mul(1_000_000_000u128) / (freq as u128);
        u64::try_from(ns).unwrap_or(u64::MAX)
    }
    #[cfg(not(windows))]
    {
        0
    }
}

/// Construct a unique temporary path inside the same parent directory as `target`.
#[must_use]
pub fn unique_temp_path(parent: &Path, stem: &str) -> PathBuf {
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    parent.join(format!(".{stem}.{pid}.{seq}.tmp"))
}

/// Guard that unconditionally removes a temporary file unless disarmed after commit.
pub struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    #[must_use]
    pub fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    #[must_use]
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    pub fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = fs::remove_file(path);
        }
    }
}

/// Atomically write `data` to `path` (creating parent directories if needed).
/// Writes to a unique sibling `.tmp` file, flushes buffers to disk (`sync_all`),
/// closes the handle, and atomically replaces `path`.
pub fn atomic_write_file(path: &Path, data: &[u8]) -> io::Result<()> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => {
            fs::create_dir_all(p)?;
            p
        }
        _ => Path::new("."),
    };
    let stem = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("foxtrace");
    let tmp_path = unique_temp_path(parent, stem);
    let mut guard = TempFileGuard::new(tmp_path.clone());

    {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        file.write_all(data)?;
        file.sync_all()?;
    }

    replace_file_atomic(&tmp_path, path)?;
    guard.disarm();
    Ok(())
}

/// Atomically move `tmp_path` to `dst_path` replacing any existing destination.
pub fn replace_file_atomic(tmp_path: &Path, dst_path: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{
            MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
        };
        let src_w: Vec<u16> = tmp_path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let dst_w: Vec<u16> = dst_path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        // SAFETY: `src_w` and `dst_w` are NUL-terminated UTF-16 paths valid for the call.
        let ok = unsafe {
            MoveFileExW(
                src_w.as_ptr(),
                dst_w.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        fs::rename(tmp_path, dst_path)
    }
}

/// Atomically commit an immutable content-addressed file from `tmp_path` to `dst_path`
/// WITHOUT overwriting if `dst_path` already exists.
///
/// Returns:
/// - `Ok(true)` if `tmp_path` was newly moved to `dst_path`.
/// - `Ok(false)` if `dst_path` already existed (deduplicated; caller should remove `tmp_path`).
pub fn atomic_commit_immutable(tmp_path: &Path, dst_path: &Path) -> io::Result<bool> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, ERROR_FILE_EXISTS};
        use windows_sys::Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_WRITE_THROUGH};

        let src_w: Vec<u16> = tmp_path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let dst_w: Vec<u16> = dst_path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        // SAFETY: `src_w` and `dst_w` are NUL-terminated UTF-16 paths valid for the call.
        // Omitting MOVEFILE_REPLACE_EXISTING guarantees atomic fail-if-exists semantics.
        let ok = unsafe { MoveFileExW(src_w.as_ptr(), dst_w.as_ptr(), MOVEFILE_WRITE_THROUGH) };
        if ok != 0 {
            return Ok(true);
        }
        let err = io::Error::last_os_error();
        if matches!(
            err.raw_os_error(),
            Some(code) if code == ERROR_ALREADY_EXISTS as i32 || code == ERROR_FILE_EXISTS as i32
        ) {
            return Ok(false);
        }
        Err(err)
    }
    #[cfg(not(windows))]
    {
        match fs::hard_link(tmp_path, dst_path) {
            Ok(()) => {
                let _ = fs::remove_file(tmp_path);
                Ok(true)
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(false),
            Err(e) => Err(e),
        }
    }
}
