//! Tauri v2 IPC commands exposing native Windows dialogs, atomic file exports,
//! session directory selection, backend supervision, and unsaved-work guards.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, State, Window};
use tauri_plugin_dialog::DialogExt;

use crate::supervisor::BackendConnectionInfo;
use crate::AppState;

/// Hard upper bound for desktop export writes (64 MiB).
const MAX_EXPORT_BYTES: usize = 64 * 1024 * 1024;
static TMP_EXPORT_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Deserialize)]
pub struct SaveExportRequest {
    pub title: String,
    pub default_file_name: String,
    pub filter_name: String,
    pub extensions: Vec<String>,
    pub content: String,
}

#[derive(Debug, Serialize)]
pub struct SaveExportResult {
    pub saved: bool,
    pub path: Option<String>,
    pub bytes_written: usize,
}

#[tauri::command]
pub fn get_backend_connection(state: State<'_, AppState>) -> BackendConnectionInfo {
    state.backend_info()
}

#[tauri::command]
pub fn restart_backend(
    state: State<'_, AppState>,
    sessions_dir: Option<String>,
) -> Result<BackendConnectionInfo, String> {
    let dir = match sessions_dir {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(PathBuf::from(trimmed))
            }
        }
        None => None,
    };
    Ok(state.restart_backend(dir))
}

#[tauri::command]
pub async fn pick_session_directory(app: AppHandle) -> Result<Option<String>, String> {
    let picked = tauri::async_runtime::spawn_blocking(move || {
        app.dialog()
            .file()
            .set_title("Select FoxTrace Sessions Directory")
            .blocking_pick_folder()
    })
    .await
    .map_err(|err| format!("Folder dialog task failed: {err}"))?;

    match picked {
        Some(file_path) => {
            let path = file_path
                .into_path()
                .map_err(|err| format!("Selected directory is not a local filesystem path: {err}"))?;
            Ok(Some(path.to_string_lossy().into_owned()))
        }
        None => Ok(None),
    }
}

#[tauri::command]
pub async fn save_export_file(
    app: AppHandle,
    request: SaveExportRequest,
) -> Result<SaveExportResult, String> {
    let bytes = request.content.as_bytes();
    if bytes.len() > MAX_EXPORT_BYTES {
        return Err(format!(
            "Export payload ({} bytes) exceeds 64 MiB limit",
            bytes.len()
        ));
    }

    let safe_name = sanitize_file_name(&request.default_file_name);
    let sanitized_exts: Vec<String> = request
        .extensions
        .iter()
        .map(|ext| {
            ext.trim()
                .trim_start_matches('.')
                .chars()
                .filter(|c| c.is_ascii_alphanumeric())
                .collect::<String>()
        })
        .filter(|ext| !ext.is_empty())
        .collect();
    let title = request.title.clone();
    let filter_name = request.filter_name.clone();

    let selected = tauri::async_runtime::spawn_blocking(move || {
        let ext_refs: Vec<&str> = sanitized_exts.iter().map(String::as_str).collect();
        let mut dialog = app
            .dialog()
            .file()
            .set_title(&title)
            .set_file_name(&safe_name);
        if !ext_refs.is_empty() {
            dialog = dialog.add_filter(&filter_name, &ext_refs);
        }
        dialog.blocking_save_file()
    })
    .await
    .map_err(|err| format!("Save dialog task failed: {err}"))?;

    let Some(selected) = selected else {
        return Ok(SaveExportResult {
            saved: false,
            path: None,
            bytes_written: 0,
        });
    };

    let dest_path = selected
        .into_path()
        .map_err(|err| format!("Export target must be a local filesystem path: {err}"))?;

    let bytes_owned = bytes.to_vec();
    let written = bytes_owned.len();
    let dest_clone = dest_path.clone();
    tauri::async_runtime::spawn_blocking(move || atomic_write_file(&dest_clone, &bytes_owned))
        .await
        .map_err(|err| format!("Export write task failed: {err}"))?
        .map_err(|err| format!("Failed writing export file: {err}"))?;

    Ok(SaveExportResult {
        saved: true,
        path: Some(dest_path.to_string_lossy().into_owned()),
        bytes_written: written,
    })
}

#[tauri::command]
pub fn set_unsaved_changes(state: State<'_, AppState>, unsaved: bool) {
    state.set_unsaved_changes(unsaved);
}

#[tauri::command]
pub fn confirm_force_close(window: Window, state: State<'_, AppState>) -> Result<(), String> {
    state.set_unsaved_changes(false);
    state.shutdown_backend();
    window
        .destroy()
        .map_err(|err| format!("Failed closing window: {err}"))
}

pub fn sanitize_file_name(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| match c {
            '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|' | '\0' => '_',
            c if c.is_control() => '_',
            other => other,
        })
        .collect();
    let trimmed = cleaned.trim().trim_matches('.');
    if trimmed.is_empty() {
        "foxtrace-export.json".to_string()
    } else {
        trimmed.chars().take(120).collect()
    }
}

fn atomic_write_file(dest: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let file_name = dest
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "export".to_string());
    let seq = TMP_EXPORT_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".{file_name}.{}.{seq}.foxtrace.tmp", std::process::id());
    let tmp_path = dest.with_file_name(tmp_name);

    let write_res = (|| -> std::io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp_path, dest) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::sanitize_file_name;

    #[test]
    fn sanitizes_path_traversal_and_illegal_windows_chars() {
        assert_eq!(sanitize_file_name("../../evil:name?.har"), "_.._evil_name_.har");
        assert_eq!(sanitize_file_name("   ...  "), "foxtrace-export.json");
        assert_eq!(sanitize_file_name("session-1_redacted.har"), "session-1_redacted.har");
    }
}
