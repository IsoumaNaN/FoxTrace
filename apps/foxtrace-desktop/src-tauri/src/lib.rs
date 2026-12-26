mod commands;
mod job_object;
mod supervisor;
mod token;

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use tauri::{Emitter, Manager, RunEvent, WindowEvent};

use crate::supervisor::{default_sessions_dir, BackendConnectionInfo, BackendSupervisor};

pub struct AppState {
    supervisor: Mutex<BackendSupervisor>,
    unsaved_changes: AtomicBool,
}

impl AppState {
    fn new() -> Self {
        Self {
            supervisor: Mutex::new(BackendSupervisor::new(default_sessions_dir())),
            unsaved_changes: AtomicBool::new(false),
        }
    }

    pub fn backend_info(&self) -> BackendConnectionInfo {
        match self.supervisor.lock() {
            Ok(guard) => guard.info(),
            Err(poisoned) => poisoned.into_inner().info(),
        }
    }

    pub fn start_backend(&self, sessions_dir: Option<PathBuf>) -> BackendConnectionInfo {
        match self.supervisor.lock() {
            Ok(mut guard) => guard.start(sessions_dir),
            Err(poisoned) => poisoned.into_inner().start(sessions_dir),
        }
    }

    pub fn restart_backend(&self, sessions_dir: Option<PathBuf>) -> BackendConnectionInfo {
        self.start_backend(sessions_dir)
    }

    pub fn shutdown_backend(&self) {
        match self.supervisor.lock() {
            Ok(mut guard) => guard.stop(),
            Err(poisoned) => poisoned.into_inner().stop(),
        }
    }

    pub fn set_unsaved_changes(&self, unsaved: bool) {
        self.unsaved_changes.store(unsaved, Ordering::SeqCst);
    }

    pub fn has_unsaved_changes(&self) -> bool {
        self.unsaved_changes.load(Ordering::SeqCst)
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let state = AppState::new();

    let app_result = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(state)
        .setup(|app| {
            let app_state = app.state::<AppState>();
            let _ = app_state.start_backend(None);
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                let app_state = window.state::<AppState>();
                if app_state.has_unsaved_changes() {
                    api.prevent_close();
                    let _ = window.emit("foxtrace://close-requested", ());
                } else {
                    app_state.shutdown_backend();
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_backend_connection,
            commands::restart_backend,
            commands::pick_session_directory,
            commands::save_export_file,
            commands::set_unsaved_changes,
            commands::confirm_force_close,
        ])
        .build(tauri::generate_context!());

    match app_result {
        Ok(app) => {
            app.run(|app_handle, event| {
                if let RunEvent::Exit = event {
                    let app_state = app_handle.state::<AppState>();
                    app_state.shutdown_backend();
                }
            });
        }
        Err(err) => {
            eprintln!("Failed building FoxTrace desktop application: {err}");
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn embeds_frontend_dist_index_html_by_default() {
        assert!(
            !tauri::is_dev(),
            "foxtrace-desktop default build must enable custom-protocol (embedded frontendDist)"
        );
        let ctx: tauri::Context<tauri::Wry> = tauri::generate_context!();
        let index = ctx.assets().get(&"index.html".into());
        assert!(
            index.is_some(),
            "embedded frontendDist must include index.html so release exe never hits devUrl"
        );
        if let Some(bytes) = index {
            let html = String::from_utf8_lossy(&bytes);
            assert!(
                html.contains("FoxTrace"),
                "embedded index.html must contain FoxTrace document"
            );
            assert!(
                html.contains("http://ipc.localhost"),
                "embedded index.html CSP must allow http://ipc.localhost"
            );
        }
    }
}
