//! Supervises `foxtrace-backend.exe` bound strictly to loopback `127.0.0.1`
//! with an ephemeral port and 256-bit bearer token inside a Windows Job Object,
//! and resolves all FoxTrace sidecar executables across `target/` and `dist/`.

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::job_object::JobObject;
use crate::token::generate_ephemeral_token_hex;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

const READY_TIMEOUT: Duration = Duration::from_secs(6);
const MAX_READY_LINES: usize = 64;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackendStatus {
    Running,
    Stopped,
    Unavailable,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SidecarInventory {
    pub backend: Option<String>,
    pub broker: Option<String>,
    pub artifact_receiver: Option<String>,
    pub deob: Option<String>,
    pub recorder: Option<String>,
    pub mcp: Option<String>,
    pub browser: Option<String>,
    pub bin_dir: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BackendConnectionInfo {
    pub status: BackendStatus,
    pub base_url: Option<String>,
    pub token: Option<String>,
    pub port: Option<u16>,
    pub pid: Option<u32>,
    pub sessions_dir: String,
    pub binary_path: Option<String>,
    pub sidecars: SidecarInventory,
    pub error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct BackendReadyLine {
    ready: bool,
    host: String,
    port: u16,
    #[serde(default)]
    sessions_dir: Option<String>,
}

pub struct BackendSupervisor {
    job: Option<JobObject>,
    child: Option<Child>,
    sessions_dir: PathBuf,
    info: BackendConnectionInfo,
}

impl BackendSupervisor {
    pub fn new(sessions_dir: PathBuf) -> Self {
        let sessions_str = sessions_dir.to_string_lossy().into_owned();
        let sidecars = discover_sidecars();
        Self {
            job: None,
            child: None,
            sessions_dir,
            info: BackendConnectionInfo {
                status: BackendStatus::Stopped,
                base_url: None,
                token: None,
                port: None,
                pid: None,
                sessions_dir: sessions_str,
                binary_path: sidecars.backend.clone(),
                sidecars,
                error: None,
            },
        }
    }

    pub fn info(&self) -> BackendConnectionInfo {
        self.info.clone()
    }

    pub fn start(&mut self, sessions_dir: Option<PathBuf>) -> BackendConnectionInfo {
        self.stop();

        if let Some(dir) = sessions_dir {
            self.sessions_dir = dir;
        }
        let sessions_str = self.sessions_dir.to_string_lossy().into_owned();
        let sidecars = discover_sidecars();

        if let Err(err) = std::fs::create_dir_all(&self.sessions_dir) {
            self.info = BackendConnectionInfo {
                status: BackendStatus::Unavailable,
                base_url: None,
                token: None,
                port: None,
                pid: None,
                sessions_dir: sessions_str,
                binary_path: sidecars.backend.clone(),
                sidecars,
                error: Some(format!("Failed to create sessions directory: {err}")),
            };
            return self.info.clone();
        }

        let Some(ref bin_str) = sidecars.backend else {
            self.info = BackendConnectionInfo {
                status: BackendStatus::Unavailable,
                base_url: None,
                token: None,
                port: None,
                pid: None,
                sessions_dir: sessions_str,
                binary_path: None,
                sidecars,
                error: Some(
                    "foxtrace-backend.exe not found in dist/, target/release, or target/debug. Build the workspace or set FOXTRACE_BACKEND_EXE."
                        .to_string(),
                ),
            };
            return self.info.clone();
        };
        let binary_path = PathBuf::from(bin_str);
        let bin_str = bin_str.clone();

        let token = match generate_ephemeral_token_hex() {
            Ok(t) => t,
            Err(err) => {
                self.info = BackendConnectionInfo {
                    status: BackendStatus::Unavailable,
                    base_url: None,
                    token: None,
                    port: None,
                    pid: None,
                    sessions_dir: sessions_str,
                    binary_path: Some(bin_str),
                    sidecars,
                    error: Some(format!("Failed to generate bearer token: {err}")),
                };
                return self.info.clone();
            }
        };

        #[cfg(windows)]
        let job = match JobObject::create_kill_on_close() {
            Ok(j) => Some(j),
            Err(err) => {
                self.info = BackendConnectionInfo {
                    status: BackendStatus::Unavailable,
                    base_url: None,
                    token: None,
                    port: None,
                    pid: None,
                    sessions_dir: sessions_str,
                    binary_path: Some(bin_str),
                    sidecars,
                    error: Some(format!("Failed to create Windows Job Object: {err}")),
                };
                return self.info.clone();
            }
        };

        #[cfg(not(windows))]
        let job: Option<JobObject> = None;

        let mut cmd = Command::new(&binary_path);
        cmd.arg("--host")
            .arg("127.0.0.1")
            .arg("--port")
            .arg("0")
            .arg("--sessions-dir")
            .arg(&self.sessions_dir)
            .env("FOXTRACE_BACKEND_TOKEN", &token)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        if let Some(ref bin_dir) = sidecars.bin_dir {
            cmd.arg("--bin-dir").arg(bin_dir);
        } else if let Some(bin_dir) = binary_path.parent() {
            cmd.arg("--bin-dir").arg(bin_dir);
        }

        if let Some(ref browser_exe) = sidecars.browser {
            cmd.arg("--browser-exe").arg(browser_exe);
        }

        if let Some(ref deob_exe) = sidecars.deob {
            cmd.arg("--deob-exe").arg(deob_exe);
        }

        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(err) => {
                self.info = BackendConnectionInfo {
                    status: BackendStatus::Unavailable,
                    base_url: None,
                    token: None,
                    port: None,
                    pid: None,
                    sessions_dir: sessions_str,
                    binary_path: Some(bin_str),
                    sidecars,
                    error: Some(format!("Failed to launch foxtrace-backend.exe: {err}")),
                };
                return self.info.clone();
            }
        };

        let pid = child.id();

        if let Some(ref job_obj) = job
            && let Err(err) = job_obj.assign_pid(pid)
        {
            let _ = child.kill();
            let _ = child.wait();
            self.info = BackendConnectionInfo {
                status: BackendStatus::Unavailable,
                base_url: None,
                token: None,
                port: None,
                pid: None,
                sessions_dir: sessions_str,
                binary_path: Some(bin_str),
                sidecars,
                error: Some(format!(
                    "Failed to assign backend PID {pid} to Job Object (fail-closed): {err}"
                )),
            };
            return self.info.clone();
        }

        let Some(stdout) = child.stdout.take() else {
            let _ = child.kill();
            let _ = child.wait();
            self.info = BackendConnectionInfo {
                status: BackendStatus::Unavailable,
                base_url: None,
                token: None,
                port: None,
                pid: None,
                sessions_dir: sessions_str,
                binary_path: Some(bin_str),
                sidecars,
                error: Some("Backend stdout pipe unavailable".to_string()),
            };
            return self.info.clone();
        };

        if let Some(stderr) = child.stderr.take() {
            thread::spawn(move || {
                let reader = BufReader::new(stderr);
                for line in reader.lines().map_while(Result::ok) {
                    eprintln!("[foxtrace-backend stderr] {line}");
                }
            });
        }

        let (tx, rx) = mpsc::channel::<Result<BackendReadyLine, String>>();
        thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            let mut line = String::new();
            let mut sent = false;

            for _ in 0..MAX_READY_LINES {
                line.clear();
                match reader.read_line(&mut line) {
                    Ok(0) => break,
                    Ok(_) => {
                        let trimmed = line.trim();
                        if trimmed.starts_with('{')
                            && let Ok(parsed) = serde_json::from_str::<BackendReadyLine>(trimmed)
                        {
                            let _ = tx.send(Ok(parsed));
                            sent = true;
                            break;
                        }
                    }
                    Err(err) => {
                        let _ = tx.send(Err(format!("Failed reading backend stdout: {err}")));
                        sent = true;
                        break;
                    }
                }
            }

            if !sent {
                let _ = tx.send(Err(
                    "Backend exited before emitting JSON readiness line".to_string()
                ));
            }

            // Continue draining stdout so the child process never blocks on a full pipe.
            let mut drain_buf = String::new();
            while reader.read_line(&mut drain_buf).unwrap_or(0) > 0 {
                drain_buf.clear();
            }
        });

        let ready = match rx.recv_timeout(READY_TIMEOUT) {
            Ok(Ok(r)) => r,
            Ok(Err(msg)) => {
                let _ = child.kill();
                let _ = child.wait();
                self.info = BackendConnectionInfo {
                    status: BackendStatus::Unavailable,
                    base_url: None,
                    token: None,
                    port: None,
                    pid: None,
                    sessions_dir: sessions_str,
                    binary_path: Some(bin_str),
                    sidecars,
                    error: Some(msg),
                };
                return self.info.clone();
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                self.info = BackendConnectionInfo {
                    status: BackendStatus::Unavailable,
                    base_url: None,
                    token: None,
                    port: None,
                    pid: None,
                    sessions_dir: sessions_str,
                    binary_path: Some(bin_str),
                    sidecars,
                    error: Some(format!(
                        "Timed out waiting {}s for foxtrace-backend readiness",
                        READY_TIMEOUT.as_secs()
                    )),
                };
                return self.info.clone();
            }
        };

        if !ready.ready || ready.host != "127.0.0.1" || ready.port == 0 {
            let _ = child.kill();
            let _ = child.wait();
            self.info = BackendConnectionInfo {
                status: BackendStatus::Unavailable,
                base_url: None,
                token: None,
                port: None,
                pid: None,
                sessions_dir: sessions_str,
                binary_path: Some(bin_str),
                sidecars,
                error: Some(format!(
                    "Backend reported invalid bind endpoint ({}:{})",
                    ready.host, ready.port
                )),
            };
            return self.info.clone();
        }

        let resolved_sessions = ready.sessions_dir.unwrap_or(sessions_str);
        let base_url = format!("http://127.0.0.1:{}", ready.port);

        self.job = job;
        self.child = Some(child);
        self.info = BackendConnectionInfo {
            status: BackendStatus::Running,
            base_url: Some(base_url),
            token: Some(token),
            port: Some(ready.port),
            pid: Some(pid),
            sessions_dir: resolved_sessions,
            binary_path: Some(bin_str),
            sidecars,
            error: None,
        };
        self.info.clone()
    }

    pub fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        // Dropping the Windows Job Object guarantees termination of the entire child tree.
        self.job = None;
        self.info.status = BackendStatus::Stopped;
        self.info.pid = None;
    }
}

impl Drop for BackendSupervisor {
    fn drop(&mut self) {
        self.stop();
    }
}

pub fn default_sessions_dir() -> PathBuf {
    if let Ok(env_dir) = std::env::var("FOXTRACE_SESSIONS_DIR") {
        let trimmed = env_dir.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf));
    let cwd = std::env::current_dir().ok();
    let local_app_data = std::env::var("LOCALAPPDATA")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    resolve_default_sessions_dir(
        exe_dir.as_deref(),
        cwd.as_deref(),
        local_app_data.as_deref(),
    )
}

fn find_workspace_root(start: &Path) -> Option<PathBuf> {
    for ancestor in start.ancestors() {
        if ancestor.join("Cargo.toml").is_file() && ancestor.join("crates").is_dir() {
            return Some(ancestor.to_path_buf());
        }
    }
    None
}

pub fn resolve_default_sessions_dir(
    exe_dir: Option<&Path>,
    cwd: Option<&Path>,
    local_app_data: Option<&Path>,
) -> PathBuf {
    if let Some(dir) = exe_dir
        && let Some(repo) = find_workspace_root(dir)
    {
        return repo.join("sessions");
    }
    if let Some(dir) = cwd
        && let Some(repo) = find_workspace_root(dir)
    {
        return repo.join("sessions");
    }
    if let Some(dir) = exe_dir {
        let sibling = dir.join("sessions");
        if sibling.is_dir() || std::fs::create_dir_all(&sibling).is_ok() {
            return sibling;
        }
    }
    if let Some(local) = local_app_data {
        return local.join("FoxTrace").join("sessions");
    }
    if let Some(dir) = cwd {
        return dir.join("sessions");
    }
    PathBuf::from("sessions")
}

fn exe_filename(stem: &str) -> String {
    if cfg!(windows) {
        format!("{stem}.exe")
    } else {
        stem.to_string()
    }
}

pub fn discover_sidecars() -> SidecarInventory {
    let mut search_roots: Vec<PathBuf> = Vec::new();
    let mut direct_bin_dirs: Vec<PathBuf> = Vec::new();

    if let Ok(env_bin_dir) = std::env::var("FOXTRACE_BIN_DIR") {
        let p = PathBuf::from(env_bin_dir.trim());
        if p.is_dir() {
            direct_bin_dirs.push(p);
        }
    }

    if let Ok(exe) = std::env::current_exe()
        && let Some(parent) = exe.parent()
    {
        direct_bin_dirs.push(parent.to_path_buf());
        for ancestor in parent.ancestors().take(8) {
            search_roots.push(ancestor.to_path_buf());
        }
    }

    if let Ok(cwd) = std::env::current_dir() {
        for ancestor in cwd.ancestors().take(6) {
            search_roots.push(ancestor.to_path_buf());
        }
    }

    let mut inv = discover_sidecars_from_roots(&direct_bin_dirs, &search_roots);

    if let Ok(explicit) = std::env::var("FOXTRACE_BACKEND_EXE") {
        let path = PathBuf::from(explicit.trim());
        if path.is_file() {
            inv.backend = Some(path.to_string_lossy().into_owned());
            if let Some(parent) = path.parent() {
                inv.bin_dir = Some(parent.to_string_lossy().into_owned());
            }
        }
    }
    if let Ok(explicit) = std::env::var("FOXTRACE_BROWSER_EXE") {
        let path = PathBuf::from(explicit.trim());
        if path.is_file() {
            inv.browser = Some(path.to_string_lossy().into_owned());
        }
    }
    if let Ok(explicit) = std::env::var("FOXTRACE_DEOB_EXE") {
        let path = PathBuf::from(explicit.trim());
        if path.is_file() {
            inv.deob = Some(path.to_string_lossy().into_owned());
        }
    }

    inv
}

/// Deterministic sidecar binary lookup across packaged `dist/` layouts and
/// Cargo `target/release` / `target/debug` directories.
pub fn discover_sidecars_from_roots(
    direct_bin_dirs: &[PathBuf],
    search_roots: &[PathBuf],
) -> SidecarInventory {
    let mut service_dirs: Vec<PathBuf> = Vec::new();
    let mut browser_dirs: Vec<PathBuf> = Vec::new();

    for dir in direct_bin_dirs {
        push_unique(&mut service_dirs, dir.clone());
        push_unique(&mut browser_dirs, dir.clone());
    }

    for root in search_roots {
        // Packaged Windows distributions
        for segments in [
            &["dist", "foxtrace-win64"][..],
            &["dist", "bin"][..],
            &["dist"][..],
            &["target", "release"][..],
            &["target", "debug"][..],
        ] {
            push_unique(&mut service_dirs, join_segments(root, segments));
        }

        // Packaged and dev Firefox/Camoucat browser output paths
        for segments in [
            &["dist", "foxtrace-browser-win64"][..],
            &["dist", "foxtrace-win64"][..],
            &["dist"][..],
            &["browser", "dist", "foxtrace-browser-win64"][..],
            &["browser", "worktree", "firefox-159.0", "obj-foxtrace-dev", "dist", "bin"][..],
            &["browser", "worktree", "firefox-159.0", "obj-foxtrace-release", "dist", "bin"][..],
            &["target", "release"][..],
            &["target", "debug"][..],
        ] {
            push_unique(&mut browser_dirs, join_segments(root, segments));
        }
    }

    let backend_path = find_in_dirs(&service_dirs, &exe_filename("foxtrace-backend"));
    let preferred_bin_dir = backend_path
        .as_ref()
        .and_then(|p| p.parent())
        .map(Path::to_path_buf);

    let mut ordered_service_dirs = Vec::new();
    if let Some(ref pref) = preferred_bin_dir {
        push_unique(&mut ordered_service_dirs, pref.clone());
    }
    for dir in service_dirs {
        push_unique(&mut ordered_service_dirs, dir);
    }

    let broker_path = find_in_dirs(&ordered_service_dirs, &exe_filename("foxtrace-broker"));
    let receiver_path = find_in_dirs(
        &ordered_service_dirs,
        &exe_filename("foxtrace-artifact-receiver"),
    );
    let deob_path = find_in_dirs(&ordered_service_dirs, &exe_filename("foxtrace-deob"));
    let recorder_path = find_in_dirs(&ordered_service_dirs, &exe_filename("foxtrace-recorder"));
    let mcp_path = find_in_dirs(&ordered_service_dirs, &exe_filename("foxtrace-mcp"));
    let browser_names = [exe_filename("foxtrace"), exe_filename("camoucat")];
    let browser_path = find_first_matching_in_dirs(&browser_dirs, &browser_names);

    SidecarInventory {
        backend: path_to_string(backend_path),
        broker: path_to_string(broker_path),
        artifact_receiver: path_to_string(receiver_path),
        deob: path_to_string(deob_path),
        recorder: path_to_string(recorder_path),
        mcp: path_to_string(mcp_path),
        browser: path_to_string(browser_path),
        bin_dir: path_to_string(preferred_bin_dir),
    }
}

fn join_segments(root: &Path, segments: &[&str]) -> PathBuf {
    let mut path = root.to_path_buf();
    for seg in segments {
        path.push(seg);
    }
    path
}

fn push_unique(vec: &mut Vec<PathBuf>, path: PathBuf) {
    if !vec.iter().any(|existing| existing == &path) {
        vec.push(path);
    }
}

fn find_in_dirs(dirs: &[PathBuf], file_name: &str) -> Option<PathBuf> {
    dirs.iter()
        .map(|d| d.join(file_name))
        .find(|candidate| candidate.is_file())
}

fn find_first_matching_in_dirs(dirs: &[PathBuf], file_names: &[String]) -> Option<PathBuf> {
    for dir in dirs {
        for name in file_names {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn path_to_string(path: Option<PathBuf>) -> Option<String> {
    path.map(|p| p.to_string_lossy().into_owned())
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::{
        BackendReadyLine, discover_sidecars_from_roots, exe_filename, resolve_default_sessions_dir,
    };

    #[test]
    fn parses_backend_readiness_json() {
        let raw = r#"{"ready":true,"host":"127.0.0.1","port":49152,"sessions_dir":"F:\\FoxTrace\\sessions"}"#;
        let parsed = serde_json::from_str::<BackendReadyLine>(raw);
        assert!(parsed.is_ok(), "expected valid ready json: {:?}", parsed.err());
        if let Ok(p) = parsed {
            assert!(p.ready);
            assert_eq!(p.host, "127.0.0.1");
            assert_eq!(p.port, 49152);
            assert_eq!(p.sessions_dir.as_deref(), Some("F:\\FoxTrace\\sessions"));
        }
    }

    #[test]
    fn discovers_all_sidecars_across_target_debug_and_dist() {
        let root = std::env::temp_dir().join(format!(
            "foxtrace_sidecar_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);

        let target_debug = root.join("target").join("debug");
        let browser_dist = root.join("dist").join("foxtrace-browser-win64");
        assert!(fs::create_dir_all(&target_debug).is_ok());
        assert!(fs::create_dir_all(&browser_dist).is_ok());

        for stem in [
            "foxtrace-backend",
            "foxtrace-broker",
            "foxtrace-artifact-receiver",
            "foxtrace-deob",
            "foxtrace-recorder",
            "foxtrace-mcp",
        ] {
            let p = target_debug.join(exe_filename(stem));
            assert!(fs::write(&p, b"stub").is_ok());
        }
        assert!(fs::write(browser_dist.join(exe_filename("foxtrace")), b"stub").is_ok());

        let inv = discover_sidecars_from_roots(&[], std::slice::from_ref(&root));
        assert!(inv.backend.is_some());
        assert!(inv.broker.is_some());
        assert!(inv.artifact_receiver.is_some());
        assert!(inv.deob.is_some());
        assert!(inv.recorder.is_some());
        assert!(inv.mcp.is_some());
        assert!(inv.browser.is_some());
        assert_eq!(
            inv.bin_dir.as_deref(),
            Some(target_debug.to_string_lossy().as_ref())
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn falls_back_to_camoucat_exe_in_objdir_and_prefers_foxtrace_exe() {
        let root = std::env::temp_dir().join(format!(
            "foxtrace_camoucat_fallback_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);

        let obj_bin = root
            .join("browser")
            .join("worktree")
            .join("firefox-159.0")
            .join("obj-foxtrace-dev")
            .join("dist")
            .join("bin");
        assert!(fs::create_dir_all(&obj_bin).is_ok());

        let camoucat_exe = obj_bin.join(exe_filename("camoucat"));
        assert!(fs::write(&camoucat_exe, b"stub").is_ok());

        let inv_fallback = discover_sidecars_from_roots(&[], std::slice::from_ref(&root));
        assert_eq!(
            inv_fallback.browser.as_deref(),
            Some(camoucat_exe.to_string_lossy().as_ref())
        );

        let foxtrace_exe = obj_bin.join(exe_filename("foxtrace"));
        assert!(fs::write(&foxtrace_exe, b"stub").is_ok());

        let inv_preferred = discover_sidecars_from_roots(&[], std::slice::from_ref(&root));
        assert_eq!(
            inv_preferred.browser.as_deref(),
            Some(foxtrace_exe.to_string_lossy().as_ref())
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn resolves_default_sessions_dir_from_exe_repo_and_standalone_bundle() {
        let root = std::env::temp_dir().join(format!(
            "foxtrace_sessions_dir_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);

        // Case 1: Packaged exe inside repo (`<repo>/dist/foxtrace-win64-release`) launched from unrelated cwd
        let repo_root = root.join("repo");
        let repo_dist = repo_root.join("dist").join("foxtrace-win64-release");
        let fake_cwd = root.join("system32");
        assert!(fs::create_dir_all(repo_root.join("crates")).is_ok());
        assert!(fs::create_dir_all(&repo_dist).is_ok());
        assert!(fs::create_dir_all(&fake_cwd).is_ok());
        assert!(fs::write(repo_root.join("Cargo.toml"), b"[workspace]\n").is_ok());

        let resolved_repo = resolve_default_sessions_dir(Some(&repo_dist), Some(&fake_cwd), None);
        assert_eq!(resolved_repo, repo_root.join("sessions"));

        // Case 2: Standalone extracted bundle outside any repo -> sibling `sessions/` next to exe
        let standalone_dir = root.join("standalone");
        assert!(fs::create_dir_all(&standalone_dir).is_ok());
        let resolved_standalone =
            resolve_default_sessions_dir(Some(&standalone_dir), Some(&fake_cwd), None);
        assert_eq!(resolved_standalone, standalone_dir.join("sessions"));

        let _ = fs::remove_dir_all(&root);
    }
}
