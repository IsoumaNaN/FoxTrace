import type { BackendConnectionInfo, SaveExportResult } from "../types/api";

export interface SaveExportParams {
  title: string;
  defaultFileName: string;
  filterName: string;
  extensions: string[];
  content: string;
}

export function isTauriRuntime(): boolean {
  return (
    typeof window !== "undefined" &&
    ("__TAURI_INTERNALS__" in window || "__TAURI__" in window)
  );
}

async function tauriInvoke<T>(command: string, args?: Record<string, unknown>): Promise<T> {
  const { invoke } = await import("@tauri-apps/api/core");
  return invoke<T>(command, args);
}

export async function getBackendConnection(): Promise<BackendConnectionInfo> {
  if (isTauriRuntime()) {
    return tauriInvoke<BackendConnectionInfo>("get_backend_connection");
  }
  // Browser-only Vite dev fallback (connects to manually launched loopback backend if env configured)
  const devUrl =
    (import.meta.env.VITE_FOXTRACE_BACKEND_URL as string | undefined) ?? "http://127.0.0.1:47100";
  const devToken = (import.meta.env.VITE_FOXTRACE_BACKEND_TOKEN as string | undefined) ?? "";
  let parsedPort = 47100;
  try {
    parsedPort = Number(new URL(devUrl).port) || 47100;
  } catch {
    parsedPort = 47100;
  }
  return {
    status: devToken ? "running" : "unavailable",
    base_url: devUrl,
    token: devToken || null,
    port: parsedPort,
    pid: null,
    sessions_dir: "./sessions",
    binary_path: null,
    error: devToken
      ? null
      : "Running in browser preview mode. Launch via Tauri desktop app or set VITE_FOXTRACE_BACKEND_TOKEN.",
  };
}

export async function restartBackend(sessionsDir?: string): Promise<BackendConnectionInfo> {
  if (isTauriRuntime()) {
    return tauriInvoke<BackendConnectionInfo>("restart_backend", {
      sessionsDir: sessionsDir ?? null,
    });
  }
  return getBackendConnection();
}

export async function pickSessionDirectory(): Promise<string | null> {
  if (isTauriRuntime()) {
    return tauriInvoke<string | null>("pick_session_directory");
  }
  return null;
}

export async function saveExportFile(params: SaveExportParams): Promise<SaveExportResult> {
  if (isTauriRuntime()) {
    return tauriInvoke<SaveExportResult>("save_export_file", {
      request: {
        title: params.title,
        default_file_name: params.defaultFileName,
        filter_name: params.filterName,
        extensions: params.extensions,
        content: params.content,
      },
    });
  }

  // Fallback browser download for standalone Vite preview
  const blob = new Blob([params.content], { type: "application/json;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = params.defaultFileName;
  anchor.click();
  URL.revokeObjectURL(url);
  return {
    saved: true,
    path: params.defaultFileName,
    bytes_written: new TextEncoder().encode(params.content).byteLength,
  };
}

export async function setUnsavedChanges(unsaved: boolean): Promise<void> {
  if (isTauriRuntime()) {
    await tauriInvoke<void>("set_unsaved_changes", { unsaved });
  }
}

export async function confirmForceClose(): Promise<void> {
  if (isTauriRuntime()) {
    await tauriInvoke<void>("confirm_force_close");
  }
}

export async function listenCloseRequested(handler: () => void): Promise<() => void> {
  if (!isTauriRuntime()) {
    return () => {};
  }
  const { listen } = await import("@tauri-apps/api/event");
  return listen("foxtrace://close-requested", () => {
    handler();
  });
}
