import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  IconCode,
  IconCpu,
  IconEvidence,
  IconFingerprint,
  IconFlow,
  IconNotebook,
  IconServer,
  IconTerminal,
  IconTraffic,
  IconWrench,
} from "./components/Icons";
import { NewSessionModal } from "./components/NewSessionModal";
import { SessionControlBar } from "./components/SessionControlBar";
import { FoxTraceApiClient } from "./lib/apiClient";
import {
  confirmForceClose,
  getBackendConnection,
  listenCloseRequested,
  pickSessionDirectory,
  restartBackend,
  setUnsavedChanges,
} from "./lib/tauriBridge";
import type {
  BackendConnectionInfo,
  CollectionItem,
  CompletenessReport,
  SessionSummary,
  StartSessionRequest,
  TrafficDetail,
} from "./types/api";
import { BackendView } from "./views/BackendView";
import { ConsoleView } from "./views/ConsoleView";
import { EvidenceView } from "./views/EvidenceView";
import { FingerprintingView } from "./views/FingerprintingView";
import { FlowView } from "./views/FlowView";
import { NotebookView } from "./views/NotebookView";
import { SourcesView } from "./views/SourcesView";
import { ToolsView } from "./views/ToolsView";
import { TrafficView } from "./views/TrafficView";
import { VmView } from "./views/VmView";

type WorkbenchTab =
  | "traffic"
  | "fingerprinting"
  | "sources"
  | "flow"
  | "vm"
  | "backend"
  | "evidence"
  | "notebook"
  | "tools"
  | "console";

const TAB_SHORTCUT_ORDER: readonly WorkbenchTab[] = [
  "traffic",
  "fingerprinting",
  "sources",
  "flow",
  "vm",
  "backend",
  "evidence",
  "notebook",
  "tools",
  "console",
];

interface ToastMessage {
  text: string;
  tone: "ok" | "warn" | "danger";
}

interface NavItemDef {
  id: WorkbenchTab;
  label: string;
  icon: React.ReactNode;
  shortcut: string;
  count?: number;
}

function isEditableTarget(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) {
    return false;
  }
  const tag = target.tagName;
  return (
    tag === "INPUT" ||
    tag === "TEXTAREA" ||
    tag === "SELECT" ||
    target.isContentEditable
  );
}

export function App() {
  const [theme, setTheme] = useState<"dark" | "light">(() => {
    const saved = typeof localStorage !== "undefined" ? localStorage.getItem("foxtrace-theme") : null;
    return saved === "light" ? "light" : "dark";
  });

  const [activeTab, setActiveTab] = useState<WorkbenchTab>("traffic");
  const [backend, setBackend] = useState<BackendConnectionInfo | null>(null);
  const [sessions, setSessions] = useState<SessionSummary[]>([]);
  const [selectedSessionId, setSelectedSessionId] = useState<string | null>(null);
  const [completeness, setCompleteness] = useState<CompletenessReport | null>(null);
  const [newSessionOpen, setNewSessionOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [toast, setToast] = useState<ToastMessage | null>(null);

  const [focusRequestId, setFocusRequestId] = useState<number | null>(null);
  const [focusEvidenceSeq, setFocusEvidenceSeq] = useState<number | null>(null);
  const [pendingPin, setPendingPin] = useState<{ requestId: number; summary: string } | null>(null);
  const [pendingTemplate, setPendingTemplate] = useState<CollectionItem | null>(null);

  const [notebookDirty, setNotebookDirty] = useState(false);
  const [closeGuardPrompt, setCloseGuardPrompt] = useState(false);

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
    if (typeof localStorage !== "undefined") {
      localStorage.setItem("foxtrace-theme", theme);
    }
  }, [theme]);

  const notify = useCallback((text: string, tone: "ok" | "warn" | "danger" = "ok") => {
    setToast({ text, tone });
  }, []);

  useEffect(() => {
    if (!toast) return;
    const timer = window.setTimeout(() => setToast(null), 5000);
    return () => window.clearTimeout(timer);
  }, [toast]);

  // Bootstrap Tauri backend connection info
  useEffect(() => {
    let mounted = true;
    getBackendConnection()
      .then((info) => {
        if (mounted) setBackend(info);
      })
      .catch((err) => {
        if (mounted) {
          setBackend({
            status: "unavailable",
            base_url: null,
            token: null,
            port: null,
            pid: null,
            sessions_dir: "./sessions",
            binary_path: null,
            error: err instanceof Error ? err.message : String(err),
          });
        }
      });
    return () => {
      mounted = false;
    };
  }, []);

  // Wire unsaved-work close guard between NotebookView and Rust Tauri window event
  useEffect(() => {
    void setUnsavedChanges(notebookDirty);
  }, [notebookDirty]);

  useEffect(() => {
    let unlisten: (() => void) | null = null;
    listenCloseRequested(() => {
      setCloseGuardPrompt(true);
    }).then((fn) => {
      unlisten = fn;
    });
    return () => {
      unlisten?.();
    };
  }, []);

  const api = useMemo(() => {
    if (backend?.status === "running" && backend.base_url && backend.token) {
      try {
        return new FoxTraceApiClient(backend.base_url, backend.token);
      } catch {
        return null;
      }
    }
    return null;
  }, [backend]);

  const activeSession = useMemo(
    () => sessions.find((s) => s.id === selectedSessionId) ?? null,
    [sessions, selectedSessionId],
  );

  const refreshSessions = useCallback(
    async (signal?: AbortSignal) => {
      if (!api) {
        setSessions([]);
        setCompleteness(null);
        return;
      }
      try {
        const res = await api.listSessions(signal);
        setSessions(res.sessions);
        setSelectedSessionId((current) => {
          if (current && res.sessions.some((s) => s.id === current)) {
            return current;
          }
          return res.sessions[0]?.id ?? null;
        });
      } catch (err) {
        if ((err as Error).name !== "AbortError") {
          notify(
            `Failed fetching sessions: ${err instanceof Error ? err.message : String(err)}`,
            "danger",
          );
        }
      }
    },
    [api, notify],
  );

  const refreshCompleteness = useCallback(
    async (sessionId: string | null, signal?: AbortSignal) => {
      if (!api || !sessionId) {
        setCompleteness(null);
        return;
      }
      try {
        const report = await api.getCompleteness(sessionId, signal);
        setCompleteness(report);
      } catch {
        // Keep last known verdict on transient polling error
      }
    },
    [api],
  );

  useEffect(() => {
    const ctrl = new AbortController();
    void refreshSessions(ctrl.signal);
    return () => ctrl.abort();
  }, [refreshSessions]);

  useEffect(() => {
    const ctrl = new AbortController();
    void refreshCompleteness(selectedSessionId, ctrl.signal);
    return () => ctrl.abort();
  }, [selectedSessionId, refreshCompleteness]);

  // Poll completeness & session counters every 3s while active capture is running
  useEffect(() => {
    if (!api || !activeSession?.active) return;
    const id = window.setInterval(() => {
      void refreshSessions();
      void refreshCompleteness(activeSession.id);
    }, 3000);
    return () => window.clearInterval(id);
  }, [api, activeSession?.active, activeSession?.id, refreshSessions, refreshCompleteness]);

  const handleRefreshAll = useCallback(() => {
    void refreshSessions();
    void refreshCompleteness(selectedSessionId);
  }, [refreshSessions, refreshCompleteness, selectedSessionId]);

  const isBackendRunning = backend?.status === "running";

  // Global workbench keyboard shortcuts: Ctrl+1..0 (tabs), Ctrl+N (new session), F5 (refresh)
  useEffect(() => {
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === "F5") {
        event.preventDefault();
        if (isBackendRunning && !busy) {
          handleRefreshAll();
        }
        return;
      }

      if (!event.ctrlKey || event.altKey || event.metaKey || event.shiftKey) {
        return;
      }
      if (isEditableTarget(event.target)) {
        return;
      }

      const key = event.key.toLowerCase();
      if (key === "n") {
        event.preventDefault();
        if (isBackendRunning && !busy) {
          setNewSessionOpen(true);
        }
        return;
      }

      if (/^[0-9]$/.test(key)) {
        const index = key === "0" ? 9 : Number(key) - 1;
        const targetTab = TAB_SHORTCUT_ORDER[index];
        if (targetTab) {
          event.preventDefault();
          setActiveTab(targetTab);
        }
      }
    };

    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [isBackendRunning, busy, handleRefreshAll]);

  const handleStartSession = async (req: StartSessionRequest) => {
    if (!api) {
      throw new Error("Backend is not connected");
    }
    setBusy(true);
    try {
      const res = await api.startSession(req);
      await refreshSessions();
      setSelectedSessionId(res.session.id);
      notify(`Capture session "${res.session.id}" started (broker PID ${res.session.pids.broker})`, "ok");
    } finally {
      setBusy(false);
    }
  };

  const handleStopSession = async () => {
    if (!api || !selectedSessionId) return;
    setBusy(true);
    try {
      const res = await api.stopSession(selectedSessionId);
      setCompleteness(res.completeness);
      await refreshSessions();
      notify(`Session ${res.id} stopped — completeness verdict: ${res.completeness.verdict}`, "ok");
    } catch (err) {
      notify(
        `Failed stopping session: ${err instanceof Error ? err.message : String(err)}`,
        "danger",
      );
    } finally {
      setBusy(false);
    }
  };

  const handlePickSessionsDir = async () => {
    try {
      const picked = await pickSessionDirectory();
      if (!picked) return;
      setBusy(true);
      const next = await restartBackend(picked);
      setBackend(next);
      setSelectedSessionId(null);
      notify(`Switched sessions directory to ${picked}`, "ok");
    } catch (err) {
      notify(
        `Failed switching sessions directory: ${err instanceof Error ? err.message : String(err)}`,
        "danger",
      );
    } finally {
      setBusy(false);
    }
  };

  const handleRestartBackend = async () => {
    setBusy(true);
    try {
      const next = await restartBackend();
      setBackend(next);
      if (next.status === "running") {
        notify(`Backend running on 127.0.0.1:${next.port}`, "ok");
      } else {
        notify(next.error ?? "Backend remains offline", "warn");
      }
    } catch (err) {
      notify(
        `Backend restart failed: ${err instanceof Error ? err.message : String(err)}`,
        "danger",
      );
    } finally {
      setBusy(false);
    }
  };

  const handleJumpToRequest = useCallback((requestId: number) => {
    setFocusRequestId(requestId);
    setActiveTab("traffic");
  }, []);

  const handleJumpToEvidenceSeq = useCallback((seq: number) => {
    setFocusEvidenceSeq(seq);
    setActiveTab("evidence");
  }, []);

  const handlePinToNotebook = useCallback((requestId: number, summary: string) => {
    setPendingPin({ requestId, summary });
    setActiveTab("notebook");
  }, []);

  const handleSaveToCollection = useCallback((detail: TrafficDetail) => {
    const item: CollectionItem = {
      id: `col-${Date.now()}`,
      name: `${detail.summary.method} ${detail.summary.path || "/"}`,
      method: detail.summary.method,
      url: detail.summary.url,
      headers: detail.request_headers,
      body: detail.request_body?.preview_utf8 ?? "",
      source_request_id: detail.summary.request_id,
      notes: "",
    };
    setPendingTemplate(item);
    setActiveTab("notebook");
  }, []);

  const consumePending = useCallback(() => {
    setPendingPin(null);
    setPendingTemplate(null);
  }, []);

  const coreNav: NavItemDef[] = [
    {
      id: "traffic",
      label: "Traffic",
      icon: <IconTraffic size={13} />,
      shortcut: "Ctrl+1",
      count: activeSession?.request_count,
    },
    {
      id: "fingerprinting",
      label: "Fingerprints",
      icon: <IconFingerprint size={13} />,
      shortcut: "Ctrl+2",
    },
    {
      id: "sources",
      label: "Sources",
      icon: <IconCode size={13} />,
      shortcut: "Ctrl+3",
      count: activeSession?.artifact_count,
    },
    {
      id: "flow",
      label: "Flow",
      icon: <IconFlow size={13} />,
      shortcut: "Ctrl+4",
    },
    {
      id: "vm",
      label: "VM / Wasm",
      icon: <IconCpu size={13} />,
      shortcut: "Ctrl+5",
    },
    {
      id: "backend",
      label: "Backend",
      icon: <IconServer size={13} />,
      shortcut: "Ctrl+6",
    },
  ];

  const utilNav: NavItemDef[] = [
    {
      id: "evidence",
      label: "Evidence",
      icon: <IconEvidence size={13} />,
      shortcut: "Ctrl+7",
      count: activeSession?.event_count,
    },
    {
      id: "notebook",
      label: notebookDirty ? "Notebook *" : "Notebook",
      icon: <IconNotebook size={13} />,
      shortcut: "Ctrl+8",
    },
    {
      id: "tools",
      label: "Tools",
      icon: <IconWrench size={13} />,
      shortcut: "Ctrl+9",
    },
    {
      id: "console",
      label: "Console",
      icon: <IconTerminal size={13} />,
      shortcut: "Ctrl+0",
    },
  ];

  const modeFlags = useMemo(() => {
    if (!activeSession) return [];
    const flags: { label: string; tone: "info" | "accent" | "warn"; title: string }[] = [];
    if (activeSession.quiet_mode) {
      flags.push({
        label: "QUIET",
        tone: "info",
        title: "SpiderMonkey debugger; statements bypassed invisibly",
      });
    }
    if (activeSession.metadata_only) {
      flags.push({
        label: "META-ONLY",
        tone: "warn",
        title: "Bodies, cookies, and Canvas PNGs omitted",
      });
    }
    if (activeSession.capture_canvas_images && !activeSession.metadata_only) {
      flags.push({
        label: "CANVAS",
        tone: "accent",
        title: "Capturing Canvas toDataURL PNG artifacts",
      });
    }
    if (activeSession.wasm_dispatch) {
      flags.push({
        label: "VM",
        tone: "accent",
        title: "Wasm/JS VM Dispatch & Linear Memory active",
      });
    }
    if (activeSession.recording_mode && activeSession.recording_mode !== "off") {
      flags.push({
        label: `REC:${activeSession.recording_mode.toUpperCase()}`,
        tone: "info",
        title: "Deterministic .ftrec recording enabled",
      });
    }
    if (activeSession.pausing_debugger) {
      flags.push({
        label: "DEBUG-PAUSE",
        tone: "warn",
        title: "Opt-in Pausing Native Debugger enabled",
      });
    }
    return flags;
  }, [activeSession]);

  return (
    <div className="wb-shell">
      <SessionControlBar
        backend={backend}
        sessions={sessions}
        selectedSessionId={selectedSessionId}
        activeSession={activeSession}
        completeness={completeness}
        theme={theme}
        busy={busy}
        onSelectSession={setSelectedSessionId}
        onOpenNewSession={() => setNewSessionOpen(true)}
        onStopSession={() => void handleStopSession()}
        onRefresh={handleRefreshAll}
        onPickSessionsDir={() => void handlePickSessionsDir()}
        onToggleTheme={() => setTheme((t) => (t === "dark" ? "light" : "dark"))}
      />

      {backend && backend.status !== "running" && (
        <div className="wb-banner warn">
          <span>
            <strong>Backend Offline:</strong> {backend.error ?? "foxtrace-backend.exe is not running."} Offline{" "}
            <strong>Tools</strong> remain available.
          </span>
          <button type="button" className="btn btn-sm" onClick={() => void handleRestartBackend()}>
            Retry Launch
          </button>
        </div>
      )}

      {toast && (
        <div className={`wb-banner ${toast.tone}`}>
          <span>{toast.text}</span>
          <button type="button" className="btn btn-sm" onClick={() => setToast(null)}>
            Dismiss
          </button>
        </div>
      )}

      <div className="wb-body">
        <nav className="wb-nav" aria-label="Workbench Views">
          <div className="wb-nav-section">Workbench</div>
          {coreNav.map((item) => (
            <button
              key={item.id}
              type="button"
              className={`wb-nav-item${activeTab === item.id ? " active" : ""}`}
              onClick={() => setActiveTab(item.id)}
              title={`${item.label} (${item.shortcut})`}
            >
              <span className="wb-nav-item-label">
                {item.icon}
                <span>{item.label}</span>
              </span>
              {item.count !== undefined && (
                <span className="wb-nav-count mono">{item.count.toLocaleString()}</span>
              )}
            </button>
          ))}

          <div className="wb-nav-section">Utilities</div>
          {utilNav.map((item) => (
            <button
              key={item.id}
              type="button"
              className={`wb-nav-item${activeTab === item.id ? " active" : ""}`}
              onClick={() => setActiveTab(item.id)}
              title={`${item.label} (${item.shortcut})`}
            >
              <span className="wb-nav-item-label">
                {item.icon}
                <span>{item.label}</span>
              </span>
              {item.count !== undefined && (
                <span className="wb-nav-count mono">{item.count.toLocaleString()}</span>
              )}
            </button>
          ))}
        </nav>

        <main className="wb-main">
          {activeTab === "traffic" && (
            <TrafficView
              api={api}
              sessionId={selectedSessionId}
              focusRequestId={focusRequestId}
              onPinToNotebook={handlePinToNotebook}
              onSaveToCollection={handleSaveToCollection}
              onNotify={notify}
            />
          )}
          {activeTab === "fingerprinting" && (
            <FingerprintingView api={api} sessionId={selectedSessionId} />
          )}
          {activeTab === "sources" && (
            <SourcesView
              api={api}
              sessionId={selectedSessionId}
              activeSession={activeSession}
              onNotify={notify}
            />
          )}
          {activeTab === "flow" && (
            <FlowView
              api={api}
              sessionId={selectedSessionId}
              onJumpToRequest={handleJumpToRequest}
            />
          )}
          {activeTab === "vm" && (
            <VmView
              api={api}
              sessionId={selectedSessionId}
              onJumpToRequest={handleJumpToRequest}
              onNotify={notify}
            />
          )}
          {activeTab === "backend" && (
            <BackendView
              api={api}
              sessionId={selectedSessionId}
              onJumpToRequest={handleJumpToRequest}
              onJumpToEvidenceSeq={handleJumpToEvidenceSeq}
            />
          )}
          {activeTab === "evidence" && (
            <EvidenceView
              api={api}
              sessionId={selectedSessionId}
              focusSeq={focusEvidenceSeq}
              onNotify={notify}
            />
          )}
          <div
            style={{
              display: activeTab === "notebook" ? "flex" : "none",
              flex: 1,
              minHeight: 0,
              flexDirection: "column",
            }}
          >
            <NotebookView
              api={api}
              sessionId={selectedSessionId}
              pendingPin={pendingPin}
              pendingTemplate={pendingTemplate}
              onConsumePending={consumePending}
              onDirtyChange={setNotebookDirty}
              onJumpToRequest={handleJumpToRequest}
              onNotify={notify}
            />
          </div>
          {activeTab === "tools" && <ToolsView />}
          {activeTab === "console" && (
            <ConsoleView
              api={api}
              sessionId={selectedSessionId}
              activeSession={activeSession}
              onNotify={notify}
            />
          )}
        </main>
      </div>

      <footer className="wb-statusbar" role="status" aria-label="Workbench Status">
        <div className="wb-status-group">
          <button
            type="button"
            className={`wb-status-btn mono ${isBackendRunning ? "ok" : "danger"}`}
            onClick={() => void handleRestartBackend()}
            title={
              isBackendRunning
                ? `foxtrace-backend PID ${backend?.pid ?? "?"} on 127.0.0.1:${backend?.port ?? "?"} (click to restart)`
                : (backend?.error ?? "Backend offline (click to retry)")
            }
          >
            <span className="dot" />
            <span>
              {isBackendRunning
                ? `127.0.0.1:${backend?.port ?? ""} (PID ${backend?.pid ?? "?"})`
                : "OFFLINE"}
            </span>
          </button>

          <span className="wb-status-sep" aria-hidden="true" />

          <button
            type="button"
            className="wb-status-btn mono"
            onClick={() => void handlePickSessionsDir()}
            title={`Sessions directory: ${backend?.sessions_dir ?? "./sessions"} (click to change)`}
          >
            {backend?.sessions_dir ?? "./sessions"}
          </button>

          {modeFlags.map((flag) => (
            <React.Fragment key={flag.label}>
              <span className="wb-status-sep" aria-hidden="true" />
              <span className={`wb-status-flag ${flag.tone}`} title={flag.title}>
                {flag.label}
              </span>
            </React.Fragment>
          ))}
        </div>

        <div className="wb-status-group">
          {activeSession && (
            <>
              <span className="wb-status-metric mono">
                REQ <strong>{activeSession.request_count.toLocaleString()}</strong>
              </span>
              <span className="wb-status-sep" aria-hidden="true" />
              <span className="wb-status-metric mono">
                ART <strong>{activeSession.artifact_count.toLocaleString()}</strong>
              </span>
              <span className="wb-status-sep" aria-hidden="true" />
              <span className="wb-status-metric mono">
                EV <strong>{activeSession.event_count.toLocaleString()}</strong>
              </span>
              <span className="wb-status-sep" aria-hidden="true" />
            </>
          )}
          <span className="wb-status-hint mono">Ctrl+1-0 · F5</span>
        </div>
      </footer>

      <NewSessionModal
        open={newSessionOpen}
        busy={busy}
        onClose={() => setNewSessionOpen(false)}
        onStart={handleStartSession}
      />

      {closeGuardPrompt && (
        <div className="modal-backdrop" role="dialog" aria-modal="true" aria-label="Unsaved Changes">
          <div className="modal-card" style={{ maxWidth: 440 }}>
            <div className="modal-header">
              <strong>Unsaved Notebook Changes</strong>
            </div>
            <div className="modal-body">
              You have unsaved notes or request templates in the Notebook. Closing FoxTrace now will
              discard unsaved edits and cleanly terminate all supervised capture processes.
            </div>
            <div className="modal-footer">
              <button
                type="button"
                className="btn"
                onClick={() => {
                  setCloseGuardPrompt(false);
                  setActiveTab("notebook");
                }}
              >
                Return to Notebook
              </button>
              <button
                type="button"
                className="btn btn-danger"
                onClick={() => void confirmForceClose()}
              >
                Discard & Close FoxTrace
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
