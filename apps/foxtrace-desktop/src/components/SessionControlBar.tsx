import { CompletenessBadge } from "./CompletenessBadge";
import {
  FoxTraceMark,
  IconFolder,
  IconMoon,
  IconPlus,
  IconRefresh,
  IconStop,
  IconSun,
} from "./Icons";
import type {
  BackendConnectionInfo,
  CompletenessReport,
  SessionSummary,
} from "../types/api";

interface SessionControlBarProps {
  backend: BackendConnectionInfo | null;
  sessions: SessionSummary[];
  selectedSessionId: string | null;
  activeSession: SessionSummary | null;
  completeness: CompletenessReport | null;
  theme: "dark" | "light";
  busy: boolean;
  onSelectSession: (id: string) => void;
  onOpenNewSession: () => void;
  onStopSession: () => void;
  onRefresh: () => void;
  onPickSessionsDir: () => void;
  onToggleTheme: () => void;
}

export function SessionControlBar({
  backend,
  sessions,
  selectedSessionId,
  activeSession,
  completeness,
  theme,
  busy,
  onSelectSession,
  onOpenNewSession,
  onStopSession,
  onRefresh,
  onPickSessionsDir,
  onToggleTheme,
}: SessionControlBarProps) {
  const isBackendRunning = backend?.status === "running";

  return (
    <header className="wb-topbar">
      <div className="wb-brand">
        <FoxTraceMark size={16} />
        <span>FOXTRACE</span>
      </div>

      <span className="wb-divider" aria-hidden="true" />

      <select
        className="select mono"
        aria-label="Active Capture Session"
        value={selectedSessionId ?? ""}
        onChange={(e) => onSelectSession(e.target.value)}
        style={{ minWidth: 230, maxWidth: 340 }}
        disabled={sessions.length === 0}
      >
        {sessions.length === 0 ? (
          <option value="">No capture sessions</option>
        ) : (
          sessions.map((s) => (
            <option key={s.id} value={s.id}>
              {s.active ? "[LIVE] " : ""}
              {s.name || s.id} ({s.request_count} req / {s.event_count} ev)
            </option>
          ))
        )}
      </select>

      <button
        type="button"
        className="btn btn-primary"
        onClick={onOpenNewSession}
        disabled={!isBackendRunning || busy}
        title="Start new capture session (Ctrl+N)"
      >
        <IconPlus size={12} />
        <span>New Session</span>
      </button>

      {activeSession?.active && (
        <button
          type="button"
          className="btn btn-danger"
          onClick={onStopSession}
          disabled={busy}
          title="Stop active capture session cleanly"
        >
          <IconStop size={12} />
          <span>Stop</span>
        </button>
      )}

      <button
        type="button"
        className="btn"
        onClick={onRefresh}
        disabled={!isBackendRunning || busy}
        title="Refresh sessions and completeness (F5)"
      >
        <IconRefresh size={12} />
        <span>Refresh</span>
      </button>

      <button
        type="button"
        className="btn"
        onClick={onPickSessionsDir}
        title={backend?.sessions_dir ?? "Select sessions directory"}
      >
        <IconFolder size={12} />
        <span>Dir</span>
      </button>

      <div style={{ marginLeft: "auto", display: "flex", alignItems: "center", gap: 6 }}>
        <CompletenessBadge
          report={completeness}
          fallbackVerdict={activeSession?.completeness_verdict ?? null}
        />

        <span className="wb-divider" aria-hidden="true" />

        <button
          type="button"
          className="btn"
          onClick={onToggleTheme}
          title="Toggle Dark / Light Workbench Theme"
        >
          {theme === "dark" ? <IconSun size={12} /> : <IconMoon size={12} />}
          <span>{theme === "dark" ? "Light" : "Dark"}</span>
        </button>
      </div>
    </header>
  );
}
