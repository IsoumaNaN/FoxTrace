import React, { useCallback, useEffect, useState } from "react";
import { IconRefresh } from "../components/Icons";
import { FoxTraceApiError, type FoxTraceApiClient } from "../lib/apiClient";
import type {
  ConsoleEvalEntry,
  DocumentStartScript,
  SessionSummary,
} from "../types/api";

interface ConsoleViewProps {
  api: FoxTraceApiClient | null;
  sessionId: string | null;
  activeSession: SessionSummary | null;
  onNotify?: (message: string, tone?: "ok" | "warn" | "danger") => void;
}

export function ConsoleView({ api, sessionId, activeSession, onNotify }: ConsoleViewProps) {
  const [tabId, setTabId] = useState("1");
  const [frameId, setFrameId] = useState("");
  const [awaitPromise, setAwaitPromise] = useState(false);
  const [timeoutMs, setTimeoutMs] = useState("5000");
  const [expression, setExpression] = useState("navigator.userAgent");
  const [evalBusy, setEvalBusy] = useState(false);

  const [entries, setEntries] = useState<ConsoleEvalEntry[]>([]);
  const [scripts, setScripts] = useState<DocumentStartScript[]>([]);
  const [controlConnected, setControlConnected] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Document-start script editor state
  const [docStartName, setDocStartName] = useState("trace-hook");
  const [docStartOrigin, setDocStartOrigin] = useState("https://example.test");
  const [docStartSource, setDocStartSource] = useState(
    "// Runs before page scripts via invisible SpiderMonkey realm\n",
  );
  const [docStartBusy, setDocStartBusy] = useState(false);
  const [docStartError, setDocStartError] = useState<string | null>(null);

  const loadTranscript = useCallback(
    async (signal?: AbortSignal) => {
      if (!api || !sessionId) {
        setEntries([]);
        setScripts([]);
        setControlConnected(false);
        return;
      }
      setLoading(true);
      setError(null);
      try {
        const res = await api.getConsoleTranscript(sessionId, signal);
        setEntries(res.entries);
        setScripts(res.document_start_scripts);
        setControlConnected(res.control_connected);
      } catch (err) {
        if ((err as Error).name !== "AbortError") {
          setError(err instanceof Error ? err.message : String(err));
        }
      } finally {
        setLoading(false);
      }
    },
    [api, sessionId],
  );

  useEffect(() => {
    const ctrl = new AbortController();
    void loadTranscript(ctrl.signal);
    return () => ctrl.abort();
  }, [loadTranscript]);

  const handleRunExpression = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!api || !sessionId) return;
    const expr = expression.trim();
    if (!expr) return;

    setEvalBusy(true);
    setError(null);
    try {
      const parsedFrame = frameId.trim() ? Number(frameId.trim()) : null;
      const res = await api.evalConsole(sessionId, {
        tab_id: Math.max(0, Math.trunc(Number(tabId) || 1)),
        frame_id: parsedFrame !== null && !Number.isNaN(parsedFrame) ? parsedFrame : null,
        expression: expr,
        await_promise: awaitPromise,
        timeout_ms: Math.max(100, Math.min(30000, Math.trunc(Number(timeoutMs) || 5000))),
      });
      setEntries((prev) => [res.entry, ...prev]);
      setControlConnected(true);
    } catch (err) {
      const msg =
        err instanceof FoxTraceApiError && err.status === 409
          ? `Control pipe inactive (409): ${err.message}`
          : err instanceof Error
            ? err.message
            : String(err);
      setError(msg);
      onNotify?.(msg, "danger");
    } finally {
      setEvalBusy(false);
    }
  };

  const handleAddDocumentStart = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!api || !sessionId) return;
    setDocStartError(null);
    setDocStartBusy(true);
    try {
      const id = `ds_${Date.now()}`;
      const res = await api.manageDocumentStart(sessionId, {
        action: "add",
        id,
        origin: docStartOrigin,
        name: docStartName.trim() || id,
        source: docStartSource,
        enabled: true,
      });
      setScripts(res.scripts);
      onNotify?.(
        `Armed document-start script for ${docStartOrigin.trim()}${res.forwarded_to_browser ? " (live)" : ""}`,
        "ok",
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setDocStartError(msg);
      onNotify?.(msg, "danger");
    } finally {
      setDocStartBusy(false);
    }
  };

  const handleToggleScript = async (script: DocumentStartScript) => {
    if (!api || !sessionId) return;
    setDocStartBusy(true);
    try {
      const res = await api.manageDocumentStart(sessionId, {
        action: "upsert",
        id: script.id,
        origin: script.origin,
        name: script.name,
        source: script.source,
        enabled: !script.enabled,
      });
      setScripts(res.scripts);
    } catch (err) {
      onNotify?.(err instanceof Error ? err.message : String(err), "danger");
    } finally {
      setDocStartBusy(false);
    }
  };

  const handleRemoveScript = async (id: string) => {
    if (!api || !sessionId) return;
    setDocStartBusy(true);
    try {
      const res = await api.manageDocumentStart(sessionId, { action: "remove", id });
      setScripts(res.scripts);
    } catch (err) {
      onNotify?.(err instanceof Error ? err.message : String(err), "danger");
    } finally {
      setDocStartBusy(false);
    }
  };

  const handleClearScripts = async () => {
    if (!api || !sessionId) return;
    setDocStartBusy(true);
    try {
      const res = await api.manageDocumentStart(sessionId, { action: "clear" });
      setScripts(res.scripts);
      onNotify?.("Cleared all document-start scripts for this session.", "ok");
    } catch (err) {
      onNotify?.(err instanceof Error ? err.message : String(err), "danger");
    } finally {
      setDocStartBusy(false);
    }
  };

  if (!sessionId) {
    return (
      <div className="empty-state">
        Select a session to view console transcripts or run live stealth expressions.
      </div>
    );
  }

  return (
    <div className="view-container">
      <div className="view-toolbar">
        <span style={{ fontWeight: 600 }}>Native Stealth Console</span>
        <span className={`pill ${controlConnected ? "ok" : "neutral"}`}>
          <span className="dot" />
          {controlConnected ? "Control Pipe Connected" : "Read-Only Transcript"}
        </span>
        <span className="pill info" title="Stored separately in console_transcript.json; never mutates observational evidence">
          Evidence-Isolated · Zero CDP
        </span>

        <div style={{ marginLeft: "auto", display: "flex", gap: 8, alignItems: "center" }}>
          <label className="form-label" style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
            Tab
            <input
              className="input mono"
              type="number"
              min={0}
              value={tabId}
              onChange={(e) => setTabId(e.target.value)}
              style={{ width: 62 }}
            />
          </label>
          <label className="form-label" style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
            Frame
            <input
              className="input mono"
              placeholder="top"
              value={frameId}
              onChange={(e) => setFrameId(e.target.value)}
              style={{ width: 70 }}
            />
          </label>
          <label className="form-label" style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
            Timeout
            <input
              className="input mono"
              type="number"
              min={100}
              max={30000}
              value={timeoutMs}
              onChange={(e) => setTimeoutMs(e.target.value)}
              style={{ width: 76 }}
            />
          </label>
          <label className="check-label">
            <input
              type="checkbox"
              checked={awaitPromise}
              onChange={(e) => setAwaitPromise(e.target.checked)}
            />
            Await Promise
          </label>
          <button type="button" className="btn btn-sm" onClick={() => void loadTranscript()} title="Refresh transcript">
            <IconRefresh size={12} />
          </button>
        </div>
      </div>

      {error && <div className="wb-banner danger">{error}</div>}

      <div className="split-h">
        <div className="pane" style={{ flex: "1 1 58%" }}>
          <div className="pane-header">
            <span>Live Expression REPL & Transcript ({entries.length})</span>
            <span className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
              {activeSession?.active ? "session active" : "historical session"}
            </span>
          </div>

          <div className="pane-scroll" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            <form onSubmit={handleRunExpression} style={{ display: "flex", gap: 8 }}>
              <input
                className="input mono"
                value={expression}
                onChange={(e) => setExpression(e.target.value)}
                placeholder="Enter JS expression to evaluate via invisible SpiderMonkey realm..."
                style={{ flex: 1 }}
              />
              <button
                type="submit"
                className="btn btn-primary"
                disabled={evalBusy || !activeSession?.active}
              >
                {evalBusy ? "Running..." : "Run"}
              </button>
            </form>

            {loading ? (
              <div className="empty-state">Loading console transcript...</div>
            ) : entries.length === 0 ? (
              <div className="empty-state">
                <strong>No Console Entries Yet</strong>
                <span>
                  Evaluates expressions inside the selected tab using Camoucat's{" "}
                  <code>debugger-invisible-to-content.patch</code> while keeping{" "}
                  <code>events.jsonl</code> / <code>blobs/</code> completely isolated.
                </span>
              </div>
            ) : (
              entries.map((entry) => (
                <div key={entry.id} className="card">
                  <div style={{ display: "flex", justifyContent: "space-between", gap: 8, marginBottom: 6 }}>
                    <span className="mono" style={{ color: "var(--cyan)", wordBreak: "break-all" }}>
                      [tab {entry.tab_id}
                      {entry.frame_id !== null ? ` · frame ${entry.frame_id}` : ""}] &gt;{" "}
                      {entry.expression}
                    </span>
                    <div style={{ display: "flex", gap: 6, flexShrink: 0, alignItems: "center" }}>
                      <span className={`pill mono ${entry.ok ? "ok" : "danger"}`}>
                        {entry.ok ? entry.result_type : "error"}
                      </span>
                      <span className="mono" style={{ fontSize: 10.5, color: "var(--text-muted)" }}>
                        {entry.duration_ms.toFixed(1)} ms
                      </span>
                    </div>
                  </div>
                  <pre className="code-block">
                    {entry.error
                      ? entry.error
                      : entry.result_json !== undefined && entry.result_json !== null
                        ? typeof entry.result_json === "string"
                          ? entry.result_json
                          : JSON.stringify(entry.result_json, null, 2)
                        : entry.result_preview}
                  </pre>
                </div>
              ))
            )}
          </div>
        </div>

        <div className="pane" style={{ flex: "1 1 42%" }}>
          <div className="pane-header">
            <span>Exact-Origin Document-Start Scripts ({scripts.length})</span>
            {scripts.length > 0 && (
              <button
                type="button"
                className="btn btn-danger btn-sm"
                disabled={docStartBusy || !activeSession?.active}
                onClick={() => void handleClearScripts()}
              >
                Clear All
              </button>
            )}
          </div>
          <div className="pane-scroll" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            <form className="card" onSubmit={handleAddDocumentStart} style={{ display: "flex", flexDirection: "column", gap: 8 }}>
              <div className="form-grid">
                <div className="form-field">
                  <label className="form-label">Script Name</label>
                  <input
                    className="input mono"
                    value={docStartName}
                    onChange={(e) => setDocStartName(e.target.value)}
                  />
                </div>
                <div className="form-field">
                  <label className="form-label">Exact Origin (no wildcards/paths)</label>
                  <input
                    className="input mono"
                    value={docStartOrigin}
                    onChange={(e) => setDocStartOrigin(e.target.value)}
                    placeholder="https://target.example"
                  />
                </div>
                <div className="form-field full">
                  <label className="form-label">Script Payload (≤ 512 KiB)</label>
                  <textarea
                    className="textarea mono"
                    rows={6}
                    value={docStartSource}
                    onChange={(e) => setDocStartSource(e.target.value)}
                  />
                </div>
              </div>
              {docStartError && <div className="wb-banner danger">{docStartError}</div>}
              <button
                type="submit"
                className="btn btn-primary btn-sm"
                disabled={docStartBusy || !activeSession?.active}
              >
                {docStartBusy ? "Arming..." : "+ Arm Document-Start Script"}
              </button>
            </form>

            {scripts.length === 0 ? (
              <div style={{ color: "var(--text-muted)", fontSize: 12 }}>
                No document-start scripts armed. Origins must be exact <code>http://</code> or{" "}
                <code>https://</code> origins (e.g. <code>https://example.test</code>).
              </div>
            ) : (
              scripts.map((s) => (
                <div key={s.id} className="card">
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 6, marginBottom: 6 }}>
                    <div>
                      <strong className="mono">{s.name}</strong>
                      <div className="mono" style={{ fontSize: 11, color: "var(--cyan)" }}>
                        {s.origin}
                      </div>
                    </div>
                    <div style={{ display: "flex", gap: 4 }}>
                      <button
                        type="button"
                        className={`btn btn-sm ${s.enabled ? "btn-primary" : ""}`}
                        disabled={docStartBusy || !activeSession?.active}
                        onClick={() => void handleToggleScript(s)}
                      >
                        {s.enabled ? "Enabled" : "Disabled"}
                      </button>
                      <button
                        type="button"
                        className="btn btn-danger btn-sm"
                        disabled={docStartBusy || !activeSession?.active}
                        onClick={() => void handleRemoveScript(s.id)}
                      >
                        Remove
                      </button>
                    </div>
                  </div>
                  <pre className="code-block" style={{ maxHeight: 110 }}>
                    {s.source}
                  </pre>
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
