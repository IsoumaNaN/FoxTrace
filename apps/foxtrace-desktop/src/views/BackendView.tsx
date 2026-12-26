import { useEffect, useState } from "react";
import type { FoxTraceApiClient } from "../lib/apiClient";
import type { BackendAnalysisResponse } from "../types/api";

interface BackendViewProps {
  api: FoxTraceApiClient | null;
  sessionId: string | null;
  onJumpToRequest?: (requestId: number) => void;
  onJumpToEvidenceSeq?: (seq: number) => void;
}

export function BackendView({
  api,
  sessionId,
  onJumpToRequest,
  onJumpToEvidenceSeq,
}: BackendViewProps) {
  const [analysis, setAnalysis] = useState<BackendAnalysisResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!api || !sessionId) {
      setAnalysis(null);
      return;
    }
    const ctrl = new AbortController();
    setLoading(true);
    setError(null);
    api
      .getBackendAnalysis(sessionId, ctrl.signal)
      .then((res) => setAnalysis(res))
      .catch((err) => {
        if ((err as Error).name !== "AbortError") {
          setError(err instanceof Error ? err.message : String(err));
        }
      })
      .finally(() => setLoading(false));
    return () => ctrl.abort();
  }, [api, sessionId]);

  if (!sessionId) {
    return <div className="empty-state">Select a session to view evidence-backed CDN, WAF, Anti-bot, and API route detections.</div>;
  }

  return (
    <div className="view-container">
      <div className="view-toolbar">
        <span style={{ fontWeight: 600 }}>Evidence-Backed Backend, CDN, WAF & Anti-Bot Fingerprints</span>
        <span className="pill info mono">
          {analysis ? `${analysis.detections.length} detections · ${analysis.api_routes.length} API routes` : "—"}
        </span>
      </div>

      {error && <div className="wb-banner danger">{error}</div>}

      <div className="pane-scroll" style={{ display: "flex", flexDirection: "column", gap: 16 }}>
        <div>
          <div className="form-label" style={{ marginBottom: 8 }}>
            Detected Infrastructure & Protection Layers
          </div>
          {loading ? (
            <div style={{ color: "var(--text-muted)" }}>Analyzing session evidence...</div>
          ) : (analysis?.detections.length ?? 0) === 0 ? (
            <div className="card" style={{ color: "var(--text-muted)" }}>
              No CDN, WAF, anti-bot, or framework rules matched this session's evidence.
            </div>
          ) : (
            <div className="card-grid" style={{ gridTemplateColumns: "repeat(auto-fill, minmax(300px, 1fr))" }}>
              {analysis!.detections.map((det) => (
                <div key={det.rule_id} className="card">
                  <div style={{ display: "flex", justifyContent: "space-between", gap: 6, marginBottom: 6 }}>
                    <strong>{det.name}</strong>
                    <div style={{ display: "flex", gap: 4 }}>
                      <span className="pill">{det.category}</span>
                      <span
                        className={`pill ${
                          det.confidence === "high"
                            ? "ok"
                            : det.confidence === "medium"
                              ? "warn"
                              : "info"
                        }`}
                      >
                        {det.confidence}
                      </span>
                    </div>
                  </div>
                  <div style={{ fontSize: 11.5, color: "var(--text-secondary)", marginBottom: 8 }}>
                    Signals:
                    <ul style={{ margin: "4px 0 0 16px", padding: 0 }}>
                      {det.matched_signals.map((sig, i) => (
                        <li key={i} className="mono">
                          {sig}
                        </li>
                      ))}
                    </ul>
                  </div>
                  <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                    {det.evidence_request_ids.slice(0, 6).map((reqId) => (
                      <button
                        key={`req-${reqId}`}
                        type="button"
                        className="btn btn-sm mono"
                        onClick={() => onJumpToRequest?.(reqId)}
                      >
                        req #{reqId}
                      </button>
                    ))}
                    {det.evidence_event_seqs.slice(0, 6).map((seq) => (
                      <button
                        key={`ev-${seq}`}
                        type="button"
                        className="btn btn-sm mono"
                        onClick={() => onJumpToEvidenceSeq?.(seq)}
                      >
                        ev #{seq}
                      </button>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        <div>
          <div className="form-label" style={{ marginBottom: 8 }}>
            Discovered API Routes ({analysis?.api_routes.length ?? 0})
          </div>
          <div style={{ border: "1px solid var(--border-subtle)", borderRadius: 2, overflow: "hidden" }}>
            <table className="kv-table">
              <thead>
                <tr>
                  <th>Method</th>
                  <th>Host</th>
                  <th>Path Pattern</th>
                  <th>Hits</th>
                  <th>Status Codes</th>
                  <th>Evidence Requests</th>
                </tr>
              </thead>
              <tbody>
                {(analysis?.api_routes ?? []).map((route, i) => (
                  <tr key={`${route.host}-${route.method}-${route.path_pattern}-${i}`}>
                    <td className="mono method-tag" style={{ color: "var(--cyan)" }}>
                      {route.method}
                    </td>
                    <td className="mono">{route.host}</td>
                    <td className="mono">{route.path_pattern}</td>
                    <td className="mono">{route.hit_count}</td>
                    <td className="mono">{route.status_codes.join(", ")}</td>
                    <td>
                      <div style={{ display: "flex", gap: 4, flexWrap: "wrap" }}>
                        {route.sample_request_ids.slice(0, 5).map((reqId) => (
                          <button
                            key={reqId}
                            type="button"
                            className="btn btn-sm mono"
                            onClick={() => onJumpToRequest?.(reqId)}
                          >
                            #{reqId}
                          </button>
                        ))}
                      </div>
                    </td>
                  </tr>
                ))}
                {(analysis?.api_routes.length ?? 0) === 0 && (
                  <tr>
                    <td colSpan={6} style={{ color: "var(--text-muted)", padding: 14 }}>
                      No API routes discovered yet.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
}
