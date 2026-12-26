import { useCallback, useEffect, useMemo, useState } from "react";
import { HexViewer } from "../components/HexViewer";
import { VirtualTable, type VirtualColumn } from "../components/VirtualTable";
import type { FoxTraceApiClient } from "../lib/apiClient";
import {
  EMPTY_TRAFFIC_FILTER,
  filterTrafficItems,
  formatBytes,
  formatDurationMs,
  resourceTypeLabel,
  type TrafficFilterCriteria,
} from "../lib/filters";
import { saveExportFile } from "../lib/tauriBridge";
import type { TrafficDetail, TrafficItem } from "../types/api";

interface TrafficViewProps {
  api: FoxTraceApiClient | null;
  sessionId: string | null;
  focusRequestId?: number | null;
  onPinToNotebook?: (requestId: number, summary: string) => void;
  onSaveToCollection?: (detail: TrafficDetail) => void;
  onNotify?: (message: string, tone?: "ok" | "warn" | "danger") => void;
}

type DetailTab = "headers" | "cookies" | "req_body" | "res_body" | "ws" | "initiator";
type BodyMode = "pretty" | "raw" | "hex";

function statusClass(code: number, failed: boolean): string {
  if (failed || code === 0 || code >= 500) return "status-5xx";
  if (code >= 400) return "status-4xx";
  if (code >= 300) return "status-3xx";
  if (code >= 200) return "status-2xx";
  return "";
}

function tryPrettyJson(text: string | null | undefined): string {
  if (!text) return "";
  try {
    return JSON.stringify(JSON.parse(text), null, 2);
  } catch {
    return text;
  }
}

export function TrafficView({
  api,
  sessionId,
  focusRequestId,
  onPinToNotebook,
  onSaveToCollection,
  onNotify,
}: TrafficViewProps) {
  const [items, setItems] = useState<TrafficItem[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [filter, setFilter] = useState<TrafficFilterCriteria>(EMPTY_TRAFFIC_FILTER);
  const [selectedReqId, setSelectedReqId] = useState<number | null>(null);
  const [detail, setDetail] = useState<TrafficDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailTab, setDetailTab] = useState<DetailTab>("headers");
  const [bodyMode, setBodyMode] = useState<BodyMode>("pretty");

  const loadTraffic = useCallback(
    async (signal?: AbortSignal) => {
      if (!api || !sessionId) {
        setItems([]);
        setTotal(0);
        return;
      }
      setLoading(true);
      setError(null);
      try {
        const res = await api.getTraffic(sessionId, { limit: 1000, offset: 0 }, signal);
        setItems(res.items);
        setTotal(res.total);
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
    void loadTraffic(ctrl.signal);
    return () => ctrl.abort();
  }, [loadTraffic]);

  useEffect(() => {
    if (focusRequestId !== undefined && focusRequestId !== null) {
      setSelectedReqId(focusRequestId);
    }
  }, [focusRequestId]);

  useEffect(() => {
    if (!api || !sessionId || selectedReqId === null) {
      setDetail(null);
      return;
    }
    const ctrl = new AbortController();
    setDetailLoading(true);
    api
      .getTrafficDetail(sessionId, selectedReqId, ctrl.signal)
      .then((res) => setDetail(res))
      .catch((err) => {
        if ((err as Error).name !== "AbortError") {
          setDetail(null);
          onNotify?.(
            `Failed loading request #${selectedReqId}: ${err instanceof Error ? err.message : String(err)}`,
            "danger",
          );
        }
      })
      .finally(() => setDetailLoading(false));
    return () => ctrl.abort();
  }, [api, sessionId, selectedReqId, onNotify]);

  const filteredItems = useMemo(() => filterTrafficItems(items, filter), [items, filter]);

  const distinctTabs = useMemo(() => {
    const set = new Set<number>();
    for (const it of items) set.add(it.tab_id);
    return Array.from(set).sort((a, b) => a - b);
  }, [items]);

  const handleExportHar = async (redacted: boolean) => {
    if (!api || !sessionId) return;
    try {
      const harText = await api.exportHarText(sessionId, redacted);
      const suffix = redacted ? "redacted" : "raw";
      const result = await saveExportFile({
        title: redacted ? "Export Redacted HAR" : "Export Raw HAR (Contains Secrets)",
        defaultFileName: `${sessionId}_${suffix}.har`,
        filterName: "HTTP Archive (HAR)",
        extensions: ["har", "json"],
        content: harText,
      });
      if (result.saved) {
        onNotify?.(
          `Saved ${redacted ? "Redacted" : "Raw"} HAR (${formatBytes(result.bytes_written)}) to ${result.path ?? "disk"}`,
          "ok",
        );
      }
    } catch (err) {
      onNotify?.(
        `HAR export failed: ${err instanceof Error ? err.message : String(err)}`,
        "danger",
      );
    }
  };

  const columns: VirtualColumn<TrafficItem>[] = useMemo(
    () => [
      {
        key: "id",
        header: "#",
        width: "56px",
        align: "right",
        render: (r) => <span className="mono">{r.request_id}</span>,
      },
      {
        key: "method",
        header: "Method",
        width: "66px",
        render: (r) => (
          <span className="mono method-tag" style={{ color: r.is_websocket ? "var(--purple)" : "var(--cyan)" }}>
            {r.is_websocket ? "WS" : r.method}
          </span>
        ),
      },
      {
        key: "status",
        header: "Status",
        width: "62px",
        render: (r) => (
          <span className={`mono ${statusClass(r.status_code, r.failed)}`}>
            {r.failed && r.status_code === 0 ? "ERR" : r.status_code || "—"}
          </span>
        ),
      },
      {
        key: "host",
        header: "Host",
        width: "180px",
        render: (r) => <span className="mono" title={r.host}>{r.host}</span>,
      },
      {
        key: "path",
        header: "Path",
        width: "flex",
        render: (r) => (
          <span className="mono" title={r.url}>
            {r.path || "/"}
          </span>
        ),
      },
      {
        key: "type",
        header: "Type",
        width: "84px",
        render: (r) => (
          <span style={{ color: "var(--text-secondary)" }}>
            {r.is_websocket ? `WS (${r.websocket_frame_count})` : resourceTypeLabel(r.resource_type)}
          </span>
        ),
      },
      {
        key: "size",
        header: "Size",
        width: "76px",
        align: "right",
        render: (r) => <span className="mono">{formatBytes(r.decoded_body_length || r.encoded_data_length)}</span>,
      },
      {
        key: "dur",
        header: "Time",
        width: "72px",
        align: "right",
        render: (r) => <span className="mono">{formatDurationMs(r.duration_ms)}</span>,
      },
      {
        key: "tab",
        header: "Tab",
        width: "52px",
        align: "right",
        render: (r) => <span className="mono">{r.tab_id}</span>,
      },
    ],
    [],
  );

  if (!sessionId) {
    return (
      <div className="empty-state">
        <strong>No Session Selected</strong>
        <span>Start a new capture session or pick an existing session from the top bar.</span>
      </div>
    );
  }

  return (
    <div className="view-container">
      <div className="view-toolbar">
        <input
          className="input mono"
          placeholder="Host filter..."
          value={filter.host}
          onChange={(e) => setFilter({ ...filter, host: e.target.value })}
          style={{ width: 145 }}
        />
        <select
          className="select"
          value={filter.method}
          onChange={(e) => setFilter({ ...filter, method: e.target.value })}
        >
          <option value="ALL">Method: All</option>
          <option value="GET">GET</option>
          <option value="POST">POST</option>
          <option value="PUT">PUT</option>
          <option value="PATCH">PATCH</option>
          <option value="DELETE">DELETE</option>
          <option value="OPTIONS">OPTIONS</option>
          <option value="HEAD">HEAD</option>
        </select>
        <select
          className="select"
          value={filter.status}
          onChange={(e) => setFilter({ ...filter, status: e.target.value })}
        >
          <option value="ALL">Status: All</option>
          <option value="2xx">2xx OK</option>
          <option value="3xx">3xx Redirect</option>
          <option value="4xx">4xx Client</option>
          <option value="5xx">5xx Server</option>
          <option value="error">Errors</option>
        </select>
        <select
          className="select"
          value={filter.resourceType}
          onChange={(e) => setFilter({ ...filter, resourceType: e.target.value })}
        >
          <option value="ALL">Type: All</option>
          <option value="Document">Document</option>
          <option value="Fetch">Fetch</option>
          <option value="XHR">XHR</option>
          <option value="Script">Script</option>
          <option value="Wasm">Wasm</option>
          <option value="WebSocket">WebSocket</option>
          <option value="Image">Image</option>
          <option value="Other">Other</option>
        </select>
        <select
          className="select"
          value={filter.tabId}
          onChange={(e) => setFilter({ ...filter, tabId: e.target.value })}
        >
          <option value="ALL">Tab: All</option>
          {distinctTabs.map((t) => (
            <option key={t} value={String(t)}>
              Tab {t}
            </option>
          ))}
        </select>
        <input
          className="input mono"
          placeholder="Search URL / MIME / ID..."
          value={filter.search}
          onChange={(e) => setFilter({ ...filter, search: e.target.value })}
          style={{ flex: "1 1 180px", minWidth: 150 }}
        />
        <label className="check-label">
          <input
            type="checkbox"
            checked={filter.onlyWebSocket}
            onChange={(e) => setFilter({ ...filter, onlyWebSocket: e.target.checked })}
          />
          WS
        </label>
        <label className="check-label">
          <input
            type="checkbox"
            checked={filter.onlyFailed}
            onChange={(e) => setFilter({ ...filter, onlyFailed: e.target.checked })}
          />
          Failed
        </label>

        <div style={{ marginLeft: "auto", display: "flex", gap: 6, alignItems: "center" }}>
          <span className="mono" style={{ fontSize: 11.5, color: "var(--text-secondary)" }}>
            {filteredItems.length.toLocaleString()} / {total.toLocaleString()}
          </span>
          <button type="button" className="btn btn-sm" onClick={() => handleExportHar(true)}>
            Export Redacted HAR
          </button>
          <button type="button" className="btn btn-sm" onClick={() => handleExportHar(false)}>
            Raw HAR
          </button>
        </div>
      </div>

      {error && <div className="wb-banner danger">{error}</div>}

      <div className="split-h">
        <div className="pane" style={{ flex: selectedReqId !== null ? "1 1 54%" : "1 1 100%" }}>
          <VirtualTable
            rows={filteredItems}
            columns={columns}
            getRowKey={(r) => r.request_id}
            selectedKey={selectedReqId}
            onSelectRow={(r) => setSelectedReqId(r.request_id)}
            emptyMessage={loading ? "Loading traffic ledger..." : "No network requests captured yet."}
          />
        </div>

        {selectedReqId !== null && (
          <div className="pane" style={{ flex: "1 1 46%" }}>
            <div className="pane-header">
              <div style={{ display: "flex", alignItems: "center", gap: 8, minWidth: 0 }}>
                <span className="mono">Request #{selectedReqId}</span>
                {detail?.summary && (
                  <span
                    className={`mono ${statusClass(detail.summary.status_code, detail.summary.failed)}`}
                  >
                    {detail.summary.method} {detail.summary.status_code}
                  </span>
                )}
              </div>
              <div style={{ display: "flex", gap: 6 }}>
                {detail && onPinToNotebook && (
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() =>
                      onPinToNotebook(
                        detail.summary.request_id,
                        `${detail.summary.method} ${detail.summary.url} (${detail.summary.status_code})`,
                      )
                    }
                  >
                    + Pin Note
                  </button>
                )}
                {detail && onSaveToCollection && (
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => onSaveToCollection(detail)}
                  >
                    + Template
                  </button>
                )}
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => setSelectedReqId(null)}
                >
                  ✕
                </button>
              </div>
            </div>

            <div className="subtabs">
              {(
                [
                  ["headers", "Headers"],
                  ["cookies", `Cookies (${detail?.cookies.length ?? 0})`],
                  ["req_body", "Req Body"],
                  ["res_body", "Res Body"],
                  ["ws", `WS (${detail?.websocket_frames.length ?? 0})`],
                  ["initiator", `Initiator (${detail?.initiator_stack.length ?? 0})`],
                ] as const
              ).map(([tabId, label]) => (
                <button
                  key={tabId}
                  type="button"
                  className={`subtab${detailTab === tabId ? " active" : ""}`}
                  onClick={() => setDetailTab(tabId)}
                >
                  {label}
                </button>
              ))}
            </div>

            <div className="pane-scroll">
              {detailLoading || !detail ? (
                <div className="empty-state">
                  {detailLoading ? "Loading request detail..." : "Unable to load request details."}
                </div>
              ) : (
                <>
                  <div
                    className="mono"
                    style={{
                      fontSize: 11.5,
                      padding: "6px 8px",
                      background: "var(--bg-app)",
                      borderRadius: 2,
                      marginBottom: 10,
                      wordBreak: "break-all",
                    }}
                  >
                    {detail.summary.url}
                  </div>

                  {detailTab === "headers" && (
                    <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
                      <div>
                        <div className="form-label" style={{ marginBottom: 4 }}>
                          Request Headers ({detail.request_headers.length})
                        </div>
                        <table className="kv-table">
                          <tbody>
                            {detail.request_headers.map((h, i) => (
                              <tr key={`${h.name}-${i}`}>
                                <td className="kv-key mono">{h.name}</td>
                                <td className="kv-val mono">{h.value}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>

                      <div>
                        <div className="form-label" style={{ marginBottom: 4 }}>
                          Response Headers ({detail.response_headers.length})
                        </div>
                        <table className="kv-table">
                          <tbody>
                            {detail.response_headers.map((h, i) => (
                              <tr key={`${h.name}-${i}`}>
                                <td className="kv-key mono">{h.name}</td>
                                <td className="kv-val mono">{h.value}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>

                      {detail.redirects.length > 0 && (
                        <div>
                          <div className="form-label" style={{ marginBottom: 4 }}>
                            Redirect Chain ({detail.redirects.length})
                          </div>
                          <table className="kv-table">
                            <thead>
                              <tr>
                                <th>Status</th>
                                <th>From</th>
                                <th>To</th>
                              </tr>
                            </thead>
                            <tbody>
                              {detail.redirects.map((r, i) => (
                                <tr key={i}>
                                  <td className="mono">{r.status_code}</td>
                                  <td className="mono kv-val">{r.from_url}</td>
                                  <td className="mono kv-val">{r.to_url}</td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      )}
                    </div>
                  )}

                  {detailTab === "cookies" && (
                    <table className="kv-table">
                      <thead>
                        <tr>
                          <th>Name</th>
                          <th>Value</th>
                          <th>Source</th>
                        </tr>
                      </thead>
                      <tbody>
                        {detail.cookies.length === 0 ? (
                          <tr>
                            <td colSpan={3} style={{ color: "var(--text-muted)" }}>
                              No cookies recorded on this request.
                            </td>
                          </tr>
                        ) : (
                          detail.cookies.map((c, i) => (
                            <tr key={`${c.name}-${i}`}>
                              <td className="mono kv-key">{c.name}</td>
                              <td className="mono kv-val">{c.value}</td>
                              <td>
                                <span className="pill">{c.source}</span>
                              </td>
                            </tr>
                          ))
                        )}
                      </tbody>
                    </table>
                  )}

                  {(detailTab === "req_body" || detailTab === "res_body") && (
                    <div>
                      {(() => {
                        const body =
                          detailTab === "req_body" ? detail.request_body : detail.response_body;
                        if (!body) {
                          return (
                            <div style={{ color: "var(--text-muted)" }}>
                              No body captured (empty body or Metadata-Only session).
                            </div>
                          );
                        }
                        return (
                          <>
                            <div
                              style={{
                                display: "flex",
                                justifyContent: "space-between",
                                alignItems: "center",
                                marginBottom: 8,
                                flexWrap: "wrap",
                                gap: 6,
                              }}
                            >
                              <div className="mono" style={{ fontSize: 11, color: "var(--text-secondary)" }}>
                                {formatBytes(body.byte_length)} · sha256:{body.sha256.slice(0, 16)}…
                                {body.content_encoding ? ` · enc:${body.content_encoding}` : ""}
                                {body.truncated ? " · TRUNCATED" : ""}
                              </div>
                              <div style={{ display: "flex", gap: 4 }}>
                                {(["pretty", "raw", "hex"] as const).map((m) => (
                                  <button
                                    key={m}
                                    type="button"
                                    className={`btn btn-sm${bodyMode === m ? " btn-primary" : ""}`}
                                    onClick={() => setBodyMode(m)}
                                  >
                                    {m.toUpperCase()}
                                  </button>
                                ))}
                              </div>
                            </div>
                            {bodyMode === "hex" ? (
                              <HexViewer hexString={body.preview_hex} utf8Text={body.preview_utf8} />
                            ) : (
                              <pre className="code-block">
                                {bodyMode === "pretty"
                                  ? tryPrettyJson(body.preview_utf8) || "(binary payload — switch to HEX)"
                                  : body.preview_utf8 || "(binary payload — switch to HEX)"}
                              </pre>
                            )}
                          </>
                        );
                      })()}
                    </div>
                  )}

                  {detailTab === "ws" && (
                    <table className="kv-table">
                      <thead>
                        <tr>
                          <th>Seq</th>
                          <th>Dir</th>
                          <th>Opcode</th>
                          <th>Bytes</th>
                          <th>Payload Preview</th>
                        </tr>
                      </thead>
                      <tbody>
                        {detail.websocket_frames.length === 0 ? (
                          <tr>
                            <td colSpan={5} style={{ color: "var(--text-muted)" }}>
                              No WebSocket frames recorded on this channel.
                            </td>
                          </tr>
                        ) : (
                          detail.websocket_frames.map((f) => (
                            <tr key={f.sequence_number}>
                              <td className="mono">{f.sequence_number}</td>
                              <td>
                                <span className={`pill ${f.direction === "send" ? "accent" : "info"}`}>
                                  {f.direction}
                                </span>
                              </td>
                              <td className="mono">{f.opcode}</td>
                              <td className="mono">{f.byte_length}</td>
                              <td className="mono kv-val">{f.preview_utf8 ?? "(binary frame)"}</td>
                            </tr>
                          ))
                        )}
                      </tbody>
                    </table>
                  )}

                  {detailTab === "initiator" && (
                    <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                      <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                        <span className="pill">
                          invocation_id: <span className="mono">{detail.summary.invocation_id}</span>
                        </span>
                        <span className="pill">
                          evidence events: <span className="mono">{detail.event_ids.join(", ") || "—"}</span>
                        </span>
                      </div>
                      {detail.initiator_stack.length === 0 ? (
                        <div style={{ color: "var(--text-muted)" }}>
                          No JS initiator call stack recorded for this request.
                        </div>
                      ) : (
                        <table className="kv-table">
                          <thead>
                            <tr>
                              <th>#</th>
                              <th>Function</th>
                              <th>Location</th>
                            </tr>
                          </thead>
                          <tbody>
                            {detail.initiator_stack.map((fr, idx) => (
                              <tr key={idx}>
                                <td className="mono">{idx}</td>
                                <td className="mono">{fr.function_name || "(anonymous)"}</td>
                                <td className="mono kv-val">
                                  {fr.url}:{fr.line}:{fr.column}
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      )}
                    </div>
                  )}
                </>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
