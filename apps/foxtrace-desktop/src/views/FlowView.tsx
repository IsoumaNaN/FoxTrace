import { useEffect, useMemo, useState } from "react";
import type { FoxTraceApiClient } from "../lib/apiClient";
import type { FlowNode, FlowResponse, RequestLineage } from "../types/api";

interface FlowViewProps {
  api: FoxTraceApiClient | null;
  sessionId: string | null;
  onJumpToRequest?: (requestId: number) => void;
}

interface PositionedNode {
  node: FlowNode;
  x: number;
  y: number;
  w: number;
  h: number;
  color: string;
}

function kindColor(kind: string): string {
  switch (kind) {
    case "script":
      return "var(--cyan)";
    case "function":
      return "var(--purple)";
    case "vm":
      return "var(--warn)";
    case "request":
      return "var(--accent)";
    default:
      return "var(--ok)";
  }
}

function layoutDag(nodes: readonly FlowNode[]): {
  positioned: Map<string, PositionedNode>;
  width: number;
  height: number;
} {
  const columns: Record<string, FlowNode[]> = {
    script: [],
    function: [],
    vm: [],
    request: [],
    other: [],
  };

  for (const n of nodes) {
    if (n.kind in columns) {
      columns[n.kind]!.push(n);
    } else {
      columns.other!.push(n);
    }
  }

  const orderedCols = [
    columns.script!,
    columns.function!,
    columns.vm!,
    columns.request!,
    columns.other!,
  ].filter((c) => c.length > 0);

  const nodeW = 210;
  const nodeH = 44;
  const colGap = 270;
  const rowGap = 62;
  const positioned = new Map<string, PositionedNode>();

  let maxRows = 1;
  orderedCols.forEach((col, colIdx) => {
    if (col.length > maxRows) maxRows = col.length;
    col.forEach((node, rowIdx) => {
      positioned.set(node.id, {
        node,
        x: 32 + colIdx * colGap,
        y: 32 + rowIdx * rowGap,
        w: nodeW,
        h: nodeH,
        color: kindColor(node.kind),
      });
    });
  });

  return {
    positioned,
    width: Math.max(820, orderedCols.length * colGap + 80),
    height: Math.max(420, maxRows * rowGap + 80),
  };
}

export function FlowView({ api, sessionId, onJumpToRequest }: FlowViewProps) {
  const [flow, setFlow] = useState<FlowResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [zoom, setZoom] = useState(1);
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [selectedLineage, setSelectedLineage] = useState<RequestLineage | null>(null);
  const [activeSubView, setActiveSubView] = useState<"dag" | "timeline">("dag");

  useEffect(() => {
    if (!api || !sessionId) {
      setFlow(null);
      return;
    }
    const ctrl = new AbortController();
    setLoading(true);
    setError(null);
    api
      .getFlow(sessionId, ctrl.signal)
      .then((res) => {
        setFlow(res);
        setSelectedLineage(res.lineages[0] ?? null);
      })
      .catch((err) => {
        if ((err as Error).name !== "AbortError") {
          setError(err instanceof Error ? err.message : String(err));
        }
      })
      .finally(() => setLoading(false));
    return () => ctrl.abort();
  }, [api, sessionId]);

  const layout = useMemo(() => layoutDag(flow?.nodes ?? []), [flow]);
  const selectedNode = selectedNodeId ? layout.positioned.get(selectedNodeId)?.node ?? null : null;

  if (!sessionId) {
    return <div className="empty-state">Select a session to inspect call-stack DAG and request lineage.</div>;
  }

  return (
    <div className="view-container">
      <div className="view-toolbar">
        <span style={{ fontWeight: 600 }}>Call-Stack DAG & Request Lineage</span>
        <button
          type="button"
          className={`btn btn-sm${activeSubView === "dag" ? " btn-primary" : ""}`}
          onClick={() => setActiveSubView("dag")}
        >
          Interactive DAG ({flow?.nodes.length ?? 0} nodes)
        </button>
        <button
          type="button"
          className={`btn btn-sm${activeSubView === "timeline" ? " btn-primary" : ""}`}
          onClick={() => setActiveSubView("timeline")}
        >
          Event Timeline ({flow?.lineages.length ?? 0})
        </button>

        {activeSubView === "dag" && (
          <div style={{ marginLeft: "auto", display: "flex", gap: 6, alignItems: "center" }}>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => setZoom((z) => Math.max(0.4, Number((z - 0.15).toFixed(2))))}
            >
              −
            </button>
            <span className="mono" style={{ fontSize: 11.5 }}>
              {Math.round(zoom * 100)}%
            </span>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => setZoom((z) => Math.min(2.2, Number((z + 0.15).toFixed(2))))}
            >
              +
            </button>
            <button type="button" className="btn btn-sm" onClick={() => setZoom(1)}>
              Reset
            </button>
          </div>
        )}
      </div>

      {error && <div className="wb-banner danger">{error}</div>}

      <div className="split-h">
        <div className="pane" style={{ flex: "1 1 64%" }}>
          {activeSubView === "dag" ? (
            <div className="pane-scroll" style={{ background: "var(--bg-app)" }}>
              {loading ? (
                <div className="empty-state">Building call-stack DAG...</div>
              ) : (flow?.nodes.length ?? 0) === 0 ? (
                <div className="empty-state">
                  No call-stack edges captured yet. Requests with initiator stacks populate the DAG automatically.
                </div>
              ) : (
                <svg
                  width={layout.width * zoom}
                  height={layout.height * zoom}
                  viewBox={`0 0 ${layout.width} ${layout.height}`}
                  role="img"
                  aria-label="Call-Stack Directed Acyclic Graph"
                >
                  <defs>
                    <marker
                      id="ft-arrow"
                      markerWidth="8"
                      markerHeight="8"
                      refX="7"
                      refY="3"
                      orient="auto"
                    >
                      <path d="M0,0 L0,6 L7,3 z" fill="var(--text-muted)" />
                    </marker>
                  </defs>

                  {(flow?.edges ?? []).map((edge, idx) => {
                    const from = layout.positioned.get(edge.from);
                    const to = layout.positioned.get(edge.to);
                    if (!from || !to) return null;
                    const x1 = from.x + from.w;
                    const y1 = from.y + from.h / 2;
                    const x2 = to.x;
                    const y2 = to.y + to.h / 2;
                    const midX = (x1 + x2) / 2;
                    const highlighted =
                      selectedNodeId !== null &&
                      (edge.from === selectedNodeId || edge.to === selectedNodeId);
                    return (
                      <path
                        key={`${edge.from}-${edge.to}-${idx}`}
                        d={`M ${x1} ${y1} C ${midX} ${y1}, ${midX} ${y2}, ${x2} ${y2}`}
                        fill="none"
                        stroke={highlighted ? "var(--accent)" : "var(--border-strong)"}
                        strokeWidth={highlighted ? 2.2 : 1.2}
                        markerEnd="url(#ft-arrow)"
                      />
                    );
                  })}

                  {Array.from(layout.positioned.values()).map((pn) => {
                    const isSelected = pn.node.id === selectedNodeId;
                    const labelText =
                      pn.node.label.length > 26
                        ? `${pn.node.label.slice(0, 25)}…`
                        : pn.node.label;
                    return (
                      <g
                        key={pn.node.id}
                        transform={`translate(${pn.x}, ${pn.y})`}
                        style={{ cursor: "pointer" }}
                        onClick={() => setSelectedNodeId(pn.node.id)}
                      >
                        <rect
                          width={pn.w}
                          height={pn.h}
                          rx={2}
                          fill="var(--bg-surface)"
                          stroke={isSelected ? "var(--accent)" : pn.color}
                          strokeWidth={isSelected ? 2 : 1.2}
                        />
                        <rect width={3} height={pn.h} fill={pn.color} />
                        <text
                          x={12}
                          y={16}
                          fill={pn.color}
                          fontSize={10}
                          fontWeight={700}
                          fontFamily="Cascadia Code, Consolas, monospace"
                        >
                          {pn.node.kind.toUpperCase()}
                        </text>
                        <text
                          x={12}
                          y={33}
                          fill="var(--text-primary)"
                          fontSize={11.5}
                          fontFamily="Cascadia Code, Consolas, monospace"
                        >
                          {labelText}
                        </text>
                      </g>
                    );
                  })}
                </svg>
              )}
            </div>
          ) : (
            <div className="pane-scroll" style={{ padding: 0 }}>
              <table className="kv-table">
                <thead>
                  <tr>
                    <th>Req ID</th>
                    <th>Method</th>
                    <th>URL</th>
                    <th>Invocation</th>
                    <th>Stack Depth</th>
                    <th>Redirects</th>
                  </tr>
                </thead>
                <tbody>
                  {(flow?.lineages ?? []).map((lin) => (
                    <tr
                      key={lin.request_id}
                      style={{ cursor: "pointer" }}
                      onClick={() => setSelectedLineage(lin)}
                    >
                      <td className="mono">#{lin.request_id}</td>
                      <td className="mono method-tag">{lin.method}</td>
                      <td className="mono kv-val">{lin.url}</td>
                      <td className="mono">{lin.invocation_id}</td>
                      <td className="mono">{lin.stack.length}</td>
                      <td className="mono">{lin.redirect_chain.length}</td>
                    </tr>
                  ))}
                  {(flow?.lineages.length ?? 0) === 0 && (
                    <tr>
                      <td colSpan={6} style={{ color: "var(--text-muted)", padding: 16 }}>
                        No request lineages available.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="pane" style={{ flex: "1 1 36%" }}>
          <div className="pane-header">
            <span>{selectedNode ? `Node: ${selectedNode.kind}` : "Request Lineage Inspector"}</span>
            {selectedNode && (
              <button type="button" className="btn btn-sm" onClick={() => setSelectedNodeId(null)}>
                Show Lineages
              </button>
            )}
          </div>
          <div className="pane-scroll" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            {selectedNode ? (
              <div className="card">
                <div className="card-title mono">{selectedNode.label}</div>
                <div className="mono" style={{ fontSize: 11, color: "var(--text-secondary)", marginBottom: 8 }}>
                  {selectedNode.url ?? selectedNode.id}
                </div>
                <pre className="code-block">{JSON.stringify(selectedNode.meta, null, 2)}</pre>
                {typeof selectedNode.meta.request_id === "number" && onJumpToRequest && (
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    style={{ marginTop: 8 }}
                    onClick={() => onJumpToRequest(selectedNode.meta.request_id as number)}
                  >
                    Open Request #{selectedNode.meta.request_id} in Traffic →
                  </button>
                )}
              </div>
            ) : (
              <>
                <select
                  className="select mono"
                  value={selectedLineage?.request_id ?? ""}
                  onChange={(e) => {
                    const id = Number(e.target.value);
                    setSelectedLineage(flow?.lineages.find((l) => l.request_id === id) ?? null);
                  }}
                >
                  {(flow?.lineages ?? []).map((l) => (
                    <option key={l.request_id} value={l.request_id}>
                      #{l.request_id} {l.method} {l.url}
                    </option>
                  ))}
                </select>

                {selectedLineage ? (
                  <>
                    <div className="card">
                      <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 6 }}>
                        <strong className="mono">
                          #{selectedLineage.request_id} {selectedLineage.method}
                        </strong>
                        {onJumpToRequest && (
                          <button
                            type="button"
                            className="btn btn-sm"
                            onClick={() => onJumpToRequest(selectedLineage.request_id)}
                          >
                            Inspect Traffic →
                          </button>
                        )}
                      </div>
                      <div className="mono" style={{ fontSize: 11.5, wordBreak: "break-all" }}>
                        {selectedLineage.url}
                      </div>
                      <div style={{ display: "flex", gap: 6, marginTop: 8, flexWrap: "wrap" }}>
                        <span className="pill">invocation: {selectedLineage.invocation_id}</span>
                        <span className="pill">scripts: {selectedLineage.script_urls.length}</span>
                        <span className="pill">vm seqs: {selectedLineage.vm_event_seqs.length}</span>
                      </div>
                    </div>

                    <div>
                      <div className="form-label" style={{ marginBottom: 4 }}>
                        Initiator Call Stack
                      </div>
                      <table className="kv-table">
                        <tbody>
                          {selectedLineage.stack.map((fr, idx) => (
                            <tr key={idx}>
                              <td className="mono">{fr.function_name || "(anon)"}</td>
                              <td className="mono kv-val">
                                {fr.url}:{fr.line}:{fr.column}
                              </td>
                            </tr>
                          ))}
                          {selectedLineage.stack.length === 0 && (
                            <tr>
                              <td colSpan={2} style={{ color: "var(--text-muted)" }}>
                                No call stack frames captured.
                              </td>
                            </tr>
                          )}
                        </tbody>
                      </table>
                    </div>
                  </>
                ) : (
                  <div className="empty-state">No request lineage selected.</div>
                )}
              </>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
