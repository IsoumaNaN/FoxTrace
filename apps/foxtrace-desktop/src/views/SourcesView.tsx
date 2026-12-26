import React, { useCallback, useEffect, useMemo, useState } from "react";
import { HexViewer } from "../components/HexViewer";
import { IconRefresh } from "../components/Icons";
import { FoxTraceApiError, type FoxTraceApiClient } from "../lib/apiClient";
import { filterSources, formatBytes } from "../lib/filters";
import type {
  DebuggerStatusResponse,
  DeobfuscateResponse,
  RecordingResponse,
  SessionSummary,
  SourceDetailResponse,
  SourceListItem,
  WasmInspectResponse,
  WasmRunResponse,
  WasmTypedValue,
} from "../types/api";

interface SourcesViewProps {
  api: FoxTraceApiClient | null;
  sessionId: string | null;
  activeSession?: SessionSummary | null;
  onNotify?: (message: string, tone?: "ok" | "warn" | "danger") => void;
}

type JsViewMode = "split" | "original" | "deobfuscated" | "facts";
type M4SidebarMode = "none" | "recording" | "debugger";

export function SourcesView({ api, sessionId, activeSession, onNotify }: SourcesViewProps) {
  const [items, setItems] = useState<SourceListItem[]>([]);
  const [kindFilter, setKindFilter] = useState<"all" | "js" | "wasm">("all");
  const [originFilter, setOriginFilter] = useState<string>("all");
  const [search, setSearch] = useState("");
  const [useRegex, setUseRegex] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [selectedSha, setSelectedSha] = useState<string | null>(null);
  const [detail, setDetail] = useState<SourceDetailResponse | null>(null);
  const [deob, setDeob] = useState<DeobfuscateResponse | null>(null);
  const [deobBusy, setDeobBusy] = useState(false);
  const [jsMode, setJsMode] = useState<JsViewMode>("split");

  const [wasmInspect, setWasmInspect] = useState<WasmInspectResponse | null>(null);
  const [wasmExport, setWasmExport] = useState<string>("");
  const [wasmArgsJson, setWasmArgsJson] = useState<string>('[{"type":"i32","value":1}]');
  const [wasmFuel, setWasmFuel] = useState<number>(100000);
  const [wasmRunResult, setWasmRunResult] = useState<WasmRunResponse | null>(null);
  const [wasmBusy, setWasmBusy] = useState(false);

  // M4 Recording & Opt-In Pausing Debugger sidebar state
  const [m4Sidebar, setM4Sidebar] = useState<M4SidebarMode>("none");
  const [recording, setRecording] = useState<RecordingResponse | null>(null);
  const [recLoading, setRecLoading] = useState(false);

  const [dbgStatus, setDbgStatus] = useState<DebuggerStatusResponse | null>(null);
  const [dbgDisabledReason, setDbgDisabledReason] = useState<string | null>(null);
  const [dbgTabId, setDbgTabId] = useState("1");
  const [dbgLine, setDbgLine] = useState("1");
  const [dbgCol, setDbgCol] = useState("0");
  const [dbgCondition, setDbgCondition] = useState("");
  const [dbgBusy, setDbgBusy] = useState(false);

  const pausingDebuggerOptIn = Boolean(activeSession?.pausing_debugger);

  const loadSources = useCallback(
    async (signal?: AbortSignal) => {
      if (!api || !sessionId) {
        setItems([]);
        return;
      }
      setLoading(true);
      setError(null);
      try {
        const res = await api.getSources(
          sessionId,
          {
            kind: kindFilter,
            search: search.trim() || undefined,
            regex: useRegex,
            limit: 500,
          },
          signal,
        );
        setItems(res.items);
      } catch (err) {
        if ((err as Error).name !== "AbortError") {
          setError(err instanceof Error ? err.message : String(err));
        }
      } finally {
        setLoading(false);
      }
    },
    [api, sessionId, kindFilter, search, useRegex],
  );

  useEffect(() => {
    const ctrl = new AbortController();
    void loadSources(ctrl.signal);
    return () => ctrl.abort();
  }, [loadSources]);

  const loadRecording = useCallback(
    async (signal?: AbortSignal) => {
      if (!api || !sessionId) {
        setRecording(null);
        return;
      }
      setRecLoading(true);
      try {
        const res = await api.getRecording(sessionId, signal);
        setRecording(res);
      } catch {
        setRecording(null);
      } finally {
        setRecLoading(false);
      }
    },
    [api, sessionId],
  );

  const loadDebuggerStatus = useCallback(
    async (signal?: AbortSignal) => {
      if (!api || !sessionId) {
        setDbgStatus(null);
        setDbgDisabledReason(null);
        return;
      }
      if (!pausingDebuggerOptIn) {
        setDbgStatus(null);
        setDbgDisabledReason(
          "Pausing Native Debugger is strictly disabled on this session (pausing_debugger=false). Launch a new session with Pausing Native Debugger opted in to set breakpoints or step.",
        );
        return;
      }
      setDbgBusy(true);
      setDbgDisabledReason(null);
      try {
        const res = await api.getDebuggerStatus(
          sessionId,
          Math.max(0, Math.trunc(Number(dbgTabId) || 1)),
          signal,
        );
        setDbgStatus(res);
      } catch (err) {
        if ((err as Error).name === "AbortError") return;
        setDbgStatus(null);
        if (err instanceof FoxTraceApiError && err.status === 409) {
          setDbgDisabledReason(`Unsupported / Disabled (409): ${err.message}`);
        } else {
          setDbgDisabledReason(err instanceof Error ? err.message : String(err));
        }
      } finally {
        setDbgBusy(false);
      }
    },
    [api, sessionId, pausingDebuggerOptIn, dbgTabId],
  );

  useEffect(() => {
    if (m4Sidebar === "recording") {
      const ctrl = new AbortController();
      void loadRecording(ctrl.signal);
      return () => ctrl.abort();
    }
    if (m4Sidebar === "debugger") {
      const ctrl = new AbortController();
      void loadDebuggerStatus(ctrl.signal);
      return () => ctrl.abort();
    }
    return undefined;
  }, [m4Sidebar, loadRecording, loadDebuggerStatus]);

  const selectedItem = useMemo(
    () => items.find((i) => i.sha256 === selectedSha) ?? null,
    [items, selectedSha],
  );

  const isWasmSelected = useMemo(
    () => Boolean(selectedItem?.kind.toLowerCase().includes("wasm")),
    [selectedItem],
  );

  useEffect(() => {
    if (!api || !sessionId || !selectedSha) {
      setDetail(null);
      setDeob(null);
      setWasmInspect(null);
      setWasmRunResult(null);
      return;
    }
    const ctrl = new AbortController();
    setDeob(null);
    setWasmInspect(null);
    setWasmRunResult(null);

    api
      .getSourceDetail(sessionId, selectedSha, ctrl.signal)
      .then((res) => {
        setDetail(res);
        if (res.deobfuscated) {
          setDeob(res.deobfuscated);
        }
      })
      .catch((err) => {
        if ((err as Error).name !== "AbortError") {
          onNotify?.(
            `Failed loading source ${selectedSha.slice(0, 12)}: ${err instanceof Error ? err.message : String(err)}`,
            "danger",
          );
        }
      });

    if (isWasmSelected) {
      api
        .inspectWasm(sessionId, selectedSha, ctrl.signal)
        .then((res) => {
          setWasmInspect(res);
          const firstFn = res.exports.find((e) => e.kind === "func");
          setWasmExport(firstFn?.name ?? "");
        })
        .catch(() => {
          // Optional inspect failure surfaced in panel
        });
    }

    return () => ctrl.abort();
  }, [api, sessionId, selectedSha, isWasmSelected, onNotify]);

  const filtered = useMemo(
    () =>
      filterSources(items, {
        kind: kindFilter,
        originKind: originFilter,
        query: search,
        useRegex,
      }),
    [items, kindFilter, originFilter, search, useRegex],
  );

  const handleDeobfuscate = async (force: boolean) => {
    if (!api || !sessionId || !selectedSha) return;
    setDeobBusy(true);
    try {
      const res = await api.deobfuscateSource(sessionId, selectedSha, { force, timeout_ms: 8000 });
      setDeob(res);
      setJsMode("split");
      onNotify?.(
        `Oxc deobfuscated (${res.transforms.constants_folded} constants folded, ${res.transforms.string_lookups_replaced} string lookups decoded)`,
        "ok",
      );
    } catch (err) {
      onNotify?.(
        `Oxc deobfuscation failed: ${err instanceof Error ? err.message : String(err)}`,
        "danger",
      );
    } finally {
      setDeobBusy(false);
    }
  };

  const handleRunWasm = async () => {
    if (!api || !sessionId || !selectedSha || !wasmExport) return;
    let parsedArgs: WasmTypedValue[];
    try {
      const raw = JSON.parse(wasmArgsJson) as unknown;
      if (!Array.isArray(raw)) {
        throw new Error("Arguments must be a JSON array of {type, value}");
      }
      parsedArgs = raw as WasmTypedValue[];
    } catch (err) {
      onNotify?.(`Invalid Wasm args JSON: ${err instanceof Error ? err.message : String(err)}`, "danger");
      return;
    }

    setWasmBusy(true);
    try {
      const res = await api.runWasm(sessionId, selectedSha, {
        export_name: wasmExport,
        args: parsedArgs,
        fuel_limit: Math.max(100, Math.min(10_000_000, Number(wasmFuel) || 100000)),
      });
      setWasmRunResult(res);
    } catch (err) {
      onNotify?.(`wasmi execution failed: ${err instanceof Error ? err.message : String(err)}`, "danger");
    } finally {
      setWasmBusy(false);
    }
  };

  const handleSetBreakpoint = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!api || !sessionId || !pausingDebuggerOptIn) return;
    setDbgBusy(true);
    try {
      const res = await api.manageDebuggerBreakpoint(sessionId, {
        action: "set",
        tab_id: Math.max(0, Math.trunc(Number(dbgTabId) || 1)),
        script_sha256: selectedItem?.sha256,
        url: selectedItem?.url,
        line: Math.max(1, Math.trunc(Number(dbgLine) || 1)),
        column: Math.max(0, Math.trunc(Number(dbgCol) || 0)),
        condition: dbgCondition.trim() || null,
      });
      setDbgStatus((prev) =>
        prev ? { ...prev, breakpoints: res.breakpoints } : prev,
      );
      onNotify?.(`Breakpoint set (${res.breakpoints.length} active).`, "ok");
    } catch (err) {
      onNotify?.(err instanceof Error ? err.message : String(err), "danger");
    } finally {
      setDbgBusy(false);
    }
  };

  const handleRemoveBreakpoint = async (bpId: string) => {
    if (!api || !sessionId || !pausingDebuggerOptIn) return;
    setDbgBusy(true);
    try {
      const res = await api.manageDebuggerBreakpoint(sessionId, {
        action: "remove",
        tab_id: Math.max(0, Math.trunc(Number(dbgTabId) || 1)),
        id: bpId,
      });
      setDbgStatus((prev) =>
        prev ? { ...prev, breakpoints: res.breakpoints } : prev,
      );
    } catch (err) {
      onNotify?.(err instanceof Error ? err.message : String(err), "danger");
    } finally {
      setDbgBusy(false);
    }
  };

  const handleDebuggerResume = async () => {
    if (!api || !sessionId || !pausingDebuggerOptIn) return;
    setDbgBusy(true);
    try {
      await api.resumeDebugger(sessionId, Math.max(0, Math.trunc(Number(dbgTabId) || 1)));
      await loadDebuggerStatus();
    } catch (err) {
      onNotify?.(err instanceof Error ? err.message : String(err), "danger");
    } finally {
      setDbgBusy(false);
    }
  };

  const handleDebuggerStep = async (mode: "over" | "into" | "out") => {
    if (!api || !sessionId || !pausingDebuggerOptIn) return;
    setDbgBusy(true);
    try {
      const res = await api.stepDebugger(sessionId, {
        tab_id: Math.max(0, Math.trunc(Number(dbgTabId) || 1)),
        mode,
      });
      setDbgStatus((prev) =>
        prev
          ? {
              ...prev,
              state: res.state,
              paused_location: res.paused_location,
              call_frames: res.call_frames,
            }
          : prev,
      );
    } catch (err) {
      onNotify?.(err instanceof Error ? err.message : String(err), "danger");
    } finally {
      setDbgBusy(false);
    }
  };

  if (!sessionId) {
    return <div className="empty-state">Select a session to inspect captured JS and Wasm sources.</div>;
  }

  const originalCode = detail?.original_code ?? detail?.content_utf8 ?? "";

  return (
    <div className="view-container">
      <div className="view-toolbar">
        <select
          className="select"
          value={kindFilter}
          onChange={(e) => setKindFilter(e.target.value as "all" | "js" | "wasm")}
        >
          <option value="all">Kind: All</option>
          <option value="js">JavaScript</option>
          <option value="wasm">WebAssembly</option>
        </select>

        <select
          className="select"
          value={originFilter}
          onChange={(e) => setOriginFilter(e.target.value)}
        >
          <option value="all">Origin: All</option>
          <option value="network">Network</option>
          <option value="inline">Inline</option>
          <option value="eval">Eval Script</option>
          <option value="function_ctor">Function Constructor</option>
          <option value="worker">Worker</option>
          <option value="blob">Blob</option>
        </select>

        <input
          className="input mono"
          placeholder="Full-text / regex search across JS & Wasm sources..."
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          style={{ flex: "1 1 220px" }}
        />

        <label className="check-label">
          <input
            type="checkbox"
            checked={useRegex}
            onChange={(e) => setUseRegex(e.target.checked)}
          />
          Regex
        </label>

        <button type="button" className="btn btn-sm" onClick={() => void loadSources()}>
          Search
        </button>

        <div style={{ marginLeft: "auto", display: "flex", gap: 6, alignItems: "center" }}>
          <button
            type="button"
            className={`btn btn-sm${m4Sidebar === "recording" ? " btn-primary" : ""}`}
            onClick={() => setM4Sidebar((m) => (m === "recording" ? "none" : "recording"))}
          >
            Recording
          </button>
          <button
            type="button"
            className={`btn btn-sm${m4Sidebar === "debugger" ? " btn-primary" : ""}`}
            onClick={() => setM4Sidebar((m) => (m === "debugger" ? "none" : "debugger"))}
          >
            Debugger {pausingDebuggerOptIn ? "(Opt-In)" : "(Off)"}
          </button>
          <span className="mono" style={{ fontSize: 11.5, color: "var(--text-secondary)" }}>
            {filtered.items.length}
          </span>
        </div>
      </div>

      {(error || filtered.regexError) && (
        <div className="wb-banner danger">{error ?? filtered.regexError}</div>
      )}

      <div className="split-h">
        <div className="pane" style={{ width: 300, flexShrink: 0 }}>
          <div className="pane-header">
            <span>JS & Wasm Artifact Catalog</span>
            {loading && <span style={{ color: "var(--text-muted)" }}>loading...</span>}
          </div>
          <div className="pane-scroll" style={{ padding: 6, display: "flex", flexDirection: "column", gap: 6 }}>
            {filtered.items.map((item) => {
              const isSelected = item.sha256 === selectedSha;
              const isWasm = item.kind.toLowerCase().includes("wasm");
              return (
                <div
                  key={item.sha256}
                  className={`card clickable${isSelected ? " selected" : ""}`}
                  style={{ padding: "8px 10px" }}
                  onClick={() => setSelectedSha(item.sha256)}
                >
                  <div style={{ display: "flex", justifyContent: "space-between", gap: 6, marginBottom: 4 }}>
                    <span className={`pill ${isWasm ? "accent" : "info"}`}>
                      {isWasm ? "WASM" : "JS"} · {item.origin_kind}
                    </span>
                    <span className="mono" style={{ fontSize: 11, color: "var(--text-secondary)" }}>
                      {formatBytes(item.byte_length)}
                    </span>
                  </div>
                  <div
                    className="mono"
                    style={{
                      fontSize: 11.5,
                      overflow: "hidden",
                      textOverflow: "ellipsis",
                      whiteSpace: "nowrap",
                    }}
                    title={item.url}
                  >
                    {item.url || `script#${item.artifact_id}`}
                  </div>
                  <div style={{ display: "flex", justifyContent: "space-between", marginTop: 4 }}>
                    <span className="mono" style={{ fontSize: 10.5, color: "var(--text-muted)" }}>
                      {item.sha256.slice(0, 16)}…
                    </span>
                    {item.has_deobfuscated && <span className="pill ok">Oxc Cached</span>}
                  </div>
                  {item.match_snippets.length > 0 && (
                    <div
                      className="mono"
                      style={{
                        marginTop: 5,
                        fontSize: 10.5,
                        color: "var(--warn)",
                        background: "var(--warn-soft)",
                        padding: "3px 5px",
                        borderRadius: 2,
                        overflow: "hidden",
                        textOverflow: "ellipsis",
                        whiteSpace: "nowrap",
                      }}
                    >
                      {item.match_snippets[0]}
                    </div>
                  )}
                </div>
              );
            })}
            {filtered.items.length === 0 && (
              <div className="empty-state">No JS/Wasm artifacts captured yet.</div>
            )}
          </div>
        </div>

        <div className="pane" style={{ flex: 1 }}>
          {!selectedItem ? (
            <div className="empty-state">
              Select a JS or Wasm artifact to inspect read-only original bytes, run Oxc deobfuscation, or execute Wasm offline via <code>wasmi</code>.
            </div>
          ) : isWasmSelected ? (
            <div className="split-v">
              <div className="pane-header">
                <div>
                  <span className="pill accent" style={{ marginRight: 8 }}>WASM · READ-ONLY</span>
                  <span className="mono">{selectedItem.url || selectedItem.sha256.slice(0, 16)}</span>
                </div>
                <span className="mono" style={{ fontSize: 11, color: "var(--text-secondary)" }}>
                  sha256:{selectedItem.sha256.slice(0, 20)}…
                </span>
              </div>

              <div className="split-h">
                <div className="pane" style={{ flex: "1 1 58%" }}>
                  <div className="pane-header">
                    <span>WAT Disassembly (wasmparser / wasmprinter)</span>
                    {wasmInspect && (
                      <span className="mono" style={{ fontSize: 11 }}>
                        {wasmInspect.functions.length} funcs · {wasmInspect.imports.length} imports ·{" "}
                        {wasmInspect.exports.length} exports
                      </span>
                    )}
                  </div>
                  <div className="pane-scroll">
                    {wasmInspect ? (
                      <pre className="code-block">{wasmInspect.wat_preview}</pre>
                    ) : (
                      <HexViewer hexString={detail?.preview_hex} />
                    )}
                  </div>
                </div>

                <div className="pane" style={{ flex: "1 1 42%" }}>
                  <div className="pane-header">
                    <span>Offline Sandboxed wasmi Runner (Zero Host Imports)</span>
                  </div>
                  <div className="pane-scroll" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                    <div className="form-field">
                      <label className="form-label">Exported Function</label>
                      <select
                        className="select mono"
                        value={wasmExport}
                        onChange={(e) => setWasmExport(e.target.value)}
                      >
                        <option value="">-- select export --</option>
                        {(wasmInspect?.exports ?? [])
                          .filter((ex) => ex.kind === "func")
                          .map((ex) => (
                            <option key={ex.name} value={ex.name}>
                              {ex.name} (func #{ex.index})
                            </option>
                          ))}
                      </select>
                    </div>

                    <div className="form-field">
                      <label className="form-label">Typed Arguments JSON</label>
                      <textarea
                        className="textarea mono"
                        rows={3}
                        value={wasmArgsJson}
                        onChange={(e) => setWasmArgsJson(e.target.value)}
                      />
                    </div>

                    <div className="form-field">
                      <label className="form-label">Deterministic Fuel Limit</label>
                      <input
                        className="input mono"
                        type="number"
                        min={100}
                        max={10000000}
                        value={wasmFuel}
                        onChange={(e) => setWasmFuel(Number(e.target.value) || 100000)}
                      />
                    </div>

                    <button
                      type="button"
                      className="btn btn-primary"
                      disabled={!wasmExport || wasmBusy}
                      onClick={handleRunWasm}
                    >
                      {wasmBusy ? "Executing..." : "Run Offline in wasmi"}
                    </button>

                    {wasmRunResult && (
                      <div className="card">
                        <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 6 }}>
                          <span className={`pill ${wasmRunResult.ok ? "ok" : "danger"}`}>
                            {wasmRunResult.ok ? "OK" : "TRAP"}
                          </span>
                          <span className="mono" style={{ fontSize: 11 }}>
                            fuel: {wasmRunResult.fuel_consumed} / {wasmRunResult.fuel_limit}
                          </span>
                        </div>
                        <pre className="code-block">
                          {wasmRunResult.trap
                            ? `Trap: ${wasmRunResult.trap}`
                            : JSON.stringify(wasmRunResult.results, null, 2)}
                        </pre>
                      </div>
                    )}

                    {wasmInspect && wasmInspect.functions.length > 0 && (
                      <div>
                        <div className="form-label" style={{ marginBottom: 4 }}>
                          Wasm Function Dispatch Flags
                        </div>
                        <table className="kv-table">
                          <thead>
                            <tr>
                              <th>#</th>
                              <th>Name</th>
                              <th>Sig</th>
                              <th>Dispatch</th>
                            </tr>
                          </thead>
                          <tbody>
                            {wasmInspect.functions.slice(0, 60).map((fn) => (
                              <tr key={fn.index}>
                                <td className="mono">{fn.index}</td>
                                <td className="mono">{fn.export_name ?? "—"}</td>
                                <td className="mono">
                                  ({fn.params.join(",")})→({fn.results.join(",")})
                                </td>
                                <td>
                                  {fn.has_br_table && <span className="pill accent">br_table</span>}{" "}
                                  {fn.has_call_indirect && <span className="pill info">call_indirect</span>}
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}
                  </div>
                </div>
              </div>
            </div>
          ) : (
            <div className="split-v">
              <div className="pane-header">
                <div style={{ display: "flex", alignItems: "center", gap: 8, minWidth: 0 }}>
                  <span className="pill info">READ-ONLY ORIGINAL</span>
                  <span className="mono" style={{ overflow: "hidden", textOverflow: "ellipsis" }}>
                    {selectedItem.url || `script#${selectedItem.artifact_id}`}
                  </span>
                </div>
                <div style={{ display: "flex", gap: 6, alignItems: "center" }}>
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    disabled={deobBusy}
                    onClick={() => void handleDeobfuscate(false)}
                  >
                    {deobBusy ? "Deobfuscating..." : "Deobfuscate (Oxc)"}
                  </button>
                  {deob && (
                    <button
                      type="button"
                      className="btn btn-sm"
                      disabled={deobBusy}
                      onClick={() => void handleDeobfuscate(true)}
                    >
                      Re-run
                    </button>
                  )}
                  {(["split", "original", "deobfuscated", "facts"] as const).map((m) => (
                    <button
                      key={m}
                      type="button"
                      className={`btn btn-sm${jsMode === m ? " btn-primary" : ""}`}
                      onClick={() => setJsMode(m)}
                    >
                      {m}
                    </button>
                  ))}
                </div>
              </div>

              {deob && (
                <div className="wb-banner ok">
                  <span className="mono">
                    Oxc derived artifact · folded: {deob.transforms.constants_folded} · string arrays:{" "}
                    {deob.transforms.string_arrays_decoded} · lookups replaced:{" "}
                    {deob.transforms.string_lookups_replaced} · offset map: {deob.offset_map.length}
                  </span>
                  <span className="mono" style={{ fontSize: 11 }}>
                    original sha256 preserved: {selectedItem.sha256.slice(0, 16)}…
                  </span>
                </div>
              )}

              {jsMode === "split" ? (
                <div className="split-h">
                  <div className="pane" style={{ flex: 1 }}>
                    <div className="pane-header">
                      <span>Original Bytes (Read-Only)</span>
                      <span className="mono">{formatBytes(selectedItem.byte_length)}</span>
                    </div>
                    <div className="pane-scroll">
                      <pre className="code-block">{originalCode || "(empty script)"}</pre>
                    </div>
                  </div>
                  <div className="pane" style={{ flex: 1 }}>
                    <div className="pane-header">
                      <span>Deobfuscated (Oxc Derived)</span>
                      <span className="mono">{deob ? (deob.cached ? "cached" : "fresh") : "not run"}</span>
                    </div>
                    <div className="pane-scroll">
                      {deob ? (
                        <pre className="code-block">
                          {deob.pretty_code || deob.deobfuscated_code}
                        </pre>
                      ) : (
                        <div className="empty-state">
                          Click <strong>Deobfuscate (Oxc)</strong> to run constant folding, string-array decoding, and formatting without mutating original evidence.
                        </div>
                      )}
                    </div>
                  </div>
                </div>
              ) : jsMode === "original" ? (
                <div className="pane-scroll">
                  <pre className="code-block">{originalCode || "(empty script)"}</pre>
                </div>
              ) : jsMode === "deobfuscated" ? (
                <div className="pane-scroll">
                  <pre className="code-block">
                    {deob ? deob.pretty_code || deob.deobfuscated_code : "Run Oxc Deobfuscate first."}
                  </pre>
                </div>
              ) : (
                <div className="pane-scroll">
                  {deob ? (
                    <pre className="code-block">{JSON.stringify(deob.facts, null, 2)}</pre>
                  ) : (
                    <div className="empty-state">Run Oxc Deobfuscate to extract AST source facts and VM dispatcher candidates.</div>
                  )}
                </div>
              )}
            </div>
          )}
        </div>

        {m4Sidebar !== "none" && (
          <div className="pane" style={{ width: 350, flexShrink: 0 }}>
            <div className="pane-header">
              <span>
                {m4Sidebar === "recording"
                  ? "Deterministic Recording / Replay"
                  : "Pausing Native Debugger"}
              </span>
              <button type="button" className="btn btn-sm" onClick={() => setM4Sidebar("none")}>
                ✕
              </button>
            </div>

            <div className="pane-scroll" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
              {m4Sidebar === "recording" ? (
                <>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                    <span className={`pill ${recording?.enabled ? "info" : "neutral"}`}>
                      mode: {recording?.recording_mode ?? activeSession?.recording_mode ?? "off"}
                    </span>
                    <button
                      type="button"
                      className="btn btn-sm"
                      disabled={recLoading}
                      onClick={() => void loadRecording()}
                    >
                      <IconRefresh size={12} />
                      <span>Verify</span>
                    </button>
                  </div>

                  {recLoading ? (
                    <div style={{ color: "var(--text-muted)" }}>Verifying .ftrec SHA-256 recordings...</div>
                  ) : !recording || !recording.enabled ? (
                    <div className="card" style={{ color: "var(--text-secondary)", fontSize: 12 }}>
                      <strong>Recording Disabled (mode: off)</strong>
                      <div style={{ marginTop: 6 }}>
                        Launch a new session with Recording Mode set to <code>light</code> or{" "}
                        <code>complete</code> to capture verifiable <code>.ftrec</code> deterministic
                        replay logs.
                      </div>
                    </div>
                  ) : (
                    <>
                      <div className="card">
                        <div style={{ display: "flex", gap: 6, flexWrap: "wrap", marginBottom: 8 }}>
                          <span className={`pill ${recording.all_verified ? "ok" : "danger"}`}>
                            {recording.all_verified ? "SHA-256 Verified" : "Verification Error"}
                          </span>
                          {recording.truncated_by_cap && (
                            <span className="pill warn">Truncated By Cap</span>
                          )}
                        </div>
                        <table className="kv-table">
                          <tbody>
                            <tr>
                              <td className="kv-key">Files / Bytes</td>
                              <td className="mono">
                                {recording.total_files} · {formatBytes(recording.total_bytes)}
                              </td>
                            </tr>
                            <tr>
                              <td className="kv-key">Total Chunks</td>
                              <td className="mono">{recording.total_chunks.toLocaleString()}</td>
                            </tr>
                            <tr>
                              <td className="kv-key">Dropped / Gaps</td>
                              <td className="mono">
                                {recording.dropped_chunks} / {recording.sequence_gaps}
                              </td>
                            </tr>
                            <tr>
                              <td className="kv-key">Branches / Inputs</td>
                              <td className="mono">
                                {recording.kind_counts.branch} / {recording.kind_counts.external_input}
                              </td>
                            </tr>
                            <tr>
                              <td className="kv-key">Wasm Flow / Host Ret</td>
                              <td className="mono">
                                {recording.kind_counts.wasm_flow} / {recording.kind_counts.host_return}
                              </td>
                            </tr>
                          </tbody>
                        </table>
                      </div>

                      {recording.errors.length > 0 && (
                        <div className="wb-banner danger">{recording.errors.join("; ")}</div>
                      )}

                      {recording.files.map((f) => (
                        <div key={f.filename} className="card">
                          <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 4 }}>
                            <span className="mono" style={{ fontWeight: 600 }}>
                              {f.filename}
                            </span>
                            <span className={`pill ${f.verified ? "ok" : "danger"}`}>
                              {f.verified ? "valid" : "corrupt"}
                            </span>
                          </div>
                          <div className="mono" style={{ fontSize: 11, color: "var(--text-secondary)" }}>
                            {formatBytes(f.byte_length)} · {f.chunk_count} chunks · {f.sha256.slice(0, 14)}…
                          </div>
                          {f.verification_error && (
                            <div style={{ fontSize: 11, color: "var(--danger)", marginTop: 4 }}>
                              {f.verification_error}
                            </div>
                          )}
                        </div>
                      ))}
                    </>
                  )}
                </>
              ) : (
                <>
                  {!pausingDebuggerOptIn || dbgDisabledReason ? (
                    <div className="card" style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                      <span className="pill warn">Unsupported / Disabled (Fail-Closed)</span>
                      <div style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                        {dbgDisabledReason ??
                          "Pausing Native Debugger is disabled unless explicitly opted in at session launch."}
                      </div>
                    </div>
                  ) : (
                    <>
                      <div style={{ display: "flex", gap: 6, alignItems: "center", flexWrap: "wrap" }}>
                        <span className={`pill ${dbgStatus?.state === "paused" ? "warn" : "ok"}`}>
                          state: {dbgStatus?.state ?? "unknown"}
                        </span>
                        <label className="form-label" style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
                          Tab
                          <input
                            className="input mono"
                            type="number"
                            min={0}
                            value={dbgTabId}
                            onChange={(e) => setDbgTabId(e.target.value)}
                            style={{ width: 58 }}
                          />
                        </label>
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={dbgBusy}
                          onClick={() => void loadDebuggerStatus()}
                          title="Refresh debugger status"
                        >
                          <IconRefresh size={12} />
                        </button>
                      </div>

                      <div style={{ display: "flex", gap: 4, flexWrap: "wrap" }}>
                        <button
                          type="button"
                          className="btn btn-primary btn-sm"
                          disabled={dbgBusy || !activeSession?.active}
                          onClick={() => void handleDebuggerResume()}
                        >
                          Resume
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={dbgBusy || !activeSession?.active}
                          onClick={() => void handleDebuggerStep("over")}
                        >
                          Step Over
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={dbgBusy || !activeSession?.active}
                          onClick={() => void handleDebuggerStep("into")}
                        >
                          Step Into
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={dbgBusy || !activeSession?.active}
                          onClick={() => void handleDebuggerStep("out")}
                        >
                          Step Out
                        </button>
                      </div>

                      {dbgStatus?.paused_location && (
                        <div className="card">
                          <div className="form-label">Paused Location ({dbgStatus.paused_location.reason})</div>
                          <div className="mono" style={{ fontSize: 11.5, wordBreak: "break-all" }}>
                            {dbgStatus.paused_location.url}:{dbgStatus.paused_location.line}:
                            {dbgStatus.paused_location.column}
                          </div>
                        </div>
                      )}

                      {dbgStatus && dbgStatus.call_frames.length > 0 && (
                        <div>
                          <div className="form-label" style={{ marginBottom: 4 }}>
                            Call Frames ({dbgStatus.call_frames.length})
                          </div>
                          {dbgStatus.call_frames.map((cf, i) => (
                            <div key={i} className="card" style={{ marginBottom: 6 }}>
                              <div className="mono" style={{ fontWeight: 600 }}>
                                {cf.function_name || "(anon)"} · {cf.line}:{cf.column}
                              </div>
                              <div className="mono" style={{ fontSize: 10.5, color: "var(--text-secondary)" }}>
                                {cf.url}
                              </div>
                              {cf.locals_preview &&
                                typeof cf.locals_preview === "object" &&
                                Object.keys(cf.locals_preview).length > 0 && (
                                  <pre className="code-block" style={{ marginTop: 4 }}>
                                    {JSON.stringify(cf.locals_preview, null, 2)}
                                  </pre>
                                )}
                            </div>
                          ))}
                        </div>
                      )}

                      <form className="card" onSubmit={handleSetBreakpoint} style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                        <div className="form-label">
                          Set Breakpoint ({selectedItem ? selectedItem.url || selectedItem.sha256.slice(0, 12) : "select JS source"})
                        </div>
                        <div style={{ display: "flex", gap: 6 }}>
                          <input
                            className="input mono"
                            type="number"
                            min={1}
                            value={dbgLine}
                            onChange={(e) => setDbgLine(e.target.value)}
                            placeholder="Line"
                            style={{ width: "50%" }}
                          />
                          <input
                            className="input mono"
                            type="number"
                            min={0}
                            value={dbgCol}
                            onChange={(e) => setDbgCol(e.target.value)}
                            placeholder="Col"
                            style={{ width: "50%" }}
                          />
                        </div>
                        <input
                          className="input mono"
                          value={dbgCondition}
                          onChange={(e) => setDbgCondition(e.target.value)}
                          placeholder="Optional JS condition..."
                        />
                        <button
                          type="submit"
                          className="btn btn-primary btn-sm"
                          disabled={dbgBusy || !selectedItem || !activeSession?.active}
                        >
                          + Add Breakpoint
                        </button>
                      </form>

                      <div>
                        <div className="form-label" style={{ marginBottom: 4 }}>
                          Active Breakpoints ({dbgStatus?.breakpoints.length ?? 0})
                        </div>
                        {(dbgStatus?.breakpoints ?? []).map((bp) => (
                          <div
                            key={bp.id}
                            className="card"
                            style={{
                              display: "flex",
                              justifyContent: "space-between",
                              alignItems: "center",
                              marginBottom: 4,
                              padding: "6px 8px",
                            }}
                          >
                            <span className="mono" style={{ fontSize: 11 }}>
                              {bp.url}:{bp.line}:{bp.column}
                            </span>
                            <button
                              type="button"
                              className="btn btn-danger btn-sm"
                              disabled={dbgBusy || !activeSession?.active}
                              onClick={() => void handleRemoveBreakpoint(bp.id)}
                            >
                              ✕
                            </button>
                          </div>
                        ))}
                      </div>
                    </>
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
