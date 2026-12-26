import React, { useCallback, useEffect, useMemo, useState } from "react";
import { HexViewer } from "../components/HexViewer";
import { IconRefresh } from "../components/Icons";
import { VirtualTable, type VirtualColumn } from "../components/VirtualTable";
import {
  FoxTraceApiError,
  MAX_WASM_MEMORY_READ_BYTES,
  type FoxTraceApiClient,
} from "../lib/apiClient";
import { formatBytes } from "../lib/filters";
import type {
  ArmedSiteKind,
  ArmedSiteSpec,
  VmInvocationSummary,
  VmObservation,
  WasmMemoryReadResponse,
} from "../types/api";

interface VmViewProps {
  api: FoxTraceApiClient | null;
  sessionId: string | null;
  onJumpToRequest?: (requestId: number) => void;
  onNotify?: (message: string, tone?: "ok" | "warn" | "danger") => void;
}

type VmInspectorTab = "detail" | "invocations" | "arm_sites" | "wasm_memory";

export function VmView({ api, sessionId, onJumpToRequest, onNotify }: VmViewProps) {
  const [observations, setObservations] = useState<VmObservation[]>([]);
  const [invocations, setInvocations] = useState<VmInvocationSummary[]>([]);
  const [armedSites, setArmedSites] = useState<ArmedSiteSpec[]>([]);
  const [wasmDispatchEnabled, setWasmDispatchEnabled] = useState<boolean>(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [dispatchKind, setDispatchKind] = useState("all");
  const [invocationFilter, setInvocationFilter] = useState("");
  const [search, setSearch] = useState("");
  const [selectedSeq, setSelectedSeq] = useState<number | null>(null);
  const [inspectorTab, setInspectorTab] = useState<VmInspectorTab>("detail");

  // Armed sites form state
  const [siteKind, setSiteKind] = useState<ArmedSiteKind>("js_dispatch");
  const [siteHash, setSiteHash] = useState("");
  const [siteOffset, setSiteOffset] = useState("0");
  const [siteLabel, setSiteLabel] = useState("vm_dispatcher");
  const [siteBudget, setSiteBudget] = useState("1000");
  const [armBusy, setArmBusy] = useState(false);

  // Wasm linear memory reader state
  const [memTabId, setMemTabId] = useState("1");
  const [memModuleHash, setMemModuleHash] = useState("");
  const [memInstanceId, setMemInstanceId] = useState("0");
  const [memIndex, setMemIndex] = useState("0");
  const [memOffset, setMemOffset] = useState("0");
  const [memLength, setMemLength] = useState("256");
  const [memBusy, setMemBusy] = useState(false);
  const [memError, setMemError] = useState<string | null>(null);
  const [memResult, setMemResult] = useState<WasmMemoryReadResponse | null>(null);

  const loadVm = useCallback(
    async (signal?: AbortSignal) => {
      if (!api || !sessionId) {
        setObservations([]);
        setInvocations([]);
        setArmedSites([]);
        setWasmDispatchEnabled(false);
        return;
      }
      setLoading(true);
      setError(null);
      try {
        const res = await api.getVmObservations(
          sessionId,
          {
            dispatch_kind: dispatchKind === "all" ? undefined : dispatchKind,
            invocation_id:
              invocationFilter.trim() && !Number.isNaN(Number(invocationFilter.trim()))
                ? Number(invocationFilter.trim())
                : undefined,
            limit: 1000,
          },
          signal,
        );
        setObservations(res.observations);
        setInvocations(res.invocations ?? []);
        setArmedSites(res.armed_sites ?? []);
        setWasmDispatchEnabled(Boolean(res.wasm_dispatch_enabled));

        const firstHash = res.observations.find((o) => o.module_hash)?.module_hash;
        if (firstHash) {
          setMemModuleHash((prev) => prev || firstHash);
        }
      } catch (err) {
        if ((err as Error).name !== "AbortError") {
          setError(err instanceof Error ? err.message : String(err));
        }
      } finally {
        setLoading(false);
      }
    },
    [api, sessionId, dispatchKind, invocationFilter],
  );

  useEffect(() => {
    const ctrl = new AbortController();
    void loadVm(ctrl.signal);
    return () => ctrl.abort();
  }, [loadVm]);

  const filtered = useMemo(() => {
    const needle = search.trim().toLowerCase();
    return observations.filter((o) => {
      if (dispatchKind !== "all" && o.dispatch_kind !== dispatchKind && o.event_type !== dispatchKind) {
        return false;
      }
      if (invocationFilter.trim() && String(o.invocation_id) !== invocationFilter.trim()) {
        return false;
      }
      if (!needle) return true;
      const hay = `${o.event_type} ${o.dispatch_kind ?? ""} ${o.module_hash ?? ""} ${o.script_url ?? ""} ${o.invocation_id} ${o.trap ?? ""} ${(o.linked_request_ids ?? []).join(" ")}`.toLowerCase();
      return hay.includes(needle);
    });
  }, [observations, dispatchKind, invocationFilter, search]);

  const selected = useMemo(
    () => filtered.find((o) => o.sequence_number === selectedSeq) ?? null,
    [filtered, selectedSeq],
  );

  const handleAddArmedSite = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!api || !sessionId) return;
    const maxId = armedSites.reduce((m, s) => Math.max(m, s.site_id ?? 0), 0);
    const nextSite: ArmedSiteSpec = {
      site_id: maxId + 1,
      kind: siteKind,
      script_hash: siteHash.trim().toLowerCase(),
      bytecode_offset: Math.max(0, Math.trunc(Number(siteOffset) || 0)),
      label: siteLabel.trim() || undefined,
      sample_budget: Math.max(1, Math.trunc(Number(siteBudget) || 1000)),
    };
    const updatedList = [...armedSites, nextSite];
    setArmBusy(true);
    try {
      const res = await api.armVmSites(sessionId, { sites: updatedList, replace: true });
      setArmedSites(res.sites);
      setSiteHash("");
      onNotify?.(
        `Armed ${res.armed_count} dispatch site(s)${res.forwarded_to_browser ? " and forwarded over Control Pipe" : " (saved to derived/)"}.`,
        "ok",
      );
    } catch (err) {
      const msg =
        err instanceof FoxTraceApiError && err.status === 409
          ? `Session does not have wasm_dispatch enabled (409): ${err.message}`
          : err instanceof Error
            ? err.message
            : String(err);
      onNotify?.(msg, "danger");
    } finally {
      setArmBusy(false);
    }
  };

  const handleRemoveArmedSite = async (index: number) => {
    if (!api || !sessionId) return;
    const updatedList = armedSites.filter((_, i) => i !== index);
    setArmBusy(true);
    try {
      const res = await api.armVmSites(sessionId, { sites: updatedList, replace: true });
      setArmedSites(res.sites);
      onNotify?.(`Updated armed sites (${res.armed_count} remaining).`, "ok");
    } catch (err) {
      onNotify?.(err instanceof Error ? err.message : String(err), "danger");
    } finally {
      setArmBusy(false);
    }
  };

  const handleReadWasmMemory = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!api || !sessionId) return;
    setMemError(null);
    setMemBusy(true);
    try {
      const res = await api.readWasmMemory(sessionId, {
        tab_id: Math.max(0, Math.trunc(Number(memTabId) || 1)),
        module_hash: memModuleHash.trim().toLowerCase(),
        instance_id: Math.max(0, Math.trunc(Number(memInstanceId) || 0)),
        memory_index: Math.max(0, Math.trunc(Number(memIndex) || 0)),
        offset: Math.max(0, Math.trunc(Number(memOffset) || 0)),
        length: Math.max(
          1,
          Math.min(MAX_WASM_MEMORY_READ_BYTES, Math.trunc(Number(memLength) || 256)),
        ),
      });
      setMemResult(res);
    } catch (err) {
      const msg =
        err instanceof FoxTraceApiError && err.status === 409
          ? `Live Wasm memory read unavailable (409): ${err.message}`
          : err instanceof Error
            ? err.message
            : String(err);
      setMemError(msg);
      setMemResult(null);
    } finally {
      setMemBusy(false);
    }
  };

  const columns: VirtualColumn<VmObservation>[] = useMemo(
    () => [
      {
        key: "seq",
        header: "Seq",
        width: "64px",
        align: "right",
        render: (o) => <span className="mono">{o.sequence_number}</span>,
      },
      {
        key: "kind",
        header: "Dispatch",
        width: "132px",
        render: (o) => (
          <span
            className={`pill mono ${
              o.trap || o.dispatch_kind === "wasm_trap"
                ? "danger"
                : o.dispatch_kind === "br_table" || o.dispatch_kind === "call_indirect"
                  ? "accent"
                  : "info"
            }`}
          >
            {o.dispatch_kind || o.event_type}
          </span>
        ),
      },
      {
        key: "inv",
        header: "Invocation",
        width: "92px",
        render: (o) => <span className="mono">{o.invocation_id || "—"}</span>,
      },
      {
        key: "target",
        header: "Module / Script",
        width: "flex",
        render: (o) => (
          <span className="mono" title={o.script_url ?? o.module_hash ?? ""}>
            {o.script_url ?? (o.module_hash ? `wasm:${o.module_hash.slice(0, 16)}…` : "—")}
          </span>
        ),
      },
      {
        key: "site",
        header: "Func / Off",
        width: "110px",
        render: (o) => (
          <span className="mono">
            {o.func_index !== undefined && o.func_index !== null ? `fn#${o.func_index}` : "—"}
            {o.bytecode_offset !== undefined && o.bytecode_offset !== null
              ? `+0x${o.bytecode_offset.toString(16)}`
              : ""}
          </span>
        ),
      },
      {
        key: "arm",
        header: "Arm / Callee",
        width: "116px",
        render: (o) => (
          <span className="mono">
            {o.arm_selector !== undefined && o.arm_selector !== null
              ? `arm=${o.arm_selector}`
              : o.callee_func_index !== undefined && o.callee_func_index !== null
                ? `t${o.table_index ?? 0}[${o.slot_index ?? 0}]→#${o.callee_func_index}`
                : o.trap ?? "—"}
          </span>
        ),
      },
      {
        key: "reqs",
        header: "Traffic",
        width: "100px",
        render: (o) => {
          const ids = o.linked_request_ids?.length
            ? o.linked_request_ids
            : o.request_id
              ? [o.request_id]
              : [];
          if (ids.length === 0) return <span style={{ color: "var(--text-muted)" }}>—</span>;
          return (
            <div style={{ display: "flex", gap: 4 }}>
              {ids.slice(0, 2).map((reqId) => (
                <button
                  key={reqId}
                  type="button"
                  className="btn btn-sm mono"
                  style={{ padding: "1px 5px", fontSize: 10.5 }}
                  onClick={(e) => {
                    e.stopPropagation();
                    onJumpToRequest?.(reqId);
                  }}
                >
                  #{reqId}
                </button>
              ))}
            </div>
          );
        },
      },
    ],
    [onJumpToRequest],
  );

  if (!sessionId) {
    return (
      <div className="empty-state">
        Select a session to inspect SpiderMonkey Wasm & JS VM dispatch traces, armed sites, and linear memory.
      </div>
    );
  }

  return (
    <div className="view-container">
      <div className="view-toolbar">
        <span style={{ fontWeight: 600 }}>SpiderMonkey Wasm & JS VM Dispatch</span>
        <span className={`pill ${wasmDispatchEnabled ? "ok" : "neutral"}`}>
          {wasmDispatchEnabled ? "Wasm Dispatch: Enabled" : "Wasm Dispatch: Off (Opt-In)"}
        </span>
        <select
          className="select"
          value={dispatchKind}
          onChange={(e) => setDispatchKind(e.target.value)}
        >
          <option value="all">Dispatch: All</option>
          <option value="br_table">Wasm br_table</option>
          <option value="call_indirect">Wasm call_indirect</option>
          <option value="wasm_trap">Wasm Traps</option>
          <option value="js_dispatch">Armed JS Dispatch</option>
          <option value="invocation">Invocation Lineage</option>
        </select>
        <input
          className="input mono"
          placeholder="invocation_id"
          value={invocationFilter}
          onChange={(e) => setInvocationFilter(e.target.value)}
          style={{ width: 120 }}
        />
        <input
          className="input mono"
          placeholder="Search module hash, script URL, trap, req #..."
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          style={{ flex: "1 1 200px" }}
        />
        <button type="button" className="btn btn-sm" onClick={() => void loadVm()}>
          <IconRefresh size={12} />
          <span>Refresh</span>
        </button>
        <span className="mono" style={{ fontSize: 11.5, color: "var(--text-secondary)" }}>
          {filtered.length.toLocaleString()} obs · {invocations.length} inv
        </span>
      </div>

      {error && <div className="wb-banner danger">{error}</div>}

      <div className="split-h">
        <div className="pane" style={{ flex: "1 1 58%" }}>
          <VirtualTable
            rows={filtered}
            columns={columns}
            getRowKey={(o) => o.sequence_number}
            selectedKey={selectedSeq}
            onSelectRow={(o) => {
              setSelectedSeq(o.sequence_number);
              setInspectorTab("detail");
              if (o.module_hash) {
                setMemModuleHash(o.module_hash);
              }
            }}
            emptyMessage={
              loading
                ? "Loading VM dispatch observations..."
                : "No Wasm br_table / call_indirect or armed JS dispatch events in this session."
            }
          />
        </div>

        <div className="pane" style={{ flex: "1 1 42%" }}>
          <div className="subtabs">
            {(
              [
                ["detail", "Observation"],
                ["invocations", `Invocations (${invocations.length})`],
                ["arm_sites", `Armed Sites (${armedSites.length})`],
                ["wasm_memory", "Wasm Memory"],
              ] as const
            ).map(([id, label]) => (
              <button
                key={id}
                type="button"
                className={`subtab${inspectorTab === id ? " active" : ""}`}
                onClick={() => setInspectorTab(id)}
              >
                {label}
              </button>
            ))}
          </div>

          <div className="pane-scroll" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            {inspectorTab === "detail" &&
              (selected ? (
                <>
                  <div style={{ display: "flex", gap: 6, flexWrap: "wrap", alignItems: "center" }}>
                    <span className="pill accent mono">seq #{selected.sequence_number}</span>
                    <span className="pill info mono">invocation #{selected.invocation_id}</span>
                    {(selected.linked_request_ids ?? []).map((reqId) => (
                      <button
                        key={reqId}
                        type="button"
                        className="btn btn-primary btn-sm mono"
                        onClick={() => onJumpToRequest?.(reqId)}
                      >
                        Open Traffic req #{reqId} →
                      </button>
                    ))}
                    {selected.module_hash && (
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() => {
                          setMemModuleHash(selected.module_hash ?? "");
                          setMemTabId(String(selected.tab_id || 1));
                          setInspectorTab("wasm_memory");
                        }}
                      >
                        Inspect Linear Memory →
                      </button>
                    )}
                  </div>
                  <pre className="code-block">{JSON.stringify(selected, null, 2)}</pre>
                </>
              ) : (
                <div className="empty-state">
                  Select a VM observation row, or switch tabs to inspect Invocations, Arm JS/Wasm
                  Dispatch Sites, or Read Live Wasm Linear Memory.
                </div>
              ))}

            {inspectorTab === "invocations" && (
              <>
                {invocations.length === 0 ? (
                  <div className="empty-state">No JS/Wasm invocation lineages correlated yet.</div>
                ) : (
                  invocations.map((inv) => (
                    <div key={inv.invocation_id} className="card">
                      <div
                        style={{
                          display: "flex",
                          justifyContent: "space-between",
                          alignItems: "center",
                          marginBottom: 6,
                        }}
                      >
                        <strong className="mono">Invocation #{inv.invocation_id}</strong>
                        <div style={{ display: "flex", gap: 4 }}>
                          <span className="pill mono">tab {inv.tab_id}</span>
                          <span className="pill mono">{inv.observation_count} obs</span>
                          {inv.trapped && <span className="pill danger">TRAPPED</span>}
                        </div>
                      </div>
                      {inv.script_urls.length > 0 && (
                        <div className="mono" style={{ fontSize: 11, color: "var(--text-secondary)", marginBottom: 6 }}>
                          Scripts: {inv.script_urls.join(", ")}
                        </div>
                      )}
                      {inv.module_hashes.length > 0 && (
                        <div className="mono" style={{ fontSize: 11, color: "var(--text-muted)", marginBottom: 6 }}>
                          Wasm: {inv.module_hashes.map((h) => `${h.slice(0, 14)}…`).join(", ")}
                        </div>
                      )}
                      <div style={{ display: "flex", gap: 6, flexWrap: "wrap", alignItems: "center" }}>
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => setInvocationFilter(String(inv.invocation_id))}
                        >
                          Filter Table
                        </button>
                        {inv.request_ids.map((reqId) => (
                          <button
                            key={reqId}
                            type="button"
                            className="btn btn-primary btn-sm mono"
                            onClick={() => onJumpToRequest?.(reqId)}
                          >
                            Traffic req #{reqId} →
                          </button>
                        ))}
                        {inv.request_ids.length === 0 && (
                          <span style={{ fontSize: 11, color: "var(--text-muted)" }}>
                            No HTTP requests linked
                          </span>
                        )}
                      </div>
                    </div>
                  ))
                )}
              </>
            )}

            {inspectorTab === "arm_sites" && (
              <>
                {!wasmDispatchEnabled && (
                  <div className="wb-banner warn">
                    Session was launched with <code>wasm_dispatch: false</code>. Backend enforces
                    fail-closed <code>409 Conflict</code> on arm-sites until a session opts in.
                  </div>
                )}

                <form className="card" onSubmit={handleAddArmedSite} style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                  <div className="card-title">Arm JS / Wasm Dispatch Site</div>
                  <div className="form-grid">
                    <div className="form-field">
                      <label className="form-label">Kind</label>
                      <select
                        className="select mono"
                        value={siteKind}
                        onChange={(e) => setSiteKind(e.target.value as ArmedSiteKind)}
                      >
                        <option value="js_dispatch">js_dispatch</option>
                        <option value="wasm_br_table">wasm_br_table</option>
                        <option value="wasm_call_indirect">wasm_call_indirect</option>
                      </select>
                    </div>
                    <div className="form-field">
                      <label className="form-label">Bytecode Offset</label>
                      <input
                        className="input mono"
                        type="number"
                        min={0}
                        value={siteOffset}
                        onChange={(e) => setSiteOffset(e.target.value)}
                      />
                    </div>
                    <div className="form-field full">
                      <label className="form-label">Script / Wasm SHA-256 (64-char hex)</label>
                      <input
                        className="input mono"
                        value={siteHash}
                        onChange={(e) => setSiteHash(e.target.value)}
                        placeholder="64 lowercase hex characters..."
                      />
                    </div>
                    <div className="form-field">
                      <label className="form-label">Label</label>
                      <input
                        className="input mono"
                        value={siteLabel}
                        onChange={(e) => setSiteLabel(e.target.value)}
                      />
                    </div>
                    <div className="form-field">
                      <label className="form-label">Sample Budget</label>
                      <input
                        className="input mono"
                        type="number"
                        min={1}
                        max={1000000}
                        value={siteBudget}
                        onChange={(e) => setSiteBudget(e.target.value)}
                      />
                    </div>
                  </div>
                  <button
                    type="submit"
                    className="btn btn-primary btn-sm"
                    disabled={armBusy || !wasmDispatchEnabled}
                  >
                    {armBusy ? "Arming..." : "+ Arm Site & Forward to Browser"}
                  </button>
                </form>

                <table className="kv-table">
                  <thead>
                    <tr>
                      <th>ID</th>
                      <th>Kind</th>
                      <th>Hash + Offset</th>
                      <th>Budget</th>
                      <th />
                    </tr>
                  </thead>
                  <tbody>
                    {armedSites.map((s, idx) => (
                      <tr key={`${s.script_hash}-${s.bytecode_offset}-${idx}`}>
                        <td className="mono">{s.site_id ?? idx + 1}</td>
                        <td>
                          <span className="pill mono">{s.kind}</span>
                        </td>
                        <td className="mono" title={s.script_hash}>
                          {s.script_hash.slice(0, 12)}…+{s.bytecode_offset}
                          {s.label ? ` (${s.label})` : ""}
                        </td>
                        <td className="mono">{s.sample_budget ?? "—"}</td>
                        <td>
                          <button
                            type="button"
                            className="btn btn-danger btn-sm"
                            disabled={armBusy || !wasmDispatchEnabled}
                            onClick={() => void handleRemoveArmedSite(idx)}
                          >
                            Remove
                          </button>
                        </td>
                      </tr>
                    ))}
                    {armedSites.length === 0 && (
                      <tr>
                        <td colSpan={5} style={{ color: "var(--text-muted)" }}>
                          No dispatch sites armed yet.
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </>
            )}

            {inspectorTab === "wasm_memory" && (
              <>
                {!wasmDispatchEnabled && (
                  <div className="wb-banner warn">
                    Live Wasm linear memory reads require an active session launched with{" "}
                    <code>wasm_dispatch: true</code> (hard cap: 1 MiB per read).
                  </div>
                )}

                <form className="card" onSubmit={handleReadWasmMemory} style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                  <div className="card-title">Bounded Wasm Linear Memory Inspector (≤ 1 MiB)</div>
                  <div className="form-grid">
                    <div className="form-field full">
                      <label className="form-label">Wasm Module SHA-256</label>
                      <input
                        className="input mono"
                        value={memModuleHash}
                        onChange={(e) => setMemModuleHash(e.target.value)}
                        placeholder="64-char hex SHA-256 of Wasm module..."
                      />
                    </div>
                    <div className="form-field">
                      <label className="form-label">Tab ID / Instance ID</label>
                      <div style={{ display: "flex", gap: 6 }}>
                        <input
                          className="input mono"
                          type="number"
                          min={0}
                          value={memTabId}
                          onChange={(e) => setMemTabId(e.target.value)}
                          style={{ width: "50%" }}
                          title="tab_id"
                        />
                        <input
                          className="input mono"
                          type="number"
                          min={0}
                          value={memInstanceId}
                          onChange={(e) => setMemInstanceId(e.target.value)}
                          style={{ width: "50%" }}
                          title="instance_id"
                        />
                      </div>
                    </div>
                    <div className="form-field">
                      <label className="form-label">Memory Index</label>
                      <input
                        className="input mono"
                        type="number"
                        min={0}
                        value={memIndex}
                        onChange={(e) => setMemIndex(e.target.value)}
                      />
                    </div>
                    <div className="form-field">
                      <label className="form-label">Byte Offset</label>
                      <input
                        className="input mono"
                        type="number"
                        min={0}
                        value={memOffset}
                        onChange={(e) => setMemOffset(e.target.value)}
                      />
                    </div>
                    <div className="form-field">
                      <label className="form-label">Length (1..1,048,576 bytes)</label>
                      <input
                        className="input mono"
                        type="number"
                        min={1}
                        max={MAX_WASM_MEMORY_READ_BYTES}
                        value={memLength}
                        onChange={(e) => setMemLength(e.target.value)}
                      />
                    </div>
                  </div>
                  <button
                    type="submit"
                    className="btn btn-primary btn-sm"
                    disabled={memBusy || !wasmDispatchEnabled}
                  >
                    {memBusy ? "Reading Linear Memory..." : "Read Wasm Memory Slice"}
                  </button>
                </form>

                {memError && <div className="wb-banner danger">{memError}</div>}

                {memResult && (
                  <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                    <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                      <span className="pill ok mono">
                        offset 0x{memResult.offset.toString(16)} · {formatBytes(memResult.byte_length)}
                      </span>
                      <span className="pill mono">
                        total memory: {formatBytes(memResult.total_memory_bytes)}
                      </span>
                      <span className="pill mono">mem #{memResult.memory_index}</span>
                    </div>
                    <HexViewer hexString={memResult.data_hex} />
                  </div>
                )}
              </>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
