import { useCallback, useEffect, useMemo, useState } from "react";
import { HexViewer } from "../components/HexViewer";
import { VirtualTable, type VirtualColumn } from "../components/VirtualTable";
import type { FoxTraceApiClient } from "../lib/apiClient";
import { filterEvidenceEvents, formatBytes } from "../lib/filters";
import { saveExportFile } from "../lib/tauriBridge";
import type { RawEvidenceEvent } from "../types/api";

interface EvidenceViewProps {
  api: FoxTraceApiClient | null;
  sessionId: string | null;
  focusSeq?: number | null;
  onNotify?: (message: string, tone?: "ok" | "warn" | "danger") => void;
}

const PAGE_SIZE = 500;

export function EvidenceView({ api, sessionId, focusSeq, onNotify }: EvidenceViewProps) {
  const [events, setEvents] = useState<RawEvidenceEvent[]>([]);
  const [total, setTotal] = useState(0);
  const [offset, setOffset] = useState(0);
  const [category, setCategory] = useState("all");
  const [eventType, setEventType] = useState("all");
  const [search, setSearch] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [selectedKey, setSelectedKey] = useState<string | null>(null);

  const loadPage = useCallback(
    async (signal?: AbortSignal) => {
      if (!api || !sessionId) {
        setEvents([]);
        setTotal(0);
        return;
      }
      setLoading(true);
      setError(null);
      try {
        const res = await api.getEvidence(
          sessionId,
          {
            category: category === "all" ? undefined : category,
            event_type: eventType === "all" ? undefined : eventType,
            offset,
            limit: PAGE_SIZE,
          },
          signal,
        );
        setEvents(res.events);
        setTotal(res.total);
      } catch (err) {
        if ((err as Error).name !== "AbortError") {
          setError(err instanceof Error ? err.message : String(err));
        }
      } finally {
        setLoading(false);
      }
    },
    [api, sessionId, category, eventType, offset],
  );

  useEffect(() => {
    const ctrl = new AbortController();
    void loadPage(ctrl.signal);
    return () => ctrl.abort();
  }, [loadPage]);

  useEffect(() => {
    if (focusSeq !== undefined && focusSeq !== null) {
      setSearch(String(focusSeq));
    }
  }, [focusSeq]);

  const filtered = useMemo(
    () => filterEvidenceEvents(events, category, eventType, search),
    [events, category, eventType, search],
  );

  const rowKey = (ev: RawEvidenceEvent, idx: number) =>
    `${ev.process_id}:${ev.stream_id}:${ev.sequence_number}:${idx}`;

  const selectedEvent = useMemo(() => {
    if (!selectedKey) return null;
    for (let i = 0; i < filtered.length; i++) {
      const ev = filtered[i]!;
      if (rowKey(ev, i) === selectedKey) return ev;
    }
    return null;
  }, [filtered, selectedKey]);

  const handleExportEvidence = async () => {
    if (!sessionId) return;
    const payload = JSON.stringify(
      {
        schema: "foxtrace.evidence_export.v1",
        session_id: sessionId,
        exported_count: filtered.length,
        total_events: total,
        events: filtered,
      },
      null,
      2,
    );
    try {
      const res = await saveExportFile({
        title: "Export Evidence Ledger (JSON)",
        defaultFileName: `${sessionId}_evidence_page_${offset}.json`,
        filterName: "FoxTrace Evidence JSON",
        extensions: ["json", "jsonl"],
        content: payload,
      });
      if (res.saved) {
        onNotify?.(
          `Exported ${filtered.length} evidence records (${formatBytes(res.bytes_written)})`,
          "ok",
        );
      }
    } catch (err) {
      onNotify?.(
        `Evidence export failed: ${err instanceof Error ? err.message : String(err)}`,
        "danger",
      );
    }
  };

  const columns: VirtualColumn<RawEvidenceEvent>[] = useMemo(
    () => [
      {
        key: "seq",
        header: "Seq",
        width: "68px",
        align: "right",
        render: (e) => <span className="mono">{e.sequence_number}</span>,
      },
      {
        key: "pid",
        header: "PID:Str",
        width: "82px",
        render: (e) => (
          <span className="mono" style={{ color: "var(--text-secondary)" }}>
            {e.process_id}:{e.stream_id}
          </span>
        ),
      },
      {
        key: "cat",
        header: "Category",
        width: "96px",
        render: (e) => <span className="pill">{e.category}</span>,
      },
      {
        key: "type",
        header: "Event Type",
        width: "168px",
        render: (e) => <span className="mono">{e.event_type}</span>,
      },
      {
        key: "tab",
        header: "Tab",
        width: "54px",
        align: "right",
        render: (e) => <span className="mono">{e.tab_id}</span>,
      },
      {
        key: "req",
        header: "Req",
        width: "64px",
        align: "right",
        render: (e) => <span className="mono">{e.request_id || "—"}</span>,
      },
      {
        key: "art",
        header: "Art",
        width: "64px",
        align: "right",
        render: (e) => <span className="mono">{e.artifact_id || "—"}</span>,
      },
      {
        key: "payload",
        header: "Inline Payload Preview",
        width: "flex",
        render: (e) => (
          <span className="mono" style={{ color: "var(--text-secondary)" }}>
            {e.payload_utf8 || (e.payload_hex ? `hex:${e.payload_hex.slice(0, 32)}` : "—")}
          </span>
        ),
      },
    ],
    [],
  );

  if (!sessionId) {
    return <div className="empty-state">Select a session to browse the immutable raw evidence ledger.</div>;
  }

  const pageNum = Math.floor(offset / PAGE_SIZE) + 1;
  const pageCount = Math.max(1, Math.ceil(total / PAGE_SIZE));

  return (
    <div className="view-container">
      <div className="view-toolbar">
        <select
          className="select"
          value={category}
          onChange={(e) => {
            setOffset(0);
            setCategory(e.target.value);
          }}
        >
          <option value="all">Category: All</option>
          <option value="network">network</option>
          <option value="canvas">canvas</option>
          <option value="web_gl">web_gl</option>
          <option value="web_audio">web_audio</option>
          <option value="navigator">navigator</option>
          <option value="permissions">permissions</option>
          <option value="storage">storage</option>
          <option value="web_rtc">web_rtc</option>
          <option value="wasm">wasm</option>
          <option value="vm">vm</option>
          <option value="artifact">artifact</option>
          <option value="runtime">runtime</option>
        </select>

        <input
          className="input mono"
          placeholder="Event type (optional)..."
          value={eventType === "all" ? "" : eventType}
          onChange={(e) => {
            setOffset(0);
            setEventType(e.target.value.trim() || "all");
          }}
          style={{ width: 170 }}
        />

        <input
          className="input mono"
          placeholder="Search seq, request_id, payload..."
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          style={{ flex: "1 1 200px" }}
        />

        <div style={{ marginLeft: "auto", display: "flex", gap: 6, alignItems: "center" }}>
          <button
            type="button"
            className="btn btn-sm"
            disabled={offset === 0 || loading}
            onClick={() => setOffset((o) => Math.max(0, o - PAGE_SIZE))}
          >
            ← Prev
          </button>
          <span className="mono" style={{ fontSize: 11.5 }}>
            Page {pageNum}/{pageCount} ({total.toLocaleString()} total)
          </span>
          <button
            type="button"
            className="btn btn-sm"
            disabled={offset + PAGE_SIZE >= total || loading}
            onClick={() => setOffset((o) => o + PAGE_SIZE)}
          >
            Next →
          </button>
          <button type="button" className="btn btn-sm" onClick={() => void handleExportEvidence()}>
            Export Evidence
          </button>
        </div>
      </div>

      {error && <div className="wb-banner danger">{error}</div>}

      <div className="split-h">
        <div className="pane" style={{ flex: selectedEvent ? "1 1 60%" : "1 1 100%" }}>
          <VirtualTable
            rows={filtered}
            columns={columns}
            getRowKey={rowKey}
            selectedKey={selectedKey}
            onSelectRow={(ev, idx) => setSelectedKey(rowKey(ev, idx))}
            emptyMessage={loading ? "Loading raw evidence page..." : "No evidence records found."}
          />
        </div>

        {selectedEvent && (
          <div className="pane" style={{ flex: "1 1 40%" }}>
            <div className="pane-header">
              <span className="mono">
                Event #{selectedEvent.sequence_number} ({selectedEvent.event_type})
              </span>
              <button type="button" className="btn btn-sm" onClick={() => setSelectedKey(null)}>
                ✕
              </button>
            </div>
            <div className="pane-scroll" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
              <pre className="code-block">{JSON.stringify(selectedEvent, null, 2)}</pre>
              {selectedEvent.payload_hex && (
                <div>
                  <div className="form-label" style={{ marginBottom: 4 }}>
                    Raw Inline Payload Hex
                  </div>
                  <HexViewer hexString={selectedEvent.payload_hex} />
                </div>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
