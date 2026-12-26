import { useEffect, useMemo, useState } from "react";
import type { FoxTraceApiClient } from "../lib/apiClient";
import { filterFingerprintFamilies, formatBytes } from "../lib/filters";
import { FINGERPRINT_FAMILIES } from "../lib/presets";
import type { CanvasArtifactItem, FingerprintsResponse } from "../types/api";

interface FingerprintingViewProps {
  api: FoxTraceApiClient | null;
  sessionId: string | null;
}

function CanvasThumb({
  api,
  sessionId,
  item,
}: {
  api: FoxTraceApiClient;
  sessionId: string;
  item: CanvasArtifactItem;
}) {
  const [objectUrl, setObjectUrl] = useState<string | null>(null);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    const ctrl = new AbortController();
    let createdUrl: string | null = null;
    setFailed(false);

    api
      .fetchBlob(sessionId, item.sha256, ctrl.signal)
      .then((blob) => {
        if (ctrl.signal.aborted) {
          return;
        }
        createdUrl = URL.createObjectURL(blob);
        setObjectUrl(createdUrl);
      })
      .catch((err) => {
        if ((err as Error).name !== "AbortError") {
          setFailed(true);
        }
      });

    return () => {
      ctrl.abort();
      if (createdUrl) {
        URL.revokeObjectURL(createdUrl);
      }
    };
  }, [api, sessionId, item.sha256]);

  return (
    <div className="card">
      {objectUrl ? (
        <img
          src={objectUrl}
          alt={`Canvas artifact ${item.artifact_id}`}
          className="canvas-thumb"
        />
      ) : (
        <div
          className="canvas-thumb"
          style={{
            height: 110,
            display: "flex",
            alignItems: "center",
            justifyContent: "center",
            color: "var(--text-muted)",
            fontSize: 11,
          }}
        >
          {failed ? "Preview unavailable" : "Loading PNG..."}
        </div>
      )}
      <div className="mono" style={{ fontSize: 11, marginTop: 6, color: "var(--text-secondary)" }}>
        artifact #{item.artifact_id} · ev #{item.creator_event_id}
      </div>
      <div className="mono" style={{ fontSize: 10.5, color: "var(--text-muted)" }}>
        {item.sha256.slice(0, 20)}… · {formatBytes(item.byte_length)}
      </div>
    </div>
  );
}

export function FingerprintingView({ api, sessionId }: FingerprintingViewProps) {
  const [data, setData] = useState<FingerprintsResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [selectedFamily, setSelectedFamily] = useState<string>("all");
  const [search, setSearch] = useState("");

  useEffect(() => {
    if (!api || !sessionId) {
      setData(null);
      return;
    }
    const ctrl = new AbortController();
    setLoading(true);
    setError(null);
    api
      .getFingerprints(sessionId, undefined, ctrl.signal)
      .then((res) => setData(res))
      .catch((err) => {
        if ((err as Error).name !== "AbortError") {
          setError(err instanceof Error ? err.message : String(err));
        }
      })
      .finally(() => setLoading(false));
    return () => ctrl.abort();
  }, [api, sessionId]);

  const familyStatsMap = useMemo(() => {
    const map = new Map<string, { hits: number; sites: number }>();
    for (const f of data?.families ?? []) {
      map.set(f.family, { hits: f.hit_count, sites: f.unique_sites });
    }
    return map;
  }, [data]);

  const filteredFamilies = useMemo(
    () => filterFingerprintFamilies(data?.families ?? [], selectedFamily, search),
    [data, selectedFamily, search],
  );

  if (!sessionId) {
    return <div className="empty-state">Select a session to inspect 8-family fingerprinting telemetry.</div>;
  }

  return (
    <div className="view-container">
      <div className="view-toolbar">
        <span style={{ fontWeight: 600 }}>8-Family Fingerprinting Telemetry</span>
        <span className="pill info mono">
          {data ? `${data.total_hits.toLocaleString()} total hits` : "—"}
        </span>
        <input
          className="input mono"
          placeholder="Filter API operation, site_id, or script URL..."
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          style={{ width: 290 }}
        />
        {selectedFamily !== "all" && (
          <button type="button" className="btn btn-sm" onClick={() => setSelectedFamily("all")}>
            Clear Family Filter ({selectedFamily})
          </button>
        )}
      </div>

      {error && <div className="wb-banner danger">{error}</div>}

      <div className="pane-scroll" style={{ display: "flex", flexDirection: "column", gap: 14 }}>
        <div className="card-grid">
          {FINGERPRINT_FAMILIES.map((fam) => {
            const stats = familyStatsMap.get(fam.id) ?? { hits: 0, sites: 0 };
            const isSelected = selectedFamily === fam.id;
            return (
              <div
                key={fam.id}
                className={`card clickable${isSelected ? " selected" : ""}`}
                onClick={() => setSelectedFamily(isSelected ? "all" : fam.id)}
              >
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                  <span className="card-title" style={{ color: fam.color }}>
                    {fam.label}
                  </span>
                  <span className="pill mono">{stats.sites} sites</span>
                </div>
                <div className="metric-big mono">{stats.hits.toLocaleString()}</div>
              </div>
            );
          })}
        </div>

        <div className="split-h" style={{ minHeight: 280, border: "1px solid var(--border-subtle)", borderRadius: 2 }}>
          <div className="pane" style={{ flex: "1 1 65%" }}>
            <div className="pane-header">
              <span>Call-Site Frequency & API Operations</span>
              <span className="mono" style={{ color: "var(--text-muted)" }}>
                {loading ? "Loading..." : `${filteredFamilies.length} families shown`}
              </span>
            </div>
            <div className="pane-scroll" style={{ padding: 0 }}>
              <table className="kv-table">
                <thead>
                  <tr>
                    <th>Family</th>
                    <th>Operation</th>
                    <th>Site ID</th>
                    <th>Hits</th>
                    <th>Attributed Scripts</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredFamilies.flatMap((f) =>
                    f.operations.map((op) => (
                      <tr key={`${f.family}-${op.site_id}-${op.operation}`}>
                        <td>
                          <span className="pill">{f.family}</span>
                        </td>
                        <td className="mono">{op.operation}</td>
                        <td className="mono">{op.site_id}</td>
                        <td className="mono">{op.count.toLocaleString()}</td>
                        <td className="mono kv-val">
                          {op.scripts.length > 0 ? op.scripts.join(", ") : "(inline / unknown)"}
                        </td>
                      </tr>
                    )),
                  )}
                  {filteredFamilies.length === 0 && (
                    <tr>
                      <td colSpan={5} style={{ color: "var(--text-muted)", padding: 16 }}>
                        No fingerprinting API calls recorded for the active filter.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>

          <div className="pane" style={{ flex: "1 1 35%" }}>
            <div className="pane-header">
              <span>Script Attribution ({data?.scripts.length ?? 0})</span>
            </div>
            <div className="pane-scroll" style={{ padding: 0 }}>
              <table className="kv-table">
                <thead>
                  <tr>
                    <th>Script URL</th>
                    <th>Hits</th>
                    <th>Families</th>
                  </tr>
                </thead>
                <tbody>
                  {(data?.scripts ?? []).map((s) => (
                    <tr key={s.script_url}>
                      <td className="mono kv-val">{s.script_url}</td>
                      <td className="mono">{s.hit_count}</td>
                      <td>
                        <div style={{ display: "flex", gap: 4, flexWrap: "wrap" }}>
                          {s.families.map((fam) => (
                            <span key={fam} className="pill">
                              {fam}
                            </span>
                          ))}
                        </div>
                      </td>
                    </tr>
                  ))}
                  {(data?.scripts.length ?? 0) === 0 && (
                    <tr>
                      <td colSpan={3} style={{ color: "var(--text-muted)", padding: 16 }}>
                        No script attribution recorded yet.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>

        <div className="card">
          <div className="card-title" style={{ marginBottom: 8 }}>
            Canvas <code>toDataURL</code> PNG Gallery ({data?.canvas_artifacts.length ?? 0})
          </div>
          {!api || (data?.canvas_artifacts.length ?? 0) === 0 ? (
            <div style={{ color: "var(--text-muted)", fontSize: 12 }}>
              No Canvas PNG artifacts captured. Enable "Capture Canvas toDataURL PNGs" when starting a session.
            </div>
          ) : (
            <div className="card-grid">
              {data!.canvas_artifacts.map((art) => (
                <CanvasThumb key={art.sha256} api={api} sessionId={sessionId} item={art} />
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
