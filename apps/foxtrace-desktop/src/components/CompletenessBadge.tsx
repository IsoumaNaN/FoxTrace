import { useEffect, useRef, useState } from "react";
import { classifyCompletenessBadge } from "../lib/completeness";
import type { CompletenessReport, CompletenessVerdict } from "../types/api";

interface CompletenessBadgeProps {
  report: CompletenessReport | null;
  fallbackVerdict?: CompletenessVerdict | null;
}

export function CompletenessBadge({ report, fallbackVerdict }: CompletenessBadgeProps) {
  const [open, setOpen] = useState(false);
  const wrapRef = useRef<HTMLDivElement | null>(null);
  const badge = classifyCompletenessBadge(report, fallbackVerdict);

  useEffect(() => {
    if (!open) return;

    const handlePointerDown = (event: MouseEvent) => {
      if (wrapRef.current && !wrapRef.current.contains(event.target as Node)) {
        setOpen(false);
      }
    };
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        setOpen(false);
      }
    };

    document.addEventListener("mousedown", handlePointerDown);
    window.addEventListener("keydown", handleKeyDown);
    return () => {
      document.removeEventListener("mousedown", handlePointerDown);
      window.removeEventListener("keydown", handleKeyDown);
    };
  }, [open]);

  return (
    <div className="popover-wrap" ref={wrapRef}>
      <button
        type="button"
        className={`pill ${badge.tone}`}
        onClick={() => setOpen((v) => !v)}
        title={badge.detail}
        aria-expanded={open}
        aria-haspopup="dialog"
      >
        <span className="dot" />
        <span>{badge.shortLabel}</span>
      </button>

      {open && (
        <div className="popover-panel" role="dialog" aria-label="Capture Completeness Accounting">
          <div
            style={{
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              marginBottom: 8,
            }}
          >
            <strong>Capture Completeness</strong>
            <button type="button" className="btn btn-sm" onClick={() => setOpen(false)}>
              Close
            </button>
          </div>
          <div style={{ marginBottom: 8 }}>
            <span className={`pill ${badge.tone}`}>
              <span className="dot" />
              {badge.label}
            </span>
          </div>
          <div style={{ fontSize: 12, color: "var(--text-secondary)", marginBottom: 10 }}>
            {badge.detail}
          </div>

          {report ? (
            <>
              <table className="kv-table" style={{ marginBottom: 10 }}>
                <tbody>
                  <tr>
                    <td className="kv-key">Total Events</td>
                    <td className="mono">{report.total_events.toLocaleString()}</td>
                  </tr>
                  <tr>
                    <td className="kv-key">Reported Drops</td>
                    <td className="mono">{report.total_dropped}</td>
                  </tr>
                  <tr>
                    <td className="kv-key">Sequence Gaps / Missing</td>
                    <td className="mono">
                      {report.gap_count} / {report.missing_sequence_total}
                    </td>
                  </tr>
                  <tr>
                    <td className="kv-key">Broker Refusals</td>
                    <td className="mono">{report.refusal_count}</td>
                  </tr>
                  <tr>
                    <td className="kv-key">Artifact Failures</td>
                    <td className="mono">{report.artifact_failure_count}</td>
                  </tr>
                  <tr>
                    <td className="kv-key">Payload Truncated</td>
                    <td className="mono">{report.truncated_event_count}</td>
                  </tr>
                  <tr>
                    <td className="kv-key">Streams Ended / Observed</td>
                    <td className="mono">
                      {report.stream_end_count} / {report.observed_stream_count}
                    </td>
                  </tr>
                  <tr>
                    <td className="kv-key">broker_stop.json</td>
                    <td className="mono">
                      {report.broker_stop_present
                        ? report.clean_shutdown
                          ? "present (clean)"
                          : "present (unclean)"
                        : "pending / absent"}
                    </td>
                  </tr>
                </tbody>
              </table>

              {report.warnings.length > 0 && (
                <div style={{ marginBottom: 10 }}>
                  <div className="form-label" style={{ marginBottom: 4 }}>
                    Warnings
                  </div>
                  {report.warnings.map((w, idx) => (
                    <div
                      key={idx}
                      style={{
                        fontSize: 11.5,
                        color: "var(--warn)",
                        padding: "3px 6px",
                        background: "var(--warn-soft)",
                        borderRadius: 2,
                        marginBottom: 4,
                      }}
                    >
                      {w}
                    </div>
                  ))}
                </div>
              )}

              {report.per_stream.length > 0 && (
                <div>
                  <div className="form-label" style={{ marginBottom: 4 }}>
                    Per-Stream Ledgers ({report.per_stream.length})
                  </div>
                  <table className="kv-table">
                    <thead>
                      <tr>
                        <th>PID:Stream</th>
                        <th>Seq Range</th>
                        <th>Drops</th>
                        <th>Ended</th>
                      </tr>
                    </thead>
                    <tbody>
                      {report.per_stream.map((s) => (
                        <tr key={`${s.process_id}:${s.stream_id}`}>
                          <td className="mono">
                            {s.process_id}:{s.stream_id}
                          </td>
                          <td className="mono">
                            {s.first_seq}..{s.last_seq}
                          </td>
                          <td className="mono">{s.dropped_count}</td>
                          <td className="mono">{s.stream_ended ? "yes" : "no"}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </>
          ) : (
            <div style={{ fontSize: 12, color: "var(--text-secondary)" }}>
              No completeness ledger loaded for this session yet.
            </div>
          )}
        </div>
      )}
    </div>
  );
}
