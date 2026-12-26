import { describe, expect, it } from "vitest";
import { classifyCompletenessBadge, evaluateCompletenessVerdict } from "../lib/completeness";
import type { CompletenessReport } from "../types/api";

function makeBaseReport(overrides: Partial<CompletenessReport> = {}): CompletenessReport {
  return {
    session_id: "s_test_1",
    verdict: "complete",
    active: false,
    metadata_only: false,
    clean_shutdown: true,
    broker_stop_present: true,
    total_events: 1200,
    total_dropped: 0,
    gap_count: 0,
    missing_sequence_total: 0,
    refusal_count: 0,
    artifact_failure_count: 0,
    truncated_event_count: 0,
    stream_end_count: 2,
    observed_stream_count: 2,
    per_stream: [
      {
        process_id: 1001,
        stream_id: 1,
        observed_events: 600,
        first_seq: 1,
        last_seq: 600,
        dropped_count: 0,
        refused_count: 0,
        stream_ended: true,
      },
      {
        process_id: 1002,
        stream_id: 1,
        observed_events: 600,
        first_seq: 1,
        last_seq: 600,
        dropped_count: 0,
        refused_count: 0,
        stream_ended: true,
      },
    ],
    warnings: [],
    ...overrides,
  };
}

describe("completeness accounting", () => {
  it("evaluates clean zero-drop session as complete", () => {
    const report = makeBaseReport();
    expect(evaluateCompletenessVerdict(report)).toBe("complete");
    const badge = classifyCompletenessBadge(report);
    expect(badge.tone).toBe("ok");
    expect(badge.label).toBe("Complete");
    expect(badge.hasDrops).toBe(false);
  });

  it("prioritizes drops_detected over active, metadata_only, and clean shutdown", () => {
    expect(
      evaluateCompletenessVerdict(makeBaseReport({ total_dropped: 1, metadata_only: true })),
    ).toBe("drops_detected");
    expect(
      evaluateCompletenessVerdict(makeBaseReport({ gap_count: 1, active: true, broker_stop_present: false })),
    ).toBe("drops_detected");
    expect(evaluateCompletenessVerdict(makeBaseReport({ refusal_count: 2 }))).toBe("drops_detected");
    expect(evaluateCompletenessVerdict(makeBaseReport({ artifact_failure_count: 1 }))).toBe("drops_detected");
    expect(
      evaluateCompletenessVerdict(
        makeBaseReport({
          stream_end_count: 1,
          observed_stream_count: 2,
          broker_stop_present: true,
        }),
      ),
    ).toBe("drops_detected");

    const badge = classifyCompletenessBadge(makeBaseReport({ total_dropped: 5, gap_count: 2 }));
    expect(badge.tone).toBe("danger");
    expect(badge.label).toBe("Drops Detected");
    expect(badge.detail).toContain("5 dropped");
    expect(badge.detail).toContain("2 seq gaps");
  });

  it("evaluates inactive session without clean broker_stop.json as incomplete_shutdown", () => {
    const report = makeBaseReport({ broker_stop_present: false, clean_shutdown: false });
    expect(evaluateCompletenessVerdict(report)).toBe("incomplete_shutdown");
    const badge = classifyCompletenessBadge(report);
    expect(badge.tone).toBe("danger");
    expect(badge.label).toBe("Incomplete Shutdown");
  });

  it("evaluates running zero-drop session as in_progress", () => {
    const report = makeBaseReport({ active: true, broker_stop_present: false, clean_shutdown: false });
    expect(evaluateCompletenessVerdict(report)).toBe("in_progress");
    const badge = classifyCompletenessBadge(report);
    expect(badge.tone).toBe("info");
    expect(badge.shortLabel).toContain("Live");
  });

  it("evaluates clean zero-drop metadata_only session as metadata_only", () => {
    const report = makeBaseReport({ metadata_only: true });
    expect(evaluateCompletenessVerdict(report)).toBe("metadata_only");
    const badge = classifyCompletenessBadge(report);
    expect(badge.tone).toBe("warn");
    expect(badge.label).toBe("Metadata Only");
  });

  it("handles null report cleanly", () => {
    expect(classifyCompletenessBadge(null).verdict).toBe("unknown");
    expect(classifyCompletenessBadge(null, "complete").label).toBe("Complete");
  });
});
