import type { CompletenessReport, CompletenessVerdict } from "../types/api";

export type CompletenessBadgeTone = "ok" | "danger" | "warn" | "info" | "neutral";

export interface CompletenessBadgeModel {
  verdict: CompletenessVerdict | "unknown";
  label: string;
  shortLabel: string;
  tone: CompletenessBadgeTone;
  detail: string;
  hasDrops: boolean;
}

/**
 * Evaluates a completeness verdict client-side using the exact precedence rules
 * in `protocol/capture-completeness-v1.md` Section 3.
 */
export function evaluateCompletenessVerdict(
  report: Omit<CompletenessReport, "verdict">,
): CompletenessVerdict {
  const hasUnendedAfterStop =
    report.broker_stop_present &&
    (report.observed_stream_count > report.stream_end_count ||
      report.per_stream.some((s) => !s.stream_ended));

  if (
    report.total_dropped > 0 ||
    report.gap_count > 0 ||
    report.missing_sequence_total > 0 ||
    report.refusal_count > 0 ||
    report.artifact_failure_count > 0 ||
    hasUnendedAfterStop
  ) {
    return "drops_detected";
  }

  if (!report.active && (!report.broker_stop_present || !report.clean_shutdown)) {
    return "incomplete_shutdown";
  }

  if (report.active && !report.broker_stop_present) {
    return "in_progress";
  }

  if (report.metadata_only) {
    return "metadata_only";
  }

  return "complete";
}

export function classifyCompletenessBadge(
  report: CompletenessReport | null | undefined,
  fallbackVerdict?: CompletenessVerdict | null,
): CompletenessBadgeModel {
  const verdict = report ? evaluateCompletenessVerdict(report) : (fallbackVerdict ?? "unknown");

  switch (verdict) {
    case "complete": {
      const truncated = report?.truncated_event_count ?? 0;
      const events = report?.total_events ?? 0;
      return {
        verdict: "complete",
        label: "Complete",
        shortLabel: "Complete (0 drops)",
        tone: "ok",
        detail:
          truncated > 0
            ? `${events.toLocaleString()} events verified cleanly (${truncated} payload-truncated)`
            : `${events.toLocaleString()} events · 0 drops · clean shutdown`,
        hasDrops: false,
      };
    }
    case "drops_detected": {
      const drops = report?.total_dropped ?? 0;
      const gaps = report?.gap_count ?? 0;
      const refusals = report?.refusal_count ?? 0;
      const artFail = report?.artifact_failure_count ?? 0;
      const parts: string[] = [];
      if (drops > 0) parts.push(`${drops} dropped`);
      if (gaps > 0) parts.push(`${gaps} seq gaps`);
      if (refusals > 0) parts.push(`${refusals} refusals`);
      if (artFail > 0) parts.push(`${artFail} artifact failures`);
      return {
        verdict: "drops_detected",
        label: "Drops Detected",
        shortLabel: "Drops Detected",
        tone: "danger",
        detail: parts.length > 0 ? parts.join(" · ") : "Unclosed capture stream or missing events",
        hasDrops: true,
      };
    }
    case "metadata_only":
      return {
        verdict: "metadata_only",
        label: "Metadata Only",
        shortLabel: "Metadata Only",
        tone: "warn",
        detail: "Zero drops; HTTP bodies, cookies, and Canvas PNGs omitted by session policy",
        hasDrops: false,
      };
    case "incomplete_shutdown":
      return {
        verdict: "incomplete_shutdown",
        label: "Incomplete Shutdown",
        shortLabel: "Incomplete Shutdown",
        tone: "danger",
        detail: "Session ended without clean broker_stop.json confirmation",
        hasDrops: true,
      };
    case "in_progress": {
      const events = report?.total_events ?? 0;
      return {
        verdict: "in_progress",
        label: "Capturing (Live)",
        shortLabel: "Live · 0 drops",
        tone: "info",
        detail: `${events.toLocaleString()} events captured so far · 0 drops detected`,
        hasDrops: false,
      };
    }
    default:
      return {
        verdict: "unknown",
        label: "No Session",
        shortLabel: "No Session",
        tone: "neutral",
        detail: "Start or select a capture session to view completeness accounting",
        hasDrops: false,
      };
  }
}
