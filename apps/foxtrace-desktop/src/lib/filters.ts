import type {
  FingerprintFamilySummary,
  RawEvidenceEvent,
  SourceListItem,
  TrafficItem,
} from "../types/api";

export interface TrafficFilterCriteria {
  host: string;
  method: string;
  status: string;
  resourceType: string;
  tabId: string;
  search: string;
  onlyWebSocket: boolean;
  onlyFailed: boolean;
}

export const EMPTY_TRAFFIC_FILTER: TrafficFilterCriteria = {
  host: "",
  method: "ALL",
  status: "ALL",
  resourceType: "ALL",
  tabId: "ALL",
  search: "",
  onlyWebSocket: false,
  onlyFailed: false,
};

export const RESOURCE_TYPE_LABELS: Record<number, string> = {
  0: "Other",
  1: "Document",
  2: "Stylesheet",
  3: "Script",
  4: "Image",
  5: "Font",
  6: "Subdocument",
  7: "Object",
  8: "Media",
  9: "WebSocket",
  10: "XHR",
  11: "Fetch",
  12: "Beacon",
  13: "Wasm",
  14: "Worker",
};

export function resourceTypeLabel(code: number): string {
  return RESOURCE_TYPE_LABELS[code] ?? `Type ${code}`;
}

export function matchesStatusFilter(statusCode: number, filter: string): boolean {
  const normalized = filter.trim().toLowerCase();
  if (!normalized || normalized === "all") {
    return true;
  }
  if (/^[1-5]xx$/.test(normalized)) {
    const bucket = Number(normalized[0]) * 100;
    return statusCode >= bucket && statusCode < bucket + 100;
  }
  if (normalized === "error") {
    return statusCode === 0 || statusCode >= 400;
  }
  const exact = Number(normalized);
  if (!Number.isNaN(exact)) {
    return statusCode === exact;
  }
  return String(statusCode).includes(normalized);
}

export function filterTrafficItems(
  items: readonly TrafficItem[],
  criteria: TrafficFilterCriteria,
): TrafficItem[] {
  const hostNeedle = criteria.host.trim().toLowerCase();
  const methodFilter = criteria.method.trim().toUpperCase();
  const statusFilter = criteria.status.trim();
  const typeFilter = criteria.resourceType.trim().toLowerCase();
  const tabFilter = criteria.tabId.trim();
  const searchNeedle = criteria.search.trim().toLowerCase();

  return items.filter((item) => {
    if (criteria.onlyWebSocket && !item.is_websocket) {
      return false;
    }
    if (criteria.onlyFailed && !item.failed && item.status_code < 400) {
      return false;
    }
    if (hostNeedle && !item.host.toLowerCase().includes(hostNeedle)) {
      return false;
    }
    if (methodFilter && methodFilter !== "ALL" && item.method.toUpperCase() !== methodFilter) {
      return false;
    }
    if (!matchesStatusFilter(item.status_code, statusFilter)) {
      return false;
    }
    if (typeFilter && typeFilter !== "all") {
      const label = resourceTypeLabel(item.resource_type).toLowerCase();
      if (label !== typeFilter && String(item.resource_type) !== typeFilter) {
        return false;
      }
    }
    if (tabFilter && tabFilter !== "ALL" && String(item.tab_id) !== tabFilter) {
      return false;
    }
    if (searchNeedle) {
      const hay = `${item.url} ${item.path} ${item.content_type} ${item.request_id}`.toLowerCase();
      if (!hay.includes(searchNeedle)) {
        return false;
      }
    }
    return true;
  });
}

export interface SourceFilterCriteria {
  kind: "all" | "js" | "wasm";
  originKind: string;
  query: string;
  useRegex: boolean;
}

export function filterSources(
  items: readonly SourceListItem[],
  criteria: SourceFilterCriteria,
): { items: SourceListItem[]; regexError: string | null } {
  let regex: RegExp | null = null;
  const trimmed = criteria.query.trim();
  if (trimmed && criteria.useRegex) {
    try {
      regex = new RegExp(trimmed, "i");
    } catch (err) {
      return {
        items: [],
        regexError: err instanceof Error ? err.message : "Invalid regular expression",
      };
    }
  }
  const needle = trimmed.toLowerCase();
  const originFilter = criteria.originKind.trim().toLowerCase();

  const filtered = items.filter((item) => {
    const kindLower = item.kind.toLowerCase();
    if (criteria.kind === "js" && !kindLower.includes("js") && !kindLower.includes("script")) {
      return false;
    }
    if (criteria.kind === "wasm" && !kindLower.includes("wasm")) {
      return false;
    }
    if (originFilter && originFilter !== "all" && item.origin_kind.toLowerCase() !== originFilter) {
      return false;
    }
    if (regex) {
      const target = `${item.url} ${item.sha256} ${item.match_snippets.join(" ")}`;
      return regex.test(target);
    }
    if (needle) {
      const target = `${item.url} ${item.sha256} ${item.origin_kind} ${item.match_snippets.join(" ")}`.toLowerCase();
      return target.includes(needle);
    }
    return true;
  });

  return { items: filtered, regexError: null };
}

export function filterFingerprintFamilies(
  families: readonly FingerprintFamilySummary[],
  selectedFamily: string,
  search: string,
): FingerprintFamilySummary[] {
  const needle = search.trim().toLowerCase();
  return families
    .filter((f) => selectedFamily === "all" || f.family === selectedFamily)
    .map((f) => {
      if (!needle) {
        return f;
      }
      const ops = f.operations.filter(
        (op) =>
          op.operation.toLowerCase().includes(needle) ||
          op.scripts.some((s) => s.toLowerCase().includes(needle)) ||
          String(op.site_id).includes(needle),
      );
      return {
        ...f,
        operations: ops,
        hit_count: ops.reduce((sum, op) => sum + op.count, 0),
        unique_sites: ops.length,
      };
    })
    .filter((f) => !needle || f.operations.length > 0);
}

export function filterEvidenceEvents(
  events: readonly RawEvidenceEvent[],
  category: string,
  eventType: string,
  search: string,
): RawEvidenceEvent[] {
  const cat = category.trim().toLowerCase();
  const et = eventType.trim().toLowerCase();
  const needle = search.trim().toLowerCase();

  return events.filter((ev) => {
    if (cat && cat !== "all" && ev.category.toLowerCase() !== cat) {
      return false;
    }
    if (et && et !== "all" && ev.event_type.toLowerCase() !== et) {
      return false;
    }
    if (needle) {
      const hay = `${ev.sequence_number} ${ev.request_id} ${ev.category} ${ev.event_type} ${ev.payload_utf8 ?? ""}`.toLowerCase();
      if (!hay.includes(needle)) {
        return false;
      }
    }
    return true;
  });
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return "0 B";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
}

export function formatDurationMs(ms: number): string {
  if (!Number.isFinite(ms) || ms < 0) return "—";
  if (ms < 1) return `${(ms * 1000).toFixed(0)} µs`;
  if (ms < 1000) return `${ms.toFixed(1)} ms`;
  return `${(ms / 1000).toFixed(2)} s`;
}
