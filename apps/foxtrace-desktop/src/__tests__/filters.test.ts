import { describe, expect, it } from "vitest";
import {
  EMPTY_TRAFFIC_FILTER,
  filterEvidenceEvents,
  filterFingerprintFamilies,
  filterSources,
  filterTrafficItems,
} from "../lib/filters";
import { REDACTED_VALUE, redactHarDocument, redactUrlSecrets } from "../lib/harExport";
import { buildCategoryMask, EVENT_CATEGORY_BITS } from "../lib/presets";
import type {
  FingerprintFamilySummary,
  RawEvidenceEvent,
  SourceListItem,
  TrafficItem,
} from "../types/api";

const SAMPLE_TRAFFIC: TrafficItem[] = [
  {
    request_id: 1,
    tab_id: 1,
    frame_id: 1,
    method: "GET",
    url: "https://shop.example.test/",
    host: "shop.example.test",
    path: "/",
    status_code: 200,
    resource_type: 1,
    content_type: "text/html",
    encoded_data_length: 1024,
    decoded_body_length: 2048,
    started_ns: 10,
    completed_ns: 20,
    duration_ms: 10,
    from_cache: false,
    from_service_worker: false,
    failed: false,
    error_code: 0,
    is_websocket: false,
    websocket_frame_count: 0,
    has_request_body: false,
    has_response_body: true,
    invocation_id: 0,
  },
  {
    request_id: 2,
    tab_id: 2,
    frame_id: 4,
    method: "POST",
    url: "https://api.example.test/v1/challenge",
    host: "api.example.test",
    path: "/v1/challenge",
    status_code: 403,
    resource_type: 11,
    content_type: "application/json",
    encoded_data_length: 256,
    decoded_body_length: 256,
    started_ns: 30,
    completed_ns: 80,
    duration_ms: 50,
    from_cache: false,
    from_service_worker: false,
    failed: false,
    error_code: 0,
    is_websocket: false,
    websocket_frame_count: 0,
    has_request_body: true,
    has_response_body: true,
    invocation_id: 99,
  },
  {
    request_id: 3,
    tab_id: 1,
    frame_id: 1,
    method: "GET",
    url: "wss://ws.example.test/stream",
    host: "ws.example.test",
    path: "/stream",
    status_code: 101,
    resource_type: 9,
    content_type: "",
    encoded_data_length: 0,
    decoded_body_length: 0,
    started_ns: 90,
    completed_ns: 95,
    duration_ms: 5,
    from_cache: false,
    from_service_worker: false,
    failed: false,
    error_code: 0,
    is_websocket: true,
    websocket_frame_count: 14,
    has_request_body: false,
    has_response_body: false,
    invocation_id: 0,
  },
];

describe("workbench filters, masks, and HAR redaction", () => {
  it("filters traffic across host, method, status class, type, tab, and flags", () => {
    expect(
      filterTrafficItems(SAMPLE_TRAFFIC, { ...EMPTY_TRAFFIC_FILTER, host: "api.example" }),
    ).toHaveLength(1);
    expect(
      filterTrafficItems(SAMPLE_TRAFFIC, { ...EMPTY_TRAFFIC_FILTER, method: "POST" }),
    ).toHaveLength(1);
    expect(
      filterTrafficItems(SAMPLE_TRAFFIC, { ...EMPTY_TRAFFIC_FILTER, status: "4xx" }),
    ).toHaveLength(1);
    expect(
      filterTrafficItems(SAMPLE_TRAFFIC, { ...EMPTY_TRAFFIC_FILTER, resourceType: "Fetch" }),
    ).toHaveLength(1);
    expect(
      filterTrafficItems(SAMPLE_TRAFFIC, { ...EMPTY_TRAFFIC_FILTER, tabId: "2" }),
    ).toHaveLength(1);
    expect(
      filterTrafficItems(SAMPLE_TRAFFIC, { ...EMPTY_TRAFFIC_FILTER, onlyWebSocket: true }),
    ).toHaveLength(1);
    expect(
      filterTrafficItems(SAMPLE_TRAFFIC, { ...EMPTY_TRAFFIC_FILTER, onlyFailed: true }),
    ).toHaveLength(1);
  });

  it("filters JS/Wasm sources with substring and regex modes", () => {
    const sources: SourceListItem[] = [
      {
        sha256: "a".repeat(64),
        artifact_id: 1,
        kind: "java_script",
        url: "https://example.test/fp-bundle.js",
        origin_kind: "network",
        byte_length: 1200,
        has_deobfuscated: false,
        match_count: 1,
        match_snippets: ["function getToken()"],
      },
      {
        sha256: "b".repeat(64),
        artifact_id: 2,
        kind: "wasm",
        url: "https://example.test/vm.wasm",
        origin_kind: "network",
        byte_length: 4096,
        has_deobfuscated: false,
        match_count: 0,
        match_snippets: [],
      },
    ];

    expect(
      filterSources(sources, { kind: "wasm", originKind: "all", query: "", useRegex: false }).items,
    ).toHaveLength(1);
    expect(
      filterSources(sources, { kind: "all", originKind: "all", query: "getToken\\(\\)", useRegex: true })
        .items,
    ).toHaveLength(1);
    expect(
      filterSources(sources, { kind: "all", originKind: "all", query: "[unclosed", useRegex: true })
        .regexError,
    ).toBeTruthy();
  });

  it("filters fingerprint families and raw evidence events", () => {
    const families: FingerprintFamilySummary[] = [
      {
        family: "canvas",
        hit_count: 3,
        unique_sites: 1,
        operations: [
          {
            site_id: 101,
            operation: "HTMLCanvasElement.toDataURL",
            count: 3,
            scripts: ["https://example.test/fp.js"],
            sample_event_seqs: [12],
          },
        ],
      },
      {
        family: "web_gl",
        hit_count: 5,
        unique_sites: 1,
        operations: [
          {
            site_id: 201,
            operation: "WebGLRenderingContext.getParameter",
            count: 5,
            scripts: ["https://example.test/gpu.js"],
            sample_event_seqs: [18],
          },
        ],
      },
    ];

    expect(filterFingerprintFamilies(families, "canvas", "")).toHaveLength(1);
    expect(filterFingerprintFamilies(families, "all", "getParameter")).toHaveLength(1);

    const events: RawEvidenceEvent[] = [
      {
        session_id: 1,
        process_id: 10,
        stream_id: 1,
        sequence_number: 5,
        monotonic_time_ns: 100,
        category: "network",
        event_type: "request_initiated",
        tab_id: 1,
        request_id: 7,
        artifact_id: 0,
        payload_utf8: "POST /v1/token",
      },
    ];
    expect(filterEvidenceEvents(events, "network", "request_initiated", "token")).toHaveLength(1);
    expect(filterEvidenceEvents(events, "canvas", "all", "")).toHaveLength(0);
  });

  it("computes category bitmask matching FoxTrace wire protocol bits", () => {
    const allMask = buildCategoryMask({
      network: true,
      fingerprinting: true,
      sources: true,
      wasmVm: true,
    });
    expect(allMask).toBe(8190); // bits 1..=12 set
    expect(
      buildCategoryMask({ network: true, fingerprinting: false, sources: false, wasmVm: false }),
    ).toBe(EVENT_CATEGORY_BITS.network | EVENT_CATEGORY_BITS.artifact);
  });

  it("redacts sensitive headers, cookies, and query secrets from HAR", () => {
    expect(redactUrlSecrets("https://api.example.test/v1?token=secret123&page=2")).toBe(
      "https://api.example.test/v1?token=%5BREDACTED%5D&page=2",
    );

    const redacted = redactHarDocument({
      log: {
        version: "1.2",
        creator: { name: "FoxTrace", version: "0.1.0" },
        entries: [
          {
            startedDateTime: "2026-01-01T00:00:00Z",
            time: 12,
            request: {
              method: "POST",
              url: "https://api.example.test/login?api_key=abc",
              httpVersion: "HTTP/1.1",
              cookies: [{ name: "sid", value: "live_cookie" }],
              headers: [
                { name: "Authorization", value: "Bearer topsecret" },
                { name: "Cookie", value: "sid=live_cookie" },
                { name: "Content-Type", value: "application/json" },
              ],
              queryString: [
                { name: "api_key", value: "abc" },
                { name: "lang", value: "en" },
              ],
              headersSize: 100,
              bodySize: 10,
            },
            response: {
              status: 200,
              statusText: "OK",
              httpVersion: "HTTP/1.1",
              cookies: [{ name: "sid", value: "new_cookie" }],
              headers: [{ name: "Set-Cookie", value: "sid=new_cookie; HttpOnly" }],
              content: { size: 2, mimeType: "application/json", text: "{}" },
              redirectURL: "",
              headersSize: 50,
              bodySize: 2,
            },
          },
        ],
      },
    });

    const entry = redacted.log.entries[0]!;
    expect(entry.request.headers[0]?.value).toBe(REDACTED_VALUE);
    expect(entry.request.headers[1]?.value).toBe(REDACTED_VALUE);
    expect(entry.request.headers[2]?.value).toBe("application/json");
    expect(entry.request.cookies[0]?.value).toBe(REDACTED_VALUE);
    expect(entry.request.queryString[0]?.value).toBe(REDACTED_VALUE);
    expect(entry.request.queryString[1]?.value).toBe("en");
    expect(entry.response.headers[0]?.value).toBe(REDACTED_VALUE);
    expect(entry.response.cookies[0]?.value).toBe(REDACTED_VALUE);
  });
});
