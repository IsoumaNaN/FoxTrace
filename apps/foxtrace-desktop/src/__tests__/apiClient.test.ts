import { describe, expect, it, vi } from "vitest";
import {
  assertLoopbackBaseUrl,
  FoxTraceApiClient,
  FoxTraceApiError,
  MAX_WASM_MEMORY_READ_BYTES,
  validateExactHttpOrigin,
} from "../lib/apiClient";

function mockJsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

const VALID_SHA = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

describe("FoxTraceApiClient", () => {
  it("enforces strict loopback-only backend URLs", () => {
    expect(assertLoopbackBaseUrl("http://127.0.0.1:47100/")).toBe("http://127.0.0.1:47100");
    expect(assertLoopbackBaseUrl("http://localhost:49000")).toBe("http://localhost:49000");
    expect(() => assertLoopbackBaseUrl("https://127.0.0.1:47100")).toThrow(/non-loopback/i);
    expect(() => assertLoopbackBaseUrl("http://192.168.1.10:47100")).toThrow(/non-loopback/i);
    expect(() => assertLoopbackBaseUrl("http://example.com")).toThrow(/non-loopback/i);
  });

  it("validates exact http/https origins for M3 document-start scripts", () => {
    expect(validateExactHttpOrigin("https://example.test")).toBe("https://example.test");
    expect(validateExactHttpOrigin("http://127.0.0.1:8080")).toBe("http://127.0.0.1:8080");
    expect(() => validateExactHttpOrigin("https://*.example.test")).toThrow(/wildcard/i);
    expect(() => validateExactHttpOrigin("https://example.test/path")).toThrow(/no path/i);
    expect(() => validateExactHttpOrigin("https://example.test?a=1")).toThrow(/query/i);
    expect(() => validateExactHttpOrigin("ftp://example.test")).toThrow(/protocol/i);
  });

  it("sends unauthenticated GET /api/health and Bearer token on authenticated endpoints", async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.endsWith("/api/health")) {
        const headers = init?.headers as Record<string, string>;
        expect(headers.Authorization).toBeUndefined();
        return mockJsonResponse({ status: "ok", version: "0.1.0", pid: 42, active_sessions: 0 });
      }
      const headers = init?.headers as Record<string, string>;
      expect(headers.Authorization).toBe("Bearer deadbeef12345678");
      if (url.includes("/traffic?")) {
        expect(url).toContain("host=api.test");
        expect(url).toContain("limit=50");
        return mockJsonResponse({ total: 0, offset: 0, limit: 50, items: [] });
      }
      return mockJsonResponse({ sessions: [] });
    });

    const client = new FoxTraceApiClient(
      "http://127.0.0.1:48123",
      "deadbeef12345678",
      fetchMock as unknown as typeof fetch,
    );

    const health = await client.getHealth();
    expect(health.status).toBe("ok");

    const sessions = await client.listSessions();
    expect(sessions.sessions).toEqual([]);

    const traffic = await client.getTraffic("s_123_abc", { host: "api.test", limit: 50 });
    expect(traffic.limit).toBe(50);
    expect(fetchMock).toHaveBeenCalledTimes(3);
  });

  it("rejects path traversal in session_id and sha256 before sending request", async () => {
    const fetchMock = vi.fn();
    const client = new FoxTraceApiClient(
      "http://127.0.0.1:48123",
      "token123",
      fetchMock as unknown as typeof fetch,
    );

    expect(() => client.getCompleteness("../etc/passwd")).toThrow(/Invalid session id/i);
    expect(() => client.getSourceDetail("s_valid", "not-a-sha256")).toThrow(/Invalid SHA-256/i);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("surfaces structured FoxTraceApiError on 4xx/5xx responses", async () => {
    const fetchMock = vi.fn(async () =>
      mockJsonResponse({ error: "unauthorized", message: "invalid bearer token" }, 401),
    );
    const client = new FoxTraceApiClient(
      "http://127.0.0.1:48123",
      "badtoken",
      fetchMock as unknown as typeof fetch,
    );

    await expect(client.listSessions()).rejects.toThrowError(FoxTraceApiError);
    await expect(client.listSessions()).rejects.toMatchObject({
      status: 401,
      code: "unauthorized",
      message: "invalid bearer token",
    });
  });

  it("supports M3 VM arm-sites, bounded Wasm linear memory reads, and Native Console endpoints", async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      expect((init?.headers as Record<string, string>).Authorization).toBe("Bearer tok");
      if (url.endsWith("/vm/arm-sites")) {
        return mockJsonResponse({ ok: true, armed_count: 1, forwarded_to_browser: true, sites: [] });
      }
      if (url.endsWith("/vm/wasm-memory")) {
        return mockJsonResponse({
          ok: true,
          tab_id: 1,
          module_hash: VALID_SHA,
          memory_index: 0,
          offset: 0,
          byte_length: 4,
          data_hex: "00010203",
          data_base64: "AAECAw==",
          total_memory_bytes: 65536,
        });
      }
      if (url.endsWith("/console/eval")) {
        return mockJsonResponse({
          entry: {
            id: "eval_1",
            timestamp_unix_ms: 1000,
            tab_id: 1,
            frame_id: null,
            expression: "1+1",
            ok: true,
            result_type: "number",
            result_preview: "2",
            result_json: 2,
            error: null,
            duration_ms: 1.2,
          },
        });
      }
      if (url.endsWith("/console/document-start")) {
        return mockJsonResponse({ ok: true, forwarded_to_browser: true, scripts: [] });
      }
      return mockJsonResponse({
        session_id: "s_m3",
        active: true,
        control_connected: true,
        entries: [],
        document_start_scripts: [],
      });
    });

    const client = new FoxTraceApiClient(
      "http://127.0.0.1:48123",
      "tok",
      fetchMock as unknown as typeof fetch,
    );

    const armed = await client.armVmSites("s_m3", {
      sites: [{ kind: "js_dispatch", script_hash: VALID_SHA, bytecode_offset: 32 }],
      replace: true,
    });
    expect(armed.armed_count).toBe(1);

    const mem = await client.readWasmMemory("s_m3", {
      tab_id: 1,
      module_hash: VALID_SHA,
      offset: 0,
      length: 4,
    });
    expect(mem.data_hex).toBe("00010203");

    expect(() =>
      client.readWasmMemory("s_m3", {
        tab_id: 1,
        module_hash: VALID_SHA,
        offset: 0,
        length: MAX_WASM_MEMORY_READ_BYTES + 1,
      }),
    ).toThrow(/between 1 and/i);

    const evalRes = await client.evalConsole("s_m3", { tab_id: 1, expression: "1+1" });
    expect(evalRes.entry.result_preview).toBe("2");

    const dsRes = await client.manageDocumentStart("s_m3", {
      action: "add",
      origin: "https://example.test",
      name: "hook",
      source: "void 0;",
    });
    expect(dsRes.ok).toBe(true);

    expect(() =>
      client.manageDocumentStart("s_m3", {
        action: "add",
        origin: "https://*.example.test",
        source: "void 0;",
      }),
    ).toThrow(/wildcard/i);

    const transcript = await client.getConsoleTranscript("s_m3");
    expect(transcript.control_connected).toBe(true);
  });

  it("supports M4 Recording inspection and fail-closed 409 Pausing Debugger errors", async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith("/recording")) {
        return mockJsonResponse({
          session_id: "s_m4",
          recording_mode: "complete",
          enabled: true,
          all_verified: true,
          truncated_by_cap: false,
          total_files: 1,
          total_bytes: 1024,
          total_chunks: 10,
          dropped_chunks: 0,
          sequence_gaps: 0,
          kind_counts: {
            branch: 4,
            external_input: 2,
            wasm_flow: 3,
            host_return: 1,
            memory_snapshot: 0,
            stream_checkpoint: 0,
          },
          files: [],
          errors: [],
        });
      }
      return mockJsonResponse(
        { error: "conflict", message: "pausing_debugger is not enabled for this session" },
        409,
      );
    });

    const client = new FoxTraceApiClient(
      "http://127.0.0.1:48123",
      "tok",
      fetchMock as unknown as typeof fetch,
    );

    const rec = await client.getRecording("s_m4");
    expect(rec.all_verified).toBe(true);
    expect(rec.kind_counts.wasm_flow).toBe(3);

    await expect(client.getDebuggerStatus("s_m4", 1)).rejects.toMatchObject({
      status: 409,
      code: "conflict",
    });
  });

  it("invokes globalThis.fetch with globalThis receiver to prevent WebView2 Illegal invocation", async () => {
    const originalFetch = globalThis.fetch;
    const strictWindowFetch = function (
      this: unknown,
      input: RequestInfo | URL,
    ): Promise<Response> {
      if (this !== globalThis) {
        throw new TypeError("Failed to execute 'fetch' on 'Window': Illegal invocation");
      }
      const url = String(input);
      if (url.includes("/export/har")) {
        return Promise.resolve(new Response('{"log":{"entries":[]}}', { status: 200 }));
      }
      if (url.includes("/blobs/")) {
        return Promise.resolve(new Response(new Uint8Array([137, 80, 78, 71]), { status: 200 }));
      }
      return Promise.resolve(mockJsonResponse({ sessions: [] }));
    };

    globalThis.fetch = strictWindowFetch as unknown as typeof fetch;
    try {
      const defaultClient = new FoxTraceApiClient("http://127.0.0.1:48123", "tok");
      const explicitClient = new FoxTraceApiClient(
        "http://127.0.0.1:48123",
        "tok",
        globalThis.fetch,
      );

      await expect(defaultClient.listSessions()).resolves.toEqual({ sessions: [] });
      await expect(explicitClient.listSessions()).resolves.toEqual({ sessions: [] });
      await expect(defaultClient.exportHarText("s_1", true)).resolves.toContain("entries");
      await expect(defaultClient.fetchBlob("s_1", VALID_SHA)).resolves.toBeInstanceOf(Blob);
    } finally {
      globalThis.fetch = originalFetch;
    }
  });
});
