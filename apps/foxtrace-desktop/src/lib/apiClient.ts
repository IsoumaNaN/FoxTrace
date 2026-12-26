import type {
  ArmSitesRequest,
  ArmSitesResponse,
  BackendAnalysisResponse,
  CollectionDocument,
  CompletenessReport,
  ConsoleEvalRequest,
  ConsoleEvalResponse,
  ConsoleTranscriptResponse,
  DebuggerBreakpointRequest,
  DebuggerBreakpointResponse,
  DebuggerResumeResponse,
  DebuggerStatusResponse,
  DebuggerStepRequest,
  DebuggerStepResponse,
  DeobfuscateResponse,
  DocumentStartRequest,
  DocumentStartResponse,
  EvidenceResponse,
  FingerprintsResponse,
  FlowResponse,
  HealthResponse,
  NotebookDocument,
  RecordingResponse,
  SessionsListResponse,
  SourceDetailResponse,
  SourcesListResponse,
  StartSessionRequest,
  StartSessionResponse,
  StopSessionResponse,
  TrafficDetail,
  TrafficListResponse,
  VmResponse,
  WasmInspectResponse,
  WasmMemoryReadRequest,
  WasmMemoryReadResponse,
  WasmRunRequest,
  WasmRunResponse,
} from "../types/api";

export class FoxTraceApiError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = "FoxTraceApiError";
    this.status = status;
    this.code = code;
  }
}

export interface TrafficQueryParams {
  host?: string;
  method?: string;
  status?: string;
  resource_type?: string;
  tab_id?: number;
  search?: string;
  offset?: number;
  limit?: number;
}

export interface SourcesQueryParams {
  kind?: "all" | "js" | "wasm";
  search?: string;
  regex?: boolean;
  offset?: number;
  limit?: number;
}

export interface EvidenceQueryParams {
  category?: string;
  event_type?: string;
  tab_id?: number;
  request_id?: number;
  offset?: number;
  limit?: number;
}

export interface VmQueryParams {
  dispatch_kind?: string;
  module_hash?: string;
  invocation_id?: number;
  tab_id?: number;
  offset?: number;
  limit?: number;
}

const SESSION_ID_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;
const SHA256_PATTERN = /^[0-9a-f]{64}$/;
export const MAX_WASM_MEMORY_READ_BYTES = 1_048_576;

export function assertLoopbackBaseUrl(rawUrl: string): string {
  const parsed = new URL(rawUrl);
  if (
    parsed.protocol !== "http:" ||
    (parsed.hostname !== "127.0.0.1" && parsed.hostname !== "localhost")
  ) {
    throw new Error(`Refusing non-loopback FoxTrace backend URL: ${rawUrl}`);
  }
  return parsed.origin;
}

/**
 * Validates exact `http://` or `https://` origin per `protocol/native-console-v1.md`:
 * no wildcard `*`, no path/query/fragment/credentials.
 */
export function validateExactHttpOrigin(rawOrigin: string): string {
  const trimmed = rawOrigin.trim();
  if (!trimmed || trimmed.includes("*")) {
    throw new Error("Origin must be an exact http:// or https:// origin without wildcards");
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`Invalid origin URL "${rawOrigin}"`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error("Origin protocol must be http:// or https://");
  }
  if (parsed.username || parsed.password || parsed.search || parsed.hash) {
    throw new Error("Origin must not include credentials, query string, or fragment");
  }
  if (parsed.pathname !== "/" || trimmed !== parsed.origin) {
    throw new Error(`Origin must be exact scheme://host[:port] with no path (got "${trimmed}")`);
  }
  return parsed.origin;
}

function validateSessionId(id: string): string {
  if (!SESSION_ID_PATTERN.test(id)) {
    throw new Error(`Invalid session id "${id}"`);
  }
  return encodeURIComponent(id);
}

function validateSha256(sha256: string): string {
  const lower = sha256.toLowerCase();
  if (!SHA256_PATTERN.test(lower)) {
    throw new Error(`Invalid SHA-256 hash "${sha256}"`);
  }
  return lower;
}

export class FoxTraceApiClient {
  private readonly baseUrl: string;
  private readonly token: string;
  private readonly fetchFn: typeof fetch;

  constructor(baseUrl: string, token: string, fetchFn?: typeof fetch) {
    this.baseUrl = assertLoopbackBaseUrl(baseUrl);
    this.token = token;
    this.fetchFn =
      fetchFn === undefined || fetchFn === globalThis.fetch
        ? (input, init) => globalThis.fetch(input, init)
        : (input, init) => fetchFn(input, init);
  }

  private invokeFetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
    const fn = this.fetchFn;
    return fn(input, init);
  }

  private buildUrl(path: string, query?: object): string {
    const url = new URL(path, this.baseUrl);
    if (query) {
      for (const [k, v] of Object.entries(query)) {
        if (v !== undefined && v !== null && v !== "") {
          url.searchParams.set(k, String(v));
        }
      }
    }
    return url.toString();
  }

  private async requestJson<T>(
    method: "GET" | "POST" | "PUT",
    path: string,
    options?: {
      query?: object;
      body?: unknown;
      authenticated?: boolean;
      signal?: AbortSignal;
    },
  ): Promise<T> {
    const headers: Record<string, string> = {
      Accept: "application/json",
    };
    if (options?.authenticated !== false) {
      headers.Authorization = `Bearer ${this.token}`;
    }
    let bodyStr: string | undefined;
    if (options?.body !== undefined) {
      headers["Content-Type"] = "application/json";
      bodyStr = JSON.stringify(options.body);
    }

    const response = await this.invokeFetch(this.buildUrl(path, options?.query), {
      method,
      headers,
      body: bodyStr,
      signal: options?.signal,
    });

    if (!response.ok) {
      let code = "http_error";
      let message = `Backend returned HTTP ${response.status}`;
      try {
        const errBody = (await response.json()) as { error?: string; message?: string };
        if (errBody.error) code = errBody.error;
        if (errBody.message) message = errBody.message;
      } catch {
        // Non-JSON error body
      }
      throw new FoxTraceApiError(response.status, code, message);
    }

    return (await response.json()) as T;
  }

  getHealth(signal?: AbortSignal): Promise<HealthResponse> {
    return this.requestJson("GET", "/api/health", { authenticated: false, signal });
  }

  listSessions(signal?: AbortSignal): Promise<SessionsListResponse> {
    return this.requestJson("GET", "/api/sessions", { signal });
  }

  startSession(req: StartSessionRequest): Promise<StartSessionResponse> {
    return this.requestJson("POST", "/api/sessions/start", { body: req });
  }

  stopSession(sessionId: string): Promise<StopSessionResponse> {
    return this.requestJson("POST", `/api/sessions/${validateSessionId(sessionId)}/stop`);
  }

  getCompleteness(sessionId: string, signal?: AbortSignal): Promise<CompletenessReport> {
    return this.requestJson(
      "GET",
      `/api/sessions/${validateSessionId(sessionId)}/completeness`,
      { signal },
    );
  }

  getTraffic(
    sessionId: string,
    query?: TrafficQueryParams,
    signal?: AbortSignal,
  ): Promise<TrafficListResponse> {
    return this.requestJson("GET", `/api/sessions/${validateSessionId(sessionId)}/traffic`, {
      query,
      signal,
    });
  }

  getTrafficDetail(
    sessionId: string,
    requestId: number,
    signal?: AbortSignal,
  ): Promise<TrafficDetail> {
    return this.requestJson(
      "GET",
      `/api/sessions/${validateSessionId(sessionId)}/traffic/${Math.trunc(requestId)}`,
      { signal },
    );
  }

  async exportHarText(sessionId: string, redacted = true): Promise<string> {
    const response = await this.invokeFetch(
      this.buildUrl(`/api/sessions/${validateSessionId(sessionId)}/export/har`, {
        redacted,
      }),
      {
        method: "GET",
        headers: {
          Authorization: `Bearer ${this.token}`,
          Accept: "application/json",
        },
      },
    );
    if (!response.ok) {
      throw new FoxTraceApiError(response.status, "har_export_failed", `HAR export failed (${response.status})`);
    }
    return response.text();
  }

  getFingerprints(
    sessionId: string,
    query?: { family?: string; tab_id?: number },
    signal?: AbortSignal,
  ): Promise<FingerprintsResponse> {
    return this.requestJson(
      "GET",
      `/api/sessions/${validateSessionId(sessionId)}/fingerprints`,
      { query, signal },
    );
  }

  getSources(
    sessionId: string,
    query?: SourcesQueryParams,
    signal?: AbortSignal,
  ): Promise<SourcesListResponse> {
    return this.requestJson("GET", `/api/sessions/${validateSessionId(sessionId)}/sources`, {
      query,
      signal,
    });
  }

  getSourceDetail(
    sessionId: string,
    sha256: string,
    signal?: AbortSignal,
  ): Promise<SourceDetailResponse> {
    return this.requestJson(
      "GET",
      `/api/sessions/${validateSessionId(sessionId)}/sources/${validateSha256(sha256)}`,
      { signal },
    );
  }

  deobfuscateSource(
    sessionId: string,
    sha256: string,
    options?: { force?: boolean; timeout_ms?: number },
  ): Promise<DeobfuscateResponse> {
    return this.requestJson(
      "POST",
      `/api/sessions/${validateSessionId(sessionId)}/sources/${validateSha256(sha256)}/deobfuscate`,
      { body: options ?? { force: false, timeout_ms: 5000 } },
    );
  }

  inspectWasm(
    sessionId: string,
    sha256: string,
    signal?: AbortSignal,
  ): Promise<WasmInspectResponse> {
    return this.requestJson(
      "GET",
      `/api/sessions/${validateSessionId(sessionId)}/sources/${validateSha256(sha256)}/wasm/inspect`,
      { signal },
    );
  }

  runWasm(
    sessionId: string,
    sha256: string,
    req: WasmRunRequest,
  ): Promise<WasmRunResponse> {
    return this.requestJson(
      "POST",
      `/api/sessions/${validateSessionId(sessionId)}/sources/${validateSha256(sha256)}/wasm/run`,
      { body: req },
    );
  }

  getFlow(sessionId: string, signal?: AbortSignal): Promise<FlowResponse> {
    return this.requestJson("GET", `/api/sessions/${validateSessionId(sessionId)}/flow`, {
      signal,
    });
  }

  getVmObservations(
    sessionId: string,
    query?: VmQueryParams,
    signal?: AbortSignal,
  ): Promise<VmResponse> {
    return this.requestJson("GET", `/api/sessions/${validateSessionId(sessionId)}/vm`, {
      query,
      signal,
    });
  }

  armVmSites(sessionId: string, req: ArmSitesRequest): Promise<ArmSitesResponse> {
    const normalizedSites = req.sites.map((site) => ({
      ...site,
      script_hash: validateSha256(site.script_hash),
    }));
    return this.requestJson(
      "POST",
      `/api/sessions/${validateSessionId(sessionId)}/vm/arm-sites`,
      { body: { ...req, sites: normalizedSites } },
    );
  }

  readWasmMemory(
    sessionId: string,
    req: WasmMemoryReadRequest,
  ): Promise<WasmMemoryReadResponse> {
    const moduleHash = validateSha256(req.module_hash);
    if (!Number.isInteger(req.length) || req.length < 1 || req.length > MAX_WASM_MEMORY_READ_BYTES) {
      throw new Error(
        `Wasm linear memory read length must be between 1 and ${MAX_WASM_MEMORY_READ_BYTES} bytes`,
      );
    }
    if (!Number.isInteger(req.offset) || req.offset < 0) {
      throw new Error("Wasm linear memory offset must be a non-negative integer");
    }
    return this.requestJson(
      "POST",
      `/api/sessions/${validateSessionId(sessionId)}/vm/wasm-memory`,
      { body: { ...req, module_hash: moduleHash } },
    );
  }

  getConsoleTranscript(
    sessionId: string,
    signal?: AbortSignal,
  ): Promise<ConsoleTranscriptResponse> {
    return this.requestJson(
      "GET",
      `/api/sessions/${validateSessionId(sessionId)}/console/transcript`,
      { signal },
    );
  }

  evalConsole(sessionId: string, req: ConsoleEvalRequest): Promise<ConsoleEvalResponse> {
    return this.requestJson(
      "POST",
      `/api/sessions/${validateSessionId(sessionId)}/console/eval`,
      { body: req },
    );
  }

  manageDocumentStart(
    sessionId: string,
    req: DocumentStartRequest,
  ): Promise<DocumentStartResponse> {
    const payload =
      (req.action === "add" || req.action === "upsert") && req.origin !== undefined
        ? { ...req, origin: validateExactHttpOrigin(req.origin) }
        : req;
    return this.requestJson(
      "POST",
      `/api/sessions/${validateSessionId(sessionId)}/console/document-start`,
      { body: payload },
    );
  }

  getRecording(sessionId: string, signal?: AbortSignal): Promise<RecordingResponse> {
    return this.requestJson(
      "GET",
      `/api/sessions/${validateSessionId(sessionId)}/recording`,
      { signal },
    );
  }

  getDebuggerStatus(
    sessionId: string,
    tabId = 1,
    signal?: AbortSignal,
  ): Promise<DebuggerStatusResponse> {
    return this.requestJson(
      "POST",
      `/api/sessions/${validateSessionId(sessionId)}/debugger/status`,
      { body: { tab_id: tabId }, signal },
    );
  }

  manageDebuggerBreakpoint(
    sessionId: string,
    req: DebuggerBreakpointRequest,
  ): Promise<DebuggerBreakpointResponse> {
    const payload =
      req.script_sha256 !== undefined
        ? { ...req, script_sha256: validateSha256(req.script_sha256) }
        : req;
    return this.requestJson(
      "POST",
      `/api/sessions/${validateSessionId(sessionId)}/debugger/breakpoint`,
      { body: payload },
    );
  }

  resumeDebugger(sessionId: string, tabId: number): Promise<DebuggerResumeResponse> {
    return this.requestJson(
      "POST",
      `/api/sessions/${validateSessionId(sessionId)}/debugger/resume`,
      { body: { tab_id: tabId } },
    );
  }

  stepDebugger(sessionId: string, req: DebuggerStepRequest): Promise<DebuggerStepResponse> {
    return this.requestJson(
      "POST",
      `/api/sessions/${validateSessionId(sessionId)}/debugger/step`,
      { body: req },
    );
  }

  getBackendAnalysis(
    sessionId: string,
    signal?: AbortSignal,
  ): Promise<BackendAnalysisResponse> {
    return this.requestJson("GET", `/api/sessions/${validateSessionId(sessionId)}/backend`, {
      signal,
    });
  }

  getEvidence(
    sessionId: string,
    query?: EvidenceQueryParams,
    signal?: AbortSignal,
  ): Promise<EvidenceResponse> {
    return this.requestJson("GET", `/api/sessions/${validateSessionId(sessionId)}/evidence`, {
      query,
      signal,
    });
  }

  async fetchBlob(sessionId: string, sha256: string, signal?: AbortSignal): Promise<Blob> {
    const response = await this.invokeFetch(
      this.buildUrl(
        `/api/sessions/${validateSessionId(sessionId)}/blobs/${validateSha256(sha256)}`,
      ),
      {
        method: "GET",
        headers: {
          Authorization: `Bearer ${this.token}`,
        },
        signal,
      },
    );
    if (!response.ok) {
      throw new FoxTraceApiError(response.status, "blob_fetch_failed", `Blob fetch failed (${response.status})`);
    }
    return response.blob();
  }

  getNotebook(sessionId: string, signal?: AbortSignal): Promise<NotebookDocument> {
    return this.requestJson("GET", `/api/sessions/${validateSessionId(sessionId)}/notebook`, {
      signal,
    });
  }

  saveNotebook(sessionId: string, doc: NotebookDocument): Promise<NotebookDocument> {
    return this.requestJson("PUT", `/api/sessions/${validateSessionId(sessionId)}/notebook`, {
      body: doc,
    });
  }

  getCollection(sessionId: string, signal?: AbortSignal): Promise<CollectionDocument> {
    return this.requestJson(
      "GET",
      `/api/sessions/${validateSessionId(sessionId)}/collection`,
      { signal },
    );
  }

  saveCollection(sessionId: string, doc: CollectionDocument): Promise<CollectionDocument> {
    return this.requestJson(
      "PUT",
      `/api/sessions/${validateSessionId(sessionId)}/collection`,
      { body: doc },
    );
  }
}
