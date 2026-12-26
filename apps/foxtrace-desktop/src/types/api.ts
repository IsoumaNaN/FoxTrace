/**
 * TypeScript contract matching:
 * - `protocol/backend-api-v1.md`
 * - `protocol/capture-completeness-v1.md`
 * - `protocol/vm-dispatch-v1.md`
 * - `protocol/native-console-v1.md`
 * - `protocol/deterministic-recording-v1.md`
 * - `protocol/pausing-debugger-v1.md`
 */

export type CompletenessVerdict =
  | "complete"
  | "drops_detected"
  | "incomplete_shutdown"
  | "in_progress"
  | "metadata_only";

export type RecordingMode = "off" | "light" | "complete";

export interface HealthResponse {
  status: string;
  version: string;
  pid: number;
  active_sessions: number;
}

export interface SessionSummary {
  id: string;
  session_id_num: number;
  name: string;
  active: boolean;
  started_at_unix_ms: number;
  stopped_at_unix_ms: number | null;
  metadata_only: boolean;
  quiet_mode: boolean;
  capture_canvas_images: boolean;
  category_mask: number;
  completeness_verdict: CompletenessVerdict;
  event_count: number;
  request_count: number;
  artifact_count: number;
  wasm_dispatch?: boolean;
  recording_mode?: RecordingMode;
  pausing_debugger?: boolean;
}

export interface SessionsListResponse {
  sessions: SessionSummary[];
}

export interface StartSessionRequest {
  name: string;
  start_url: string;
  category_mask: number;
  quiet_mode: boolean;
  metadata_only: boolean;
  capture_canvas_images: boolean;
  expiry_seconds: number;
  spawn_browser: boolean;
  wasm_dispatch: boolean;
  recording_mode: RecordingMode;
  pausing_debugger: boolean;
  camou_config: Record<string, unknown>;
  proxy: string | null;
}

export interface StartSessionResponse {
  session: {
    id: string;
    session_id_num: number;
    session_dir: string;
    pipe_ev: string;
    pipe_art: string;
    pipe_ctl?: string | null;
    active: boolean;
    pids: {
      broker: number;
      artifact_receiver: number;
      recorder?: number | null;
      browser: number | null;
    };
  };
}

export interface StreamCompletenessLedger {
  process_id: number;
  stream_id: number;
  observed_events: number;
  first_seq: number;
  last_seq: number;
  dropped_count: number;
  refused_count: number;
  stream_ended: boolean;
}

export interface CompletenessReport {
  session_id: string;
  verdict: CompletenessVerdict;
  active: boolean;
  metadata_only: boolean;
  clean_shutdown: boolean;
  broker_stop_present: boolean;
  total_events: number;
  total_dropped: number;
  gap_count: number;
  missing_sequence_total: number;
  refusal_count: number;
  artifact_failure_count: number;
  truncated_event_count: number;
  stream_end_count: number;
  observed_stream_count: number;
  per_stream: StreamCompletenessLedger[];
  warnings: string[];
}

export interface StopSessionResponse {
  id: string;
  stopped: boolean;
  completeness: CompletenessReport;
}

export interface TrafficItem {
  request_id: number;
  tab_id: number;
  frame_id: number;
  method: string;
  url: string;
  host: string;
  path: string;
  status_code: number;
  resource_type: number;
  content_type: string;
  encoded_data_length: number;
  decoded_body_length: number;
  started_ns: number;
  completed_ns: number;
  duration_ms: number;
  from_cache: boolean;
  from_service_worker: boolean;
  failed: boolean;
  error_code: number;
  is_websocket: boolean;
  websocket_frame_count: number;
  has_request_body: boolean;
  has_response_body: boolean;
  invocation_id: number;
}

export interface TrafficListResponse {
  total: number;
  offset: number;
  limit: number;
  items: TrafficItem[];
}

export interface NameValuePair {
  name: string;
  value: string;
}

export interface TrafficCookie {
  name: string;
  value: string;
  source: string;
}

export interface TrafficRedirect {
  from_url: string;
  to_url: string;
  status_code: number;
  monotonic_time_ns: number;
}

export interface BodyPreview {
  artifact_id: number;
  sha256: string;
  byte_length: number;
  content_encoding: string | null;
  preview_utf8: string | null;
  preview_hex: string | null;
  truncated: boolean;
}

export interface WebSocketFrameItem {
  sequence_number: number;
  monotonic_time_ns: number;
  direction: string;
  opcode: number;
  byte_length: number;
  preview_utf8: string | null;
  artifact_id: number;
}

export interface StackFrame {
  function_name: string;
  url: string;
  line: number;
  column: number;
  script_id?: number | string | null;
}

export interface TrafficDetail {
  summary: TrafficItem;
  request_headers: NameValuePair[];
  response_headers: NameValuePair[];
  cookies: TrafficCookie[];
  redirects: TrafficRedirect[];
  request_body: BodyPreview | null;
  response_body: BodyPreview | null;
  websocket_frames: WebSocketFrameItem[];
  initiator_stack: StackFrame[];
  event_ids: number[];
}

export interface FingerprintOperation {
  site_id: number;
  operation: string;
  count: number;
  scripts: string[];
  sample_event_seqs: number[];
}

export interface FingerprintFamilySummary {
  family: string;
  hit_count: number;
  unique_sites: number;
  operations: FingerprintOperation[];
}

export interface FingerprintScriptSummary {
  script_url: string;
  hit_count: number;
  families: string[];
}

export interface CanvasArtifactItem {
  artifact_id: number;
  creator_event_id: number;
  sha256: string;
  byte_length: number;
  blob_url: string;
  metadata: Record<string, unknown>;
}

export interface FingerprintsResponse {
  total_hits: number;
  families: FingerprintFamilySummary[];
  scripts: FingerprintScriptSummary[];
  canvas_artifacts: CanvasArtifactItem[];
}

export interface SourceListItem {
  sha256: string;
  artifact_id: number;
  kind: string;
  url: string;
  origin_kind: string;
  byte_length: number;
  has_deobfuscated: boolean;
  match_count: number;
  match_snippets: string[];
}

export interface SourcesListResponse {
  total: number;
  items: SourceListItem[];
}

export interface SourceOffsetMapping {
  formatted_start: number;
  formatted_end: number;
  original_start: number;
  original_end: number;
}

export interface DeobfuscateFacts {
  functions: unknown[];
  call_sites: unknown[];
  strings: unknown[];
  vm_dispatchers: unknown[];
}

export interface DeobfuscateResponse {
  sha256: string;
  cached: boolean;
  deobfuscated_code: string;
  pretty_code: string;
  facts: DeobfuscateFacts;
  transforms: {
    constants_folded: number;
    string_arrays_decoded: number;
    string_lookups_replaced: number;
  };
  offset_map: SourceOffsetMapping[];
}

export interface SourceDetailResponse {
  sha256: string;
  artifact_id?: number;
  kind: string;
  url: string;
  origin_kind?: string;
  byte_length: number;
  content_utf8?: string | null;
  original_code?: string | null;
  preview_hex?: string | null;
  truncated?: boolean;
  deobfuscated?: DeobfuscateResponse | null;
}

export interface WasmImportInfo {
  module: string;
  name: string;
  kind: string;
}

export interface WasmExportInfo {
  name: string;
  kind: string;
  index: number;
}

export interface WasmFunctionInfo {
  index: number;
  export_name: string | null;
  params: string[];
  results: string[];
  body_size: number;
  has_br_table: boolean;
  has_call_indirect: boolean;
}

export interface WasmMemoryInfo {
  initial_pages: number;
  maximum_pages: number | null;
  memory64: boolean;
}

export interface WasmTableInfo {
  element_type: string;
  initial: number;
  maximum: number | null;
}

export interface WasmGlobalInfo {
  val_type: string;
  mutable: boolean;
}

export interface WasmInspectResponse {
  sha256: string;
  byte_length: number;
  valid: boolean;
  imports: WasmImportInfo[];
  exports: WasmExportInfo[];
  functions: WasmFunctionInfo[];
  memories: WasmMemoryInfo[];
  tables: WasmTableInfo[];
  globals: WasmGlobalInfo[];
  data_segments_count: number;
  wat_preview: string;
  wat_truncated: boolean;
}

export interface WasmTypedValue {
  type: "i32" | "i64" | "f32" | "f64";
  value: number | string;
}

export interface WasmRunRequest {
  export_name: string;
  args: WasmTypedValue[];
  fuel_limit: number;
}

export interface WasmRunResponse {
  ok: boolean;
  export_name: string;
  results: WasmTypedValue[];
  fuel_consumed: number;
  fuel_limit: number;
  trap: string | null;
}

export interface FlowNode {
  id: string;
  kind: "script" | "function" | "request" | "vm" | string;
  label: string;
  url?: string | null;
  meta: Record<string, unknown>;
}

export interface FlowEdge {
  from: string;
  to: string;
  kind: string;
}

export interface RequestLineage {
  request_id: number;
  url: string;
  method: string;
  invocation_id: number;
  script_urls: string[];
  stack: StackFrame[];
  redirect_chain: TrafficRedirect[];
  vm_event_seqs: number[];
}

export interface FlowResponse {
  nodes: FlowNode[];
  edges: FlowEdge[];
  lineages: RequestLineage[];
}

// --- M3 VM Dispatch & Linear Memory (vm-dispatch-v1.md) ---

export type ArmedSiteKind = "js_dispatch" | "wasm_br_table" | "wasm_call_indirect";

export interface ArmedSiteSpec {
  site_id?: number;
  kind: ArmedSiteKind;
  script_hash: string;
  bytecode_offset: number;
  label?: string;
  sample_budget?: number;
}

export interface VmObservation {
  sequence_number: number;
  monotonic_time_ns: number;
  event_type: string;
  tab_id: number;
  request_id?: number;
  invocation_id: number;
  site_id?: number;
  module_hash?: string | null;
  script_url?: string | null;
  func_index?: number | null;
  bytecode_offset?: number | null;
  dispatch_kind?: string | null;
  arm_selector?: number | null;
  table_index?: number | null;
  slot_index?: number | null;
  callee_func_index?: number | null;
  trap?: string | null;
  linked_request_ids?: number[];
  detail?: Record<string, unknown>;
  payload_utf8?: string | null;
}

export interface VmInvocationSummary {
  invocation_id: number;
  tab_id: number;
  started_ns: number;
  settled_ns: number | null;
  observation_count: number;
  request_ids: number[];
  module_hashes: string[];
  script_urls: string[];
  trapped: boolean;
}

export interface VmResponse {
  total: number;
  wasm_dispatch_enabled?: boolean;
  armed_sites?: ArmedSiteSpec[];
  observations: VmObservation[];
  invocations?: VmInvocationSummary[];
}

export interface ArmSitesRequest {
  sites: ArmedSiteSpec[];
  replace: boolean;
}

export interface ArmSitesResponse {
  ok: boolean;
  armed_count: number;
  forwarded_to_browser: boolean;
  sites: ArmedSiteSpec[];
}

export interface WasmMemoryReadRequest {
  tab_id: number;
  frame_id?: number;
  module_hash: string;
  instance_id?: number;
  memory_index?: number;
  offset: number;
  length: number;
}

export interface WasmMemoryReadResponse {
  ok: boolean;
  tab_id: number;
  module_hash: string;
  memory_index: number;
  offset: number;
  byte_length: number;
  data_hex: string;
  data_base64: string;
  total_memory_bytes: number;
}

// --- M3 Native Stealth Console (native-console-v1.md) ---

export interface ConsoleEvalRequest {
  tab_id: number;
  frame_id?: number | null;
  expression: string;
  await_promise?: boolean;
  timeout_ms?: number;
}

export interface ConsoleEvalEntry {
  id: string;
  timestamp_unix_ms: number;
  tab_id: number;
  frame_id: number | null;
  expression: string;
  ok: boolean;
  result_type: string;
  result_preview: string;
  result_json: unknown;
  error: string | null;
  duration_ms: number;
}

export interface ConsoleEvalResponse {
  entry: ConsoleEvalEntry;
}

export interface DocumentStartScript {
  id: string;
  origin: string;
  name: string;
  source: string;
  enabled: boolean;
  updated_at_unix_ms: number;
}

export interface DocumentStartRequest {
  action: "add" | "upsert" | "remove" | "clear";
  id?: string;
  origin?: string;
  name?: string;
  source?: string;
  enabled?: boolean;
}

export interface DocumentStartResponse {
  ok: boolean;
  forwarded_to_browser: boolean;
  scripts: DocumentStartScript[];
}

export interface ConsoleTranscriptResponse {
  session_id: string;
  active: boolean;
  control_connected: boolean;
  entries: ConsoleEvalEntry[];
  document_start_scripts: DocumentStartScript[];
}

// --- M4 Deterministic Recording (deterministic-recording-v1.md) ---

export interface RecordingKindCounts {
  branch: number;
  external_input: number;
  wasm_flow: number;
  host_return: number;
  memory_snapshot: number;
  stream_checkpoint: number;
}

export interface RecordingFileSummary {
  filename: string;
  byte_length: number;
  verified: boolean;
  verification_error: string | null;
  sha256: string;
  chunk_count: number;
  branch_chunks: number;
  input_chunks: number;
  wasm_flow_chunks: number;
  host_return_chunks: number;
  first_monotonic_ns: number;
  last_monotonic_ns: number;
  truncated: boolean;
}

export interface RecordingResponse {
  session_id: string;
  recording_mode: RecordingMode;
  enabled: boolean;
  all_verified: boolean;
  truncated_by_cap: boolean;
  total_files: number;
  total_bytes: number;
  total_chunks: number;
  dropped_chunks: number;
  sequence_gaps: number;
  kind_counts: RecordingKindCounts;
  files: RecordingFileSummary[];
  errors: string[];
}

// --- M4 Opt-In Pausing Native Debugger (pausing-debugger-v1.md) ---

export interface DebuggerPausedLocation {
  url: string;
  line: number;
  column: number;
  reason: string;
}

export interface DebuggerCallFrame {
  function_name: string;
  url: string;
  line: number;
  column: number;
  locals_preview?: Record<string, unknown> | null;
}

export interface DebuggerBreakpoint {
  id: string;
  url: string;
  line: number;
  column: number;
  condition: string | null;
  enabled: boolean;
}

export interface DebuggerStatusResponse {
  enabled: boolean;
  active: boolean;
  state: "running" | "paused" | string;
  tab_id: number;
  paused_location: DebuggerPausedLocation | null;
  call_frames: DebuggerCallFrame[];
  breakpoints: DebuggerBreakpoint[];
}

export interface DebuggerBreakpointRequest {
  action: "set" | "remove";
  tab_id: number;
  id?: string;
  script_sha256?: string;
  url?: string;
  line?: number;
  column?: number;
  condition?: string | null;
}

export interface DebuggerBreakpointResponse {
  ok: boolean;
  breakpoint: DebuggerBreakpoint | null;
  breakpoints: DebuggerBreakpoint[];
}

export interface DebuggerResumeResponse {
  ok: boolean;
  state: string;
}

export interface DebuggerStepRequest {
  tab_id: number;
  mode: "over" | "into" | "out";
}

export interface DebuggerStepResponse {
  ok: boolean;
  mode: "over" | "into" | "out";
  state: string;
  paused_location: DebuggerPausedLocation | null;
  call_frames: DebuggerCallFrame[];
}

export interface BackendDetection {
  rule_id: string;
  name: string;
  category: string;
  confidence: "high" | "medium" | "low" | string;
  matched_signals: string[];
  evidence_request_ids: number[];
  evidence_event_seqs: number[];
}

export interface ApiRouteDiscovery {
  host: string;
  method: string;
  path_pattern: string;
  hit_count: number;
  status_codes: number[];
  sample_request_ids: number[];
}

export interface BackendAnalysisResponse {
  detections: BackendDetection[];
  api_routes: ApiRouteDiscovery[];
}

export interface RawEvidenceEvent {
  schema?: string;
  id?: number;
  session_id: number;
  process_id: number;
  thread_id?: number;
  stream_id: number;
  sequence_number: number;
  monotonic_time_ns: number;
  category: string;
  event_type: string;
  tab_id: number;
  navigation_id?: number;
  frame_id?: number;
  request_id: number;
  artifact_id: number;
  parent_event_id?: number;
  invocation_id?: number;
  status_code?: number;
  error_code?: number;
  site_id?: number;
  flags?: number;
  payload_utf8?: string | null;
  payload_hex?: string | null;
  [key: string]: unknown;
}

export interface EvidenceResponse {
  total: number;
  offset: number;
  limit: number;
  events: RawEvidenceEvent[];
}

export interface NotebookNote {
  id: string;
  title: string;
  markdown: string;
  pinned_request_ids: number[];
  pinned_event_seqs: number[];
  pinned_artifact_sha256s: string[];
}

export interface NotebookDocument {
  version: number;
  updated_at_unix_ms: number;
  notes: NotebookNote[];
}

export interface CollectionItem {
  id: string;
  name: string;
  method: string;
  url: string;
  headers: NameValuePair[];
  body: string;
  source_request_id: number | null;
  notes: string;
}

export interface CollectionDocument {
  version: number;
  updated_at_unix_ms: number;
  items: CollectionItem[];
}

export interface SidecarInventory {
  backend: string | null;
  broker: string | null;
  artifact_receiver: string | null;
  deob: string | null;
  recorder: string | null;
  mcp: string | null;
  browser: string | null;
  bin_dir: string | null;
}

export interface BackendConnectionInfo {
  status: "running" | "stopped" | "unavailable";
  base_url: string | null;
  token: string | null;
  port: number | null;
  pid: number | null;
  sessions_dir: string;
  binary_path: string | null;
  sidecars?: SidecarInventory;
  error: string | null;
}

export interface SaveExportResult {
  saved: boolean;
  path: string | null;
  bytes_written: number;
}
