use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use foxtrace_deob::{
    DEFAULT_MAX_INPUT_BYTES, DeobOptions, VmLiftMode, VmTraceLiftRequest, VmTraceLiftResult,
    VmTraceOp, VmTraceStep, analyze_js_bytes, lift_vm_dispatch_trace,
};
use foxtrace_proto::artifact::{ArtifactKind, ArtifactManifestEntry};
use foxtrace_proto::control::{
    ArmedSiteKind, ArmedSiteSpec, ControlCommand, MAX_ARMED_SITES, MAX_CAPTURE_STACK_TOP,
    MAX_WASM_MEMORY_READ_BYTES, MAX_WATCH_FRAME_SLOTS,
};
use foxtrace_proto::event::{EventFlags, EventType, StoredEvent};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::error::ApiError;
use crate::security::{atomic_write_json, validate_sha256};
use crate::sources::is_browser_internal_source_url;
use crate::store::{
    collect_manifest_source_urls, index_manifest_by_id, load_interned_script_url, load_manifest,
    load_session_events, parse_truncated_json_string_field, read_blob_bytes, read_session_meta,
    resolve_unique_url_prefix,
};
use crate::supervisor::{ControlTarget, send_control_command};
use crate::traffic::aggregate_requests_with_aliases;

const MAX_API_ARMED_SITES: usize = 256;
const MAX_VM_SAMPLE_ARTIFACT_BYTES: usize = 256 * 1024;
const MAX_LIFT_TRACE_STEPS: usize = 50_000;

#[derive(Debug, Clone, Default, Deserialize)]
pub struct VmQuery {
    pub dispatch_kind: Option<String>,
    pub module_hash: Option<String>,
    pub invocation_id: Option<u64>,
    pub tab_id: Option<u32>,
    #[serde(default)]
    pub include_internal: bool,
    pub offset: Option<usize>,
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArmedSiteEntry {
    #[serde(default)]
    pub site_id: u32,
    #[serde(default = "default_site_kind")]
    pub kind: ArmedSiteKind,
    #[serde(alias = "script_sha256")]
    pub script_hash: String,
    pub bytecode_offset: u32,
    #[serde(default)]
    pub label: String,
    #[serde(default = "default_sample_budget")]
    pub sample_budget: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub watch_frame_slots: Vec<u16>,
    #[serde(default)]
    pub capture_stack_top: u8,
}

fn default_site_kind() -> ArmedSiteKind {
    ArmedSiteKind::JsDispatch
}

fn default_sample_budget() -> u32 {
    1_024
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VmObservationItem {
    pub sequence_number: u64,
    pub monotonic_time_ns: u64,
    pub event_type: EventType,
    pub tab_id: u32,
    pub request_id: u64,
    pub invocation_id: u64,
    pub site_id: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub module_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub script_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub func_index: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytecode_offset: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dispatch_kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arm_selector: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub table_index: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub slot_index: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub callee_func_index: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trap: Option<String>,
    pub linked_request_ids: Vec<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame_locals: Option<BTreeMap<String, Value>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stack_top: Vec<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<Value>,
    pub payload_utf8: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VmInvocationSummary {
    pub invocation_id: u64,
    pub tab_id: u32,
    pub started_ns: u64,
    pub settled_ns: u64,
    pub observation_count: usize,
    pub request_ids: Vec<u64>,
    pub module_hashes: Vec<String>,
    pub script_urls: Vec<String>,
    pub trapped: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VmObservationsResponse {
    pub total: usize,
    pub total_invocations: usize,
    pub wasm_dispatch_enabled: bool,
    pub armed_sites: Vec<ArmedSiteEntry>,
    pub observations: Vec<VmObservationItem>,
    pub invocations: Vec<VmInvocationSummary>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ArmSiteInput {
    #[serde(default)]
    pub site_id: Option<u32>,
    #[serde(default = "default_site_kind")]
    pub kind: ArmedSiteKind,
    #[serde(alias = "script_sha256")]
    pub script_hash: String,
    pub bytecode_offset: u32,
    #[serde(default)]
    pub label: String,
    #[serde(default = "default_sample_budget")]
    pub sample_budget: u32,
    #[serde(default)]
    pub watch_frame_slots: Vec<u16>,
    #[serde(default)]
    pub capture_stack_top: u8,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ArmSitesRequest {
    pub sites: Vec<ArmSiteInput>,
    #[serde(default = "default_true")]
    pub replace: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArmSitesResponse {
    pub ok: bool,
    pub armed_count: usize,
    pub forwarded_to_browser: bool,
    pub sites: Vec<ArmedSiteEntry>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct WasmMemoryRequest {
    pub tab_id: u32,
    #[serde(default)]
    pub frame_id: u64,
    #[serde(alias = "module_sha256")]
    pub module_hash: String,
    #[serde(default)]
    pub instance_id: u64,
    #[serde(default)]
    pub memory_index: u32,
    pub offset: u64,
    pub length: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WasmMemoryResponse {
    pub ok: bool,
    pub tab_id: u32,
    pub module_hash: String,
    pub memory_index: u32,
    pub offset: u64,
    pub byte_length: usize,
    pub data_hex: String,
    pub data_base64: String,
    pub total_memory_bytes: u64,
}

fn armed_sites_path(session_dir: &Path) -> std::path::PathBuf {
    session_dir.join("derived").join("armed_sites.json")
}

pub fn load_armed_sites(session_dir: &Path) -> Vec<ArmedSiteEntry> {
    fs::read_to_string(armed_sites_path(session_dir))
        .ok()
        .and_then(|s| serde_json::from_str::<Vec<ArmedSiteEntry>>(&s).ok())
        .unwrap_or_default()
}

#[derive(Default)]
struct InvAcc {
    tab_id: u32,
    started_ns: u64,
    settled_ns: u64,
    observation_count: usize,
    request_ids: BTreeSet<u64>,
    module_hashes: BTreeSet<String>,
    script_urls: BTreeSet<String>,
    trapped: bool,
}

fn normalize_dispatch_kind(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "br_table" | "wasm_br_table" => "br_table".to_owned(),
        "call_indirect" | "wasm_call_indirect" => "call_indirect".to_owned(),
        "trap" | "wasm_trap" | "wasm_execution_outcome" => "wasm_trap".to_owned(),
        "js" | "js_dispatch" | "js_dispatch_observation" => "js_dispatch".to_owned(),
        "dynamic_code" | "dynamic_code_evaluated" => "dynamic_code_evaluated".to_owned(),
        other => other.to_owned(),
    }
}

fn infer_dispatch_kind(event_type: EventType, parsed: Option<&Value>) -> String {
    if let Some(kind) = parsed
        .and_then(|v| v.get("dispatch_kind").or_else(|| v.get("kind")))
        .and_then(Value::as_str)
        && !kind.is_empty()
        && event_type != EventType::DynamicCodeEvaluated
    {
        return normalize_dispatch_kind(kind);
    }
    match event_type {
        EventType::WasmDispatchObservation => {
            if parsed.and_then(|v| v.get("table_index")).is_some()
                || parsed.and_then(|v| v.get("slot_index")).is_some()
                || parsed.and_then(|v| v.get("callee_func_index")).is_some()
            {
                "call_indirect".to_owned()
            } else {
                "br_table".to_owned()
            }
        }
        EventType::WasmExecutionOutcome => "wasm_trap".to_owned(),
        EventType::JsDispatchObservation => "js_dispatch".to_owned(),
        EventType::DynamicCodeEvaluated => "dynamic_code_evaluated".to_owned(),
        _ => "invocation".to_owned(),
    }
}

fn load_vm_overflow_json(
    session_dir: &Path,
    artifact_id: u64,
    expected_kind: &str,
    manifest_by_id: &HashMap<u64, ArtifactManifestEntry>,
    cache: &mut HashMap<String, Option<Value>>,
) -> Option<Value> {
    if artifact_id == 0 {
        return None;
    }
    let entry = manifest_by_id.get(&artifact_id)?;
    if entry.kind != ArtifactKind::Unknown {
        return None;
    }
    let meta_kind = entry
        .metadata
        .as_ref()
        .and_then(|m| m.get("kind"))
        .and_then(Value::as_str);
    if meta_kind != Some(expected_kind) {
        return None;
    }
    if let Some(cached) = cache.get(&entry.sha256) {
        return cached.clone();
    }
    let loaded = match read_blob_bytes(session_dir, &entry.sha256, MAX_VM_SAMPLE_ARTIFACT_BYTES) {
        Ok((bytes, false)) => serde_json::from_slice::<Value>(&bytes).ok(),
        _ => None,
    };
    cache.insert(entry.sha256.clone(), loaded.clone());
    loaded
}

fn extract_frame_locals(parsed: Option<&Value>) -> Option<BTreeMap<String, Value>> {
    let obj = parsed?.get("locals")?.as_object()?;
    if obj.is_empty() {
        return None;
    }
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        out.insert(k.clone(), v.clone());
    }
    Some(out)
}

fn extract_stack_top(parsed: Option<&Value>) -> Vec<Value> {
    parsed
        .and_then(|v| v.get("stack"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
}

pub(crate) fn is_internal_vm_url(url: &str) -> bool {
    let trimmed = url.trim();
    trimmed.eq_ignore_ascii_case("self-hosted") || is_browser_internal_source_url(trimmed)
}

fn hydrate_vm_script_url(
    session_dir: &Path,
    ev: &StoredEvent,
    parsed: Option<&Value>,
    manifest_by_id: &HashMap<u64, foxtrace_proto::artifact::ArtifactManifestEntry>,
    full_source_urls: &[String],
    url_cache: &mut HashMap<String, Option<String>>,
) -> Option<String> {
    if let Some(full) =
        load_interned_script_url(session_dir, ev.artifact_id, manifest_by_id, url_cache)
    {
        return Some(full);
    }
    let payload = ev.payload_utf8.as_deref();
    let raw_url = parsed
        .and_then(|v| v.get("script_url").or_else(|| v.get("url")))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .or_else(|| {
            payload.and_then(|p| {
                parse_truncated_json_string_field(p, "script_url")
                    .or_else(|| parse_truncated_json_string_field(p, "url"))
            })
        })?;
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return None;
    }
    let looks_truncated =
        (80..=98).contains(&trimmed.len()) || (ev.flags & EventFlags::PAYLOAD_TRUNCATED) != 0;
    if looks_truncated
        && let Some(expanded) = resolve_unique_url_prefix(trimmed, full_source_urls)
    {
        return Some(expanded);
    }
    Some(trimmed.to_owned())
}

pub fn query_vm(
    session_dir: &Path,
    session_id: &str,
    query: &VmQuery,
) -> Result<VmObservationsResponse, ApiError> {
    let meta = read_session_meta(session_dir, session_id);
    let events = load_session_events(session_dir)?;
    let manifest = load_manifest(session_dir)?;
    let manifest_by_id = index_manifest_by_id(&manifest);
    let armed_sites = load_armed_sites(session_dir);

    let (_, req_aliases) =
        aggregate_requests_with_aliases(session_dir, &events, &manifest_by_id);
    let mut url_cache: HashMap<String, Option<String>> = HashMap::new();
    let full_source_urls = collect_manifest_source_urls(session_dir, &manifest, &mut url_cache);

    // Correlate invocation_id -> canonical request_id across all events (resolving aliases).
    let mut inv_requests: BTreeMap<u64, BTreeSet<u64>> = BTreeMap::new();
    for ev in &events {
        if ev.invocation_id != 0 && ev.request_id != 0 {
            let canonical_req = req_aliases
                .get(&ev.request_id)
                .copied()
                .unwrap_or(ev.request_id);
            inv_requests
                .entry(ev.invocation_id)
                .or_default()
                .insert(canonical_req);
        }
    }

    let mut inv_map: BTreeMap<u64, InvAcc> = BTreeMap::new();
    let mut all_obs = Vec::new();
    let mut overflow_cache: HashMap<String, Option<Value>> = HashMap::new();

    for ev in events {
        if !matches!(
            ev.event_type,
            EventType::WasmDispatchObservation
                | EventType::WasmExecutionOutcome
                | EventType::JsDispatchObservation
                | EventType::JsInvocationStart
                | EventType::JsInvocationSettle
                | EventType::JsInvocationRequest
                | EventType::DynamicCodeEvaluated
        ) {
            continue;
        }

        let hydrated_overflow = match ev.event_type {
            EventType::JsDispatchObservation => load_vm_overflow_json(
                session_dir,
                ev.artifact_id,
                "js_dispatch_sample",
                &manifest_by_id,
                &mut overflow_cache,
            ),
            EventType::DynamicCodeEvaluated => load_vm_overflow_json(
                session_dir,
                ev.artifact_id,
                "dynamic_code_evaluated",
                &manifest_by_id,
                &mut overflow_cache,
            ),
            _ => None,
        };
        let parsed = hydrated_overflow.or_else(|| {
            ev.payload_utf8
                .as_deref()
                .and_then(|s| serde_json::from_str::<Value>(s).ok())
        });
        let module_hash = parsed
            .as_ref()
            .and_then(|v| {
                v.get("module_hash")
                    .or_else(|| v.get("module_sha256"))
                    .or_else(|| v.get("script_sha256"))
                    .or_else(|| v.get("child_script_sha256"))
                    .or_else(|| v.get("parent_script_sha256"))
            })
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let script_url = hydrate_vm_script_url(
            session_dir,
            &ev,
            parsed.as_ref(),
            &manifest_by_id,
            &full_source_urls,
            &mut url_cache,
        );
        let dispatch_kind = infer_dispatch_kind(ev.event_type, parsed.as_ref());
        let trap = parsed
            .as_ref()
            .and_then(|v| v.get("trap"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        let frame_locals = extract_frame_locals(parsed.as_ref());
        let stack_top = extract_stack_top(parsed.as_ref());

        let canonical_ev_req = if ev.request_id != 0 {
            req_aliases
                .get(&ev.request_id)
                .copied()
                .unwrap_or(ev.request_id)
        } else {
            0
        };
        let mut linked_reqs: BTreeSet<u64> = BTreeSet::new();
        if canonical_ev_req != 0 {
            linked_reqs.insert(canonical_ev_req);
        }
        if ev.invocation_id != 0
            && let Some(rset) = inv_requests.get(&ev.invocation_id)
        {
            linked_reqs.extend(rset.iter().copied());
        }

        if ev.invocation_id != 0 {
            let acc = inv_map.entry(ev.invocation_id).or_default();
            if acc.tab_id == 0 {
                acc.tab_id = ev.tab_id;
            }
            if acc.started_ns == 0 || ev.monotonic_time_ns < acc.started_ns {
                acc.started_ns = ev.monotonic_time_ns;
            }
            if ev.monotonic_time_ns > acc.settled_ns {
                acc.settled_ns = ev.monotonic_time_ns;
            }
            acc.observation_count += 1;
            acc.request_ids.extend(linked_reqs.iter().copied());
            if let Some(mh) = &module_hash {
                acc.module_hashes.insert(mh.clone());
            }
            if let Some(su) = &script_url {
                acc.script_urls.insert(su.clone());
            }
            if trap.is_some() {
                acc.trapped = true;
            }
        }

        let item = VmObservationItem {
            sequence_number: ev.sequence_number,
            monotonic_time_ns: ev.monotonic_time_ns,
            event_type: ev.event_type,
            tab_id: ev.tab_id,
            request_id: canonical_ev_req,
            invocation_id: ev.invocation_id,
            site_id: ev.site_id,
            module_hash,
            script_url,
            func_index: parsed
                .as_ref()
                .and_then(|v| v.get("func_index").and_then(Value::as_u64)),
            bytecode_offset: parsed.as_ref().and_then(|v| {
                v.get("bytecode_offset")
                    .or_else(|| v.get("parent_bytecode_offset"))
                    .and_then(Value::as_u64)
            }),
            dispatch_kind: Some(dispatch_kind),
            arm_selector: parsed
                .as_ref()
                .and_then(|v| v.get("arm_selector").and_then(Value::as_i64)),
            table_index: parsed
                .as_ref()
                .and_then(|v| v.get("table_index").and_then(Value::as_u64)),
            slot_index: parsed
                .as_ref()
                .and_then(|v| v.get("slot_index").and_then(Value::as_u64)),
            callee_func_index: parsed
                .as_ref()
                .and_then(|v| v.get("callee_func_index").and_then(Value::as_u64)),
            trap,
            linked_request_ids: linked_reqs.into_iter().collect(),
            frame_locals,
            stack_top,
            detail: parsed,
            payload_utf8: ev.payload_utf8,
        };
        all_obs.push(item);
    }

    // Identify purely internal invocations (only browser-internal/self-hosted script_urls,
    // no Wasm module hashes, no linked page requests) so settle/child events filter cleanly too.
    let internal_inv_ids: HashSet<u64> = inv_map
        .iter()
        .filter(|(_, acc)| {
            !acc.script_urls.is_empty()
                && acc.script_urls.iter().all(|u| is_internal_vm_url(u))
                && acc.module_hashes.is_empty()
                && acc.request_ids.is_empty()
        })
        .map(|(&inv_id, _)| inv_id)
        .collect();

    let kind_filter = query
        .dispatch_kind
        .as_deref()
        .map(normalize_dispatch_kind)
        .filter(|s| !s.is_empty());
    let mod_filter = query.module_hash.as_deref().map(str::to_ascii_lowercase);

    let filtered: Vec<VmObservationItem> = all_obs
        .into_iter()
        .filter(|obs| {
            if !query.include_internal {
                if obs
                    .script_url
                    .as_deref()
                    .is_some_and(is_internal_vm_url)
                {
                    return false;
                }
                if obs.invocation_id != 0 && internal_inv_ids.contains(&obs.invocation_id) {
                    return false;
                }
            }
            if let Some(kf) = &kind_filter
                && obs
                    .dispatch_kind
                    .as_deref()
                    .map(normalize_dispatch_kind)
                    .as_deref()
                    != Some(kf.as_str())
            {
                return false;
            }
            if let Some(mf) = &mod_filter
                && !mf.is_empty()
                && obs
                    .module_hash
                    .as_deref()
                    .map(str::to_ascii_lowercase)
                    .as_deref()
                    != Some(mf.as_str())
            {
                return false;
            }
            if let Some(inv_id) = query.invocation_id
                && obs.invocation_id != inv_id
            {
                return false;
            }
            if let Some(tid) = query.tab_id
                && obs.tab_id != tid
            {
                return false;
            }
            true
        })
        .collect();

    let matched_inv_ids: HashSet<u64> = filtered
        .iter()
        .filter(|obs| obs.invocation_id != 0)
        .map(|obs| obs.invocation_id)
        .collect();

    let total = filtered.len();
    let offset = query.offset.unwrap_or(0).min(total);
    let limit = query.limit.unwrap_or(200).clamp(1, 1000);
    let observations = filtered.into_iter().skip(offset).take(limit).collect();

    let mut filtered_invocations: Vec<VmInvocationSummary> = inv_map
        .into_iter()
        .filter(|(inv_id, acc)| {
            if !query.include_internal && internal_inv_ids.contains(inv_id) {
                return false;
            }
            if let Some(want_inv) = query.invocation_id
                && *inv_id != want_inv
            {
                return false;
            }
            if let Some(want_tab) = query.tab_id
                && acc.tab_id != want_tab
            {
                return false;
            }
            if let Some(mf) = &mod_filter
                && !mf.is_empty()
                && !acc
                    .module_hashes
                    .iter()
                    .any(|h| h.eq_ignore_ascii_case(mf))
            {
                return false;
            }
            kind_filter.is_none() || matched_inv_ids.contains(inv_id)
        })
        .map(|(invocation_id, acc)| {
            let script_urls = if query.include_internal {
                acc.script_urls.into_iter().collect()
            } else {
                acc.script_urls
                    .into_iter()
                    .filter(|u| !is_internal_vm_url(u))
                    .collect()
            };
            VmInvocationSummary {
                invocation_id,
                tab_id: acc.tab_id,
                started_ns: acc.started_ns,
                settled_ns: acc.settled_ns,
                observation_count: acc.observation_count,
                request_ids: acc.request_ids.into_iter().collect(),
                module_hashes: acc.module_hashes.into_iter().collect(),
                script_urls,
                trapped: acc.trapped,
            }
        })
        .collect();

    let total_invocations = filtered_invocations.len();
    if query.invocation_id.is_none() && filtered_invocations.len() > limit {
        filtered_invocations.truncate(limit);
    }

    Ok(VmObservationsResponse {
        total,
        total_invocations,
        wasm_dispatch_enabled: meta.wasm_dispatch,
        armed_sites,
        observations,
        invocations: filtered_invocations,
    })
}

pub async fn arm_dispatch_sites(
    session_dir: &Path,
    session_id: &str,
    req: &ArmSitesRequest,
    control: Option<&ControlTarget>,
) -> Result<ArmSitesResponse, ApiError> {
    let meta = read_session_meta(session_dir, session_id);

    let mut merged = if req.replace {
        Vec::new()
    } else {
        load_armed_sites(session_dir)
    };

    let mut next_site_id: u32 = merged
        .iter()
        .map(|s| s.site_id)
        .max()
        .map_or(1, |m| m.saturating_add(1));

    for raw in &req.sites {
        validate_sha256(&raw.script_hash)?;
        if raw.watch_frame_slots.len() > MAX_WATCH_FRAME_SLOTS {
            return Err(ApiError::BadRequest(format!(
                "watch_frame_slots length {} exceeds maximum {MAX_WATCH_FRAME_SLOTS}",
                raw.watch_frame_slots.len()
            )));
        }
        if raw.capture_stack_top > MAX_CAPTURE_STACK_TOP {
            return Err(ApiError::BadRequest(format!(
                "capture_stack_top {} exceeds maximum {MAX_CAPTURE_STACK_TOP}",
                raw.capture_stack_top
            )));
        }
        let site_id = match raw.site_id {
            Some(explicit) => explicit,
            None => {
                let assigned = next_site_id;
                next_site_id = next_site_id.saturating_add(1);
                assigned
            }
        };
        if (site_id as usize) >= MAX_ARMED_SITES {
            return Err(ApiError::BadRequest(format!(
                "site_id {site_id} exceeds maximum {}",
                MAX_ARMED_SITES - 1
            )));
        }
        merged.push(ArmedSiteEntry {
            site_id,
            kind: raw.kind,
            script_hash: raw.script_hash.clone(),
            bytecode_offset: raw.bytecode_offset,
            label: raw.label.clone(),
            sample_budget: raw.sample_budget.clamp(1, 100_000),
            watch_frame_slots: raw.watch_frame_slots.clone(),
            capture_stack_top: raw.capture_stack_top,
        });
    }

    // M7 WP4 hot-arming: allow JsDispatch-only sites even when wasm_dispatch == false.
    // WasmBrTable / WasmCallIndirect remain strictly gated behind wasm_dispatch == true.
    let needs_wasm = merged.iter().any(|s| {
        matches!(
            s.kind,
            ArmedSiteKind::WasmBrTable | ArmedSiteKind::WasmCallIndirect
        )
    });
    if !meta.wasm_dispatch && needs_wasm {
        return Err(ApiError::Conflict(
            "wasm_dispatch is not enabled for this session; launch with wasm_dispatch=true to arm Wasm sites (JsDispatch hot-arming is allowed without it)"
                .to_owned(),
        ));
    }

    if merged.len() > MAX_API_ARMED_SITES {
        return Err(ApiError::BadRequest(format!(
            "armed sites count {} exceeds maximum {MAX_API_ARMED_SITES}",
            merged.len()
        )));
    }

    let mut forwarded = false;
    if let Some(target) = control {
        let specs: Vec<ArmedSiteSpec> = merged
            .iter()
            .map(|s| ArmedSiteSpec {
                site_id: s.site_id,
                kind: s.kind,
                script_sha256: s.script_hash.clone(),
                bytecode_offset: s.bytecode_offset,
                sample_budget: s.sample_budget,
                watch_frame_slots: s.watch_frame_slots.clone(),
                capture_stack_top: s.capture_stack_top,
            })
            .collect();
        // Always send `replace: true` because `specs` is the full authoritative merged set.
        let cmd = ControlCommand::UpdateArmedSites {
            sites: specs,
            replace: true,
        };
        let _resp = send_control_command(target, cmd, Duration::from_secs(5)).await?;
        forwarded = true;
    }

    atomic_write_json(&armed_sites_path(session_dir), &merged)?;

    Ok(ArmSitesResponse {
        ok: true,
        armed_count: merged.len(),
        forwarded_to_browser: forwarded,
        sites: merged,
    })
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct LiftVmTraceRequest {
    #[serde(alias = "sha256", alias = "script_hash")]
    pub script_sha256: String,
    #[serde(default)]
    pub invocation_id: Option<u64>,
    #[serde(default)]
    pub site_id: Option<u32>,
    #[serde(default)]
    pub mode: Option<VmLiftMode>,
    #[serde(default)]
    pub max_steps: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiftVmTraceResponse {
    pub script_sha256: String,
    pub dispatchers_detected: usize,
    pub matched_observations: usize,
    #[serde(flatten)]
    pub result: VmTraceLiftResult,
}

fn value_as_i64(v: &Value) -> Option<i64> {
    if let Some(i) = v.as_i64() {
        return Some(i);
    }
    if let Some(u) = v.as_u64() {
        return i64::try_from(u).ok();
    }
    if let Some(f) = v.as_f64()
        && f.is_finite()
        && f.fract() == 0.0
    {
        return Some(f as i64);
    }
    None
}

fn format_observed_val(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// Lifts captured WP4 `JsDispatchObservation` events and/or WP1 static dispatcher ASTs
/// into readable, effect-folded JavaScript via `foxtrace_deob::lift_vm_dispatch_trace` (WP5).
pub fn lift_vm_dispatch_trace_for_session(
    session_dir: &Path,
    req: &LiftVmTraceRequest,
) -> Result<LiftVmTraceResponse, ApiError> {
    validate_sha256(&req.script_sha256)?;
    let (bytes, truncated) =
        read_blob_bytes(session_dir, &req.script_sha256, DEFAULT_MAX_INPUT_BYTES)?;
    if truncated {
        return Err(ApiError::PayloadTooLarge(
            "script artifact exceeds maximum VM lift size limit".to_owned(),
        ));
    }
    let source_utf8 = String::from_utf8(bytes).map_err(|_| {
        ApiError::Unprocessable("target script artifact is not valid UTF-8 JavaScript".to_owned())
    })?;

    let fast_opts = DeobOptions {
        pretty_only: true,
        include_offset_map: false,
        source_filename: format!("{}.js", &req.script_sha256[..8]),
        ..DeobOptions::default()
    };
    let facts_out = analyze_js_bytes(source_utf8.as_bytes(), &fast_opts)
        .map_err(|e| ApiError::Unprocessable(format!("failed to parse target JS source: {e}")))?;
    let dispatchers_detected = facts_out.facts.vm_dispatchers.len();

    let events = load_session_events(session_dir)?;
    let manifest = load_manifest(session_dir)?;
    let manifest_by_id = index_manifest_by_id(&manifest);
    let armed_sites = load_armed_sites(session_dir);
    let armed_site_ids_for_script: HashSet<u32> = armed_sites
        .iter()
        .filter(|s| s.script_hash.eq_ignore_ascii_case(&req.script_sha256))
        .map(|s| s.site_id)
        .collect();

    let max_steps = req
        .max_steps
        .unwrap_or(MAX_LIFT_TRACE_STEPS)
        .clamp(1, MAX_LIFT_TRACE_STEPS);

    let mut overflow_cache: HashMap<String, Option<Value>> = HashMap::new();
    let mut trace: Vec<VmTraceStep> = Vec::new();

    for ev in &events {
        if ev.event_type != EventType::JsDispatchObservation {
            continue;
        }
        if let Some(want_inv) = req.invocation_id
            && ev.invocation_id != want_inv
        {
            continue;
        }
        if let Some(want_site) = req.site_id
            && ev.site_id != want_site
        {
            continue;
        }

        let parsed = load_vm_overflow_json(
            session_dir,
            ev.artifact_id,
            "js_dispatch_sample",
            &manifest_by_id,
            &mut overflow_cache,
        )
        .or_else(|| {
            ev.payload_utf8
                .as_deref()
                .and_then(|s| serde_json::from_str::<Value>(s).ok())
        });

        let ev_sha = parsed
            .as_ref()
            .and_then(|v| {
                v.get("module_hash")
                    .or_else(|| v.get("script_sha256"))
                    .or_else(|| v.get("module_sha256"))
            })
            .and_then(Value::as_str);

        let matches_script = match ev_sha {
            Some(sha) => sha.eq_ignore_ascii_case(&req.script_sha256),
            None => {
                (ev.site_id != 0 && armed_site_ids_for_script.contains(&ev.site_id))
                    || req.site_id.is_some()
                    || req.invocation_id.is_some()
            }
        };
        if !matches_script {
            continue;
        }

        let locals_map = extract_frame_locals(parsed.as_ref());
        let mut sorted_locals: Vec<(u32, String, &Value)> = Vec::new();
        if let Some(ref map) = locals_map {
            for (k, v) in map {
                let slot_num = k.parse::<u32>().unwrap_or(u32::MAX);
                sorted_locals.push((slot_num, k.clone(), v));
            }
            sorted_locals.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        }

        let stack_vals = extract_stack_top(parsed.as_ref());
        let bytecode_offset = parsed
            .as_ref()
            .and_then(|v| v.get("bytecode_offset").and_then(Value::as_u64))
            .unwrap_or(0);
        let arm_selector = parsed
            .as_ref()
            .and_then(|v| v.get("arm_selector").and_then(Value::as_i64));

        let virtual_pc = parsed
            .as_ref()
            .and_then(|v| v.get("virtual_pc").and_then(value_as_i64))
            .or_else(|| sorted_locals.first().and_then(|(_, _, v)| value_as_i64(v)))
            .unwrap_or(bytecode_offset as i64);

        let virtual_opcode = parsed
            .as_ref()
            .and_then(|v| v.get("virtual_opcode").and_then(value_as_i64))
            .or(arm_selector)
            .or_else(|| sorted_locals.get(1).and_then(|(_, _, v)| value_as_i64(v)))
            .or_else(|| stack_vals.first().and_then(value_as_i64))
            .unwrap_or(0);

        let frame_slots: Vec<String> = sorted_locals
            .iter()
            .map(|(_, _, v)| format_observed_val(v))
            .collect();
        let stack_top: Vec<String> = stack_vals.iter().map(format_observed_val).collect();
        let ops: Vec<VmTraceOp> = parsed
            .as_ref()
            .and_then(|v| v.get("ops"))
            .and_then(|o| serde_json::from_value::<Vec<VmTraceOp>>(o.clone()).ok())
            .unwrap_or_default();

        trace.push(VmTraceStep {
            step_index: trace.len() as u64,
            virtual_pc,
            virtual_opcode,
            frame_slots,
            stack_top,
            ops,
        });
        if trace.len() >= max_steps {
            break;
        }
    }

    let matched_observations = trace.len();
    let mode = req.mode.unwrap_or(if matched_observations > 0 {
        VmLiftMode::Hybrid
    } else {
        VmLiftMode::SymbolicHandlers
    });

    let lift_req = VmTraceLiftRequest {
        mode,
        function_name: Some(format!("lifted_vm_{}", &req.script_sha256[..8])),
        dispatcher_source: Some(source_utf8),
        trace,
        max_steps,
    };

    let result = lift_vm_dispatch_trace(&lift_req)
        .map_err(|e| ApiError::Unprocessable(format!("VM trace lifting failed: {e}")))?;

    Ok(LiftVmTraceResponse {
        script_sha256: req.script_sha256.clone(),
        dispatchers_detected,
        matched_observations,
        result,
    })
}

pub async fn read_wasm_memory(
    session_dir: &Path,
    session_id: &str,
    req: &WasmMemoryRequest,
    control: Option<&ControlTarget>,
) -> Result<WasmMemoryResponse, ApiError> {
    let meta = read_session_meta(session_dir, session_id);
    if !meta.wasm_dispatch {
        return Err(ApiError::Conflict(
            "wasm_dispatch is not enabled for this session".to_owned(),
        ));
    }
    validate_sha256(&req.module_hash)?;
    if req.length == 0 || req.length > MAX_WASM_MEMORY_READ_BYTES {
        return Err(ApiError::BadRequest(format!(
            "length {} out of bounds (must be 1..={MAX_WASM_MEMORY_READ_BYTES})",
            req.length
        )));
    }
    if req.offset.checked_add(u64::from(req.length)).is_none() {
        return Err(ApiError::BadRequest(
            "wasm memory offset + length overflows u64".to_owned(),
        ));
    }
    let target = control.ok_or_else(|| {
        ApiError::Conflict(
            "live control pipe is not connected for this session (session inactive)".to_owned(),
        )
    })?;

    let cmd = ControlCommand::ReadWasmMemory {
        tab_id: req.tab_id,
        frame_id: req.frame_id,
        module_sha256: req.module_hash.clone(),
        instance_id: req.instance_id,
        memory_index: req.memory_index,
        offset: req.offset,
        length: req.length,
    };
    let resp = send_control_command(target, cmd, Duration::from_secs(5)).await?;
    let payload = resp.payload.unwrap_or_else(|| json!({}));

    let bytes = if let Some(b64) = payload.get("data_base64").and_then(Value::as_str) {
        STANDARD
            .decode(b64)
            .map_err(|e| ApiError::Internal(format!("invalid base64 from control pipe: {e}")))?
    } else if let Some(h) = payload.get("data_hex").and_then(Value::as_str) {
        hex::decode(h)
            .map_err(|e| ApiError::Internal(format!("invalid hex from control pipe: {e}")))?
    } else {
        Vec::new()
    };

    if bytes.len() > MAX_WASM_MEMORY_READ_BYTES as usize {
        return Err(ApiError::PayloadTooLarge(
            "control pipe returned wasm memory exceeding 1 MiB cap".to_owned(),
        ));
    }

    let total_memory_bytes = payload
        .get("total_memory_bytes")
        .and_then(Value::as_u64)
        .unwrap_or((req.offset.saturating_add(bytes.len() as u64)).max(bytes.len() as u64));

    Ok(WasmMemoryResponse {
        ok: true,
        tab_id: req.tab_id,
        module_hash: req.module_hash.clone(),
        memory_index: req.memory_index,
        offset: req.offset,
        byte_length: bytes.len(),
        data_hex: hex::encode(&bytes),
        data_base64: STANDARD.encode(&bytes),
        total_memory_bytes,
    })
}
