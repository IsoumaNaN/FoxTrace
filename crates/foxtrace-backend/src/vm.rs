use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use foxtrace_proto::control::{
    ArmedSiteKind, ArmedSiteSpec, ControlCommand, MAX_ARMED_SITES, MAX_WASM_MEMORY_READ_BYTES,
};
use foxtrace_proto::event::EventType;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::error::ApiError;
use crate::security::{atomic_write_json, validate_sha256};
use crate::store::{load_session_events, read_session_meta};
use crate::supervisor::{ControlTarget, send_control_command};

const MAX_API_ARMED_SITES: usize = 256;

#[derive(Debug, Clone, Default, Deserialize)]
pub struct VmQuery {
    pub dispatch_kind: Option<String>,
    pub module_hash: Option<String>,
    pub invocation_id: Option<u64>,
    pub tab_id: Option<u32>,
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
        other => other.to_owned(),
    }
}

fn infer_dispatch_kind(event_type: EventType, parsed: Option<&Value>) -> String {
    if let Some(kind) = parsed
        .and_then(|v| v.get("dispatch_kind").or_else(|| v.get("kind")))
        .and_then(Value::as_str)
        && !kind.is_empty()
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
        _ => "invocation".to_owned(),
    }
}

pub fn query_vm(
    session_dir: &Path,
    session_id: &str,
    query: &VmQuery,
) -> Result<VmObservationsResponse, ApiError> {
    let meta = read_session_meta(session_dir, session_id);
    let events = load_session_events(session_dir)?;
    let armed_sites = load_armed_sites(session_dir);

    // Correlate invocation_id -> request_id across all events (Necko + JsInvocationRequest).
    let mut inv_requests: BTreeMap<u64, BTreeSet<u64>> = BTreeMap::new();
    for ev in &events {
        if ev.invocation_id != 0 && ev.request_id != 0 {
            inv_requests
                .entry(ev.invocation_id)
                .or_default()
                .insert(ev.request_id);
        }
    }

    let mut inv_map: BTreeMap<u64, InvAcc> = BTreeMap::new();
    let mut all_obs = Vec::new();

    for ev in events {
        if !matches!(
            ev.event_type,
            EventType::WasmDispatchObservation
                | EventType::WasmExecutionOutcome
                | EventType::JsDispatchObservation
                | EventType::JsInvocationStart
                | EventType::JsInvocationSettle
                | EventType::JsInvocationRequest
        ) {
            continue;
        }

        let parsed = ev
            .payload_utf8
            .as_deref()
            .and_then(|s| serde_json::from_str::<Value>(s).ok());
        let module_hash = parsed
            .as_ref()
            .and_then(|v| v.get("module_hash").or_else(|| v.get("module_sha256")))
            .and_then(Value::as_str)
            .map(str::to_owned);
        let script_url = parsed
            .as_ref()
            .and_then(|v| v.get("script_url").or_else(|| v.get("url")))
            .and_then(Value::as_str)
            .map(str::to_owned);
        let dispatch_kind = infer_dispatch_kind(ev.event_type, parsed.as_ref());
        let trap = parsed
            .as_ref()
            .and_then(|v| v.get("trap"))
            .and_then(Value::as_str)
            .map(str::to_owned);

        let mut linked_reqs: BTreeSet<u64> = BTreeSet::new();
        if ev.request_id != 0 {
            linked_reqs.insert(ev.request_id);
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
            request_id: ev.request_id,
            invocation_id: ev.invocation_id,
            site_id: ev.site_id,
            module_hash,
            script_url,
            func_index: parsed
                .as_ref()
                .and_then(|v| v.get("func_index").and_then(Value::as_u64)),
            bytecode_offset: parsed
                .as_ref()
                .and_then(|v| v.get("bytecode_offset").and_then(Value::as_u64)),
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
            detail: parsed,
            payload_utf8: ev.payload_utf8,
        };
        all_obs.push(item);
    }

    let kind_filter = query
        .dispatch_kind
        .as_deref()
        .map(normalize_dispatch_kind)
        .filter(|s| !s.is_empty());
    let mod_filter = query.module_hash.as_deref().map(str::to_ascii_lowercase);

    let filtered: Vec<VmObservationItem> = all_obs
        .into_iter()
        .filter(|obs| {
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

    let total = filtered.len();
    let offset = query.offset.unwrap_or(0).min(total);
    let limit = query.limit.unwrap_or(200).clamp(1, 1000);
    let observations = filtered.into_iter().skip(offset).take(limit).collect();

    let invocations = inv_map
        .into_iter()
        .map(|(invocation_id, acc)| VmInvocationSummary {
            invocation_id,
            tab_id: acc.tab_id,
            started_ns: acc.started_ns,
            settled_ns: acc.settled_ns,
            observation_count: acc.observation_count,
            request_ids: acc.request_ids.into_iter().collect(),
            module_hashes: acc.module_hashes.into_iter().collect(),
            script_urls: acc.script_urls.into_iter().collect(),
            trapped: acc.trapped,
        })
        .collect();

    Ok(VmObservationsResponse {
        total,
        wasm_dispatch_enabled: meta.wasm_dispatch,
        armed_sites,
        observations,
        invocations,
    })
}

pub async fn arm_dispatch_sites(
    session_dir: &Path,
    session_id: &str,
    req: &ArmSitesRequest,
    control: Option<&ControlTarget>,
) -> Result<ArmSitesResponse, ApiError> {
    let meta = read_session_meta(session_dir, session_id);
    if !meta.wasm_dispatch {
        return Err(ApiError::Conflict(
            "wasm_dispatch is not enabled for this session; launch with wasm_dispatch=true"
                .to_owned(),
        ));
    }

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
        });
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
