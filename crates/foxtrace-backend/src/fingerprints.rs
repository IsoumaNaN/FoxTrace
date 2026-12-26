use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

use foxtrace_proto::artifact::ArtifactKind;
use foxtrace_proto::event::{EventCategory, EventFlags, EventType};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::ApiError;
use crate::store::{
    collect_manifest_source_urls, index_manifest_by_id, load_interned_script_url, load_manifest,
    load_session_events, parse_truncated_json_string_field, resolve_unique_url_prefix,
};
use crate::vm::is_internal_vm_url;

pub const FP_FAMILIES: [&str; 8] = [
    "canvas",
    "web_gl",
    "web_audio",
    "navigator",
    "permissions",
    "storage",
    "web_rtc",
    "runtime",
];

#[derive(Debug, Clone, Default, Deserialize)]
pub struct FingerprintQuery {
    pub family: Option<String>,
    pub tab_id: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FingerprintOperation {
    pub site_id: u32,
    pub operation: String,
    pub count: usize,
    pub scripts: Vec<String>,
    pub sample_event_seqs: Vec<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FingerprintFamilySummary {
    pub family: String,
    pub hit_count: usize,
    pub unique_sites: usize,
    pub operations: Vec<FingerprintOperation>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FingerprintScriptSummary {
    pub script_url: String,
    pub hit_count: usize,
    pub families: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanvasArtifactItem {
    pub artifact_id: u64,
    pub creator_event_id: u64,
    pub sha256: String,
    pub byte_length: u64,
    pub blob_url: String,
    pub metadata: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FingerprintsResponse {
    pub total_hits: usize,
    pub families: Vec<FingerprintFamilySummary>,
    pub scripts: Vec<FingerprintScriptSummary>,
    pub canvas_artifacts: Vec<CanvasArtifactItem>,
}

fn category_to_family(cat: EventCategory) -> Option<&'static str> {
    match cat {
        EventCategory::Canvas => Some("canvas"),
        EventCategory::WebGl => Some("web_gl"),
        EventCategory::WebAudio => Some("web_audio"),
        EventCategory::Navigator => Some("navigator"),
        EventCategory::Permissions => Some("permissions"),
        EventCategory::Storage => Some("storage"),
        EventCategory::WebRtc => Some("web_rtc"),
        EventCategory::Runtime => Some("runtime"),
        _ => None,
    }
}

fn parse_op_and_script(payload: Option<&str>, site_id: u32) -> (String, Option<String>) {
    let Some(raw) = payload else {
        return (format!("site_{site_id}"), None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return (format!("site_{site_id}"), None);
    }
    if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
        let op = val
            .get("op")
            .or_else(|| val.get("operation"))
            .or_else(|| val.get("api"))
            .and_then(Value::as_str)
            .map(str::to_owned)
            .unwrap_or_else(|| format!("site_{site_id}"));
        let script = val
            .get("script")
            .or_else(|| val.get("script_url"))
            .or_else(|| val.get("url"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        return (op, script);
    }
    if trimmed.starts_with('{') {
        let op = parse_truncated_json_string_field(trimmed, "op")
            .or_else(|| parse_truncated_json_string_field(trimmed, "operation"))
            .or_else(|| parse_truncated_json_string_field(trimmed, "api"))
            .unwrap_or_else(|| format!("site_{site_id}"));
        let script = parse_truncated_json_string_field(trimmed, "script")
            .or_else(|| parse_truncated_json_string_field(trimmed, "script_url"))
            .or_else(|| parse_truncated_json_string_field(trimmed, "url"));
        return (op, script);
    }
    (trimmed.to_owned(), None)
}

fn expand_maybe_truncated_url(
    raw: &str,
    flags: u16,
    full_source_urls: &[String],
) -> String {
    let trimmed = raw.trim();
    let looks_truncated =
        (80..=98).contains(&trimmed.len()) || (flags & EventFlags::PAYLOAD_TRUNCATED) != 0;
    if looks_truncated
        && let Some(expanded) = resolve_unique_url_prefix(trimmed, full_source_urls)
    {
        return expanded;
    }
    trimmed.to_owned()
}

#[derive(Default)]
struct OpAcc {
    count: usize,
    scripts: BTreeSet<String>,
    seqs: Vec<u64>,
}

#[derive(Default)]
struct ScriptAcc {
    hit_count: usize,
    families: BTreeSet<String>,
}

pub fn query_fingerprints(
    session_dir: &Path,
    session_id: &str,
    query: &FingerprintQuery,
) -> Result<FingerprintsResponse, ApiError> {
    let events = load_session_events(session_dir)?;
    let manifest = load_manifest(session_dir)?;
    let manifest_by_id = index_manifest_by_id(&manifest);
    let mut url_cache: HashMap<String, Option<String>> = HashMap::new();
    let full_source_urls = collect_manifest_source_urls(session_dir, &manifest, &mut url_cache);

    // Pre-pass: build invocation_id -> non-internal hydrated script URLs for fallback attribution.
    let mut inv_scripts: HashMap<u64, BTreeSet<String>> = HashMap::new();
    for ev in &events {
        if ev.invocation_id == 0
            || !matches!(
                ev.event_type,
                EventType::JsInvocationStart
                    | EventType::JsInvocationSettle
                    | EventType::JsInvocationRequest
                    | EventType::JsDispatchObservation
            )
        {
            continue;
        }
        let hydrated = load_interned_script_url(
            session_dir,
            ev.artifact_id,
            &manifest_by_id,
            &mut url_cache,
        )
        .or_else(|| {
            let payload = ev.payload_utf8.as_deref()?;
            let raw = serde_json::from_str::<Value>(payload)
                .ok()
                .and_then(|v| {
                    v.get("script_url")
                        .or_else(|| v.get("url"))
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                })
                .or_else(|| {
                    parse_truncated_json_string_field(payload, "script_url")
                        .or_else(|| parse_truncated_json_string_field(payload, "url"))
                })?;
            Some(expand_maybe_truncated_url(&raw, ev.flags, &full_source_urls))
        });
        if let Some(url) = hydrated
            && !url.is_empty()
            && !is_internal_vm_url(&url)
        {
            inv_scripts.entry(ev.invocation_id).or_default().insert(url);
        }
    }

    let family_filter = query.family.as_deref().map(str::to_ascii_lowercase);
    let mut by_family: BTreeMap<&'static str, BTreeMap<(u32, String), OpAcc>> = BTreeMap::new();
    for fam in FP_FAMILIES {
        if family_filter.as_deref().is_none_or(|f| f == fam) {
            by_family.insert(fam, BTreeMap::new());
        }
    }

    let mut by_script: BTreeMap<String, ScriptAcc> = BTreeMap::new();
    let mut canvas_event_by_art_id: HashMap<u64, (u64, Option<String>)> = HashMap::new();
    let mut total_hits = 0usize;

    for ev in &events {
        if !matches!(ev.event_type, EventType::ApiCall | EventType::PropertyRead) {
            continue;
        }
        let Some(fam) = category_to_family(ev.category) else {
            continue;
        };

        let (op_name, inline_script) = parse_op_and_script(ev.payload_utf8.as_deref(), ev.site_id);

        // Hydrate script attribution:
        // 1. ev.artifact_id interned script_url blob (when ArtifactKind::Unknown)
        // 2. Canvas/artifact metadata["script_url"] (full untruncated URL for Canvas captures)
        // 3. JSON script/script_url/url in payload_utf8 (with prefix expansion if truncated)
        // 4. Fallback via ev.invocation_id -> hydrated non-internal script URLs of that invocation
        let mut attributed_scripts: Vec<String> = Vec::new();
        if let Some(interned) = load_interned_script_url(
            session_dir,
            ev.artifact_id,
            &manifest_by_id,
            &mut url_cache,
        ) {
            attributed_scripts.push(interned);
        } else if let Some(meta_url) = (ev.artifact_id != 0)
            .then(|| manifest_by_id.get(&ev.artifact_id))
            .flatten()
            .and_then(|e| e.metadata.as_ref())
            .and_then(|m| m.get("script_url"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            attributed_scripts.push(meta_url.to_owned());
        } else if let Some(s) = inline_script {
            let expanded = expand_maybe_truncated_url(&s, ev.flags, &full_source_urls);
            if !expanded.is_empty() {
                attributed_scripts.push(expanded);
            }
        } else if ev.invocation_id != 0
            && let Some(inv_urls) = inv_scripts.get(&ev.invocation_id)
        {
            attributed_scripts.extend(inv_urls.iter().cloned());
        }

        if ev.category == EventCategory::Canvas && ev.artifact_id != 0 {
            let primary_script = attributed_scripts.first().cloned();
            canvas_event_by_art_id
                .entry(ev.artifact_id)
                .or_insert((ev.sequence_number, primary_script));
        }

        if let Some(tid) = query.tab_id
            && ev.tab_id != tid
        {
            continue;
        }
        if let Some(filter) = family_filter.as_deref()
            && filter != fam
        {
            continue;
        }

        total_hits += 1;

        let op_entry = by_family
            .entry(fam)
            .or_default()
            .entry((ev.site_id, op_name))
            .or_default();
        op_entry.count += 1;
        if op_entry.seqs.len() < 16 {
            op_entry.seqs.push(ev.sequence_number);
        }
        for script_url in attributed_scripts {
            if !script_url.is_empty() {
                op_entry.scripts.insert(script_url.clone());
                let s_acc = by_script.entry(script_url).or_default();
                s_acc.hit_count += 1;
                s_acc.families.insert(fam.to_owned());
            }
        }
    }

    let mut families = Vec::with_capacity(by_family.len());
    for (fam, ops_map) in by_family {
        let mut operations: Vec<FingerprintOperation> = ops_map
            .into_iter()
            .map(|((site_id, operation), acc)| FingerprintOperation {
                site_id,
                operation,
                count: acc.count,
                scripts: acc.scripts.into_iter().collect(),
                sample_event_seqs: acc.seqs,
            })
            .collect();
        operations.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.operation.cmp(&b.operation)));
        let hit_count: usize = operations.iter().map(|o| o.count).sum();
        let unique_sites = operations.len();
        families.push(FingerprintFamilySummary {
            family: fam.to_owned(),
            hit_count,
            unique_sites,
            operations,
        });
    }

    let mut scripts: Vec<FingerprintScriptSummary> = by_script
        .into_iter()
        .map(|(script_url, acc)| FingerprintScriptSummary {
            script_url,
            hit_count: acc.hit_count,
            families: acc.families.into_iter().collect(),
        })
        .collect();
    scripts.sort_by(|a, b| {
        b.hit_count
            .cmp(&a.hit_count)
            .then_with(|| a.script_url.cmp(&b.script_url))
    });

    let canvas_artifacts: Vec<CanvasArtifactItem> = manifest
        .into_iter()
        .filter(|entry| entry.kind == ArtifactKind::CanvasDataUrl)
        .map(|entry| {
            let matched = canvas_event_by_art_id.get(&entry.artifact_id);
            let creator_event_id = if entry.creator_event_id != 0 {
                entry.creator_event_id
            } else {
                matched.map(|(seq, _)| *seq).unwrap_or(0)
            };
            let mut metadata = match entry.metadata {
                Some(Value::Object(map)) => Value::Object(map),
                Some(other) => other,
                None => serde_json::json!({}),
            };
            if let Some((_, Some(script_url))) = matched
                && let Some(obj) = metadata.as_object_mut()
            {
                let missing_script = obj
                    .get("script_url")
                    .and_then(Value::as_str)
                    .is_none_or(|s| s.trim().is_empty());
                if missing_script {
                    obj.insert("script_url".to_owned(), Value::String(script_url.clone()));
                }
            }
            CanvasArtifactItem {
                artifact_id: entry.artifact_id,
                creator_event_id,
                blob_url: format!("/api/sessions/{session_id}/blobs/{}", entry.sha256),
                sha256: entry.sha256,
                byte_length: entry.byte_length,
                metadata,
            }
        })
        .collect();

    Ok(FingerprintsResponse {
        total_hits,
        families,
        scripts,
        canvas_artifacts,
    })
}
