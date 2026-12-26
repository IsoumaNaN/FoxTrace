use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::ApiError;
use crate::store::{index_manifest_by_id, load_manifest, load_session_events};
use crate::traffic::{aggregate_requests, extract_host_and_path};

const BUILTIN_RULES_JSON: &str = include_str!("rules/backend_rules.json");

#[derive(Debug, Clone, Deserialize)]
pub struct BackendRule {
    pub id: String,
    pub name: String,
    pub category: String,
    pub signals: Vec<RuleSignal>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RuleSignal {
    ResponseHeaderExists { key: String },
    ResponseHeaderContains { key: String, value: String },
    RequestHeaderExists { key: String },
    CookiePrefix { key: String },
    UrlContains { value: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackendDetection {
    pub rule_id: String,
    pub name: String,
    pub category: String,
    pub confidence: String,
    pub matched_signals: Vec<String>,
    pub evidence_request_ids: Vec<u64>,
    pub evidence_event_seqs: Vec<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiRouteCluster {
    pub host: String,
    pub method: String,
    pub path_pattern: String,
    pub hit_count: usize,
    pub status_codes: Vec<i32>,
    pub sample_request_ids: Vec<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackendAnalysisResponse {
    pub detections: Vec<BackendDetection>,
    pub api_routes: Vec<ApiRouteCluster>,
}

pub fn load_rules(override_path: Option<&Path>) -> Result<Vec<BackendRule>, ApiError> {
    if let Some(path) = override_path {
        let raw = fs::read_to_string(path)?;
        let rules: Vec<BackendRule> = serde_json::from_str(&raw)?;
        return Ok(rules);
    }
    let rules: Vec<BackendRule> = serde_json::from_str(BUILTIN_RULES_JSON)
        .map_err(|e| ApiError::Internal(format!("invalid embedded backend ruleset: {e}")))?;
    Ok(rules)
}

fn normalize_path_pattern(path: &str) -> String {
    let parts: Vec<String> = path
        .split('/')
        .map(|seg| {
            if seg.is_empty() {
                String::new()
            } else if seg.bytes().all(|b| b.is_ascii_digit()) {
                "{id}".to_owned()
            } else if seg.len() >= 16
                && seg
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() || b == b'-')
            {
                "{uuid}".to_owned()
            } else {
                seg.to_owned()
            }
        })
        .collect();
    let joined = parts.join("/");
    if joined.is_empty() {
        "/".to_owned()
    } else {
        joined
    }
}

#[derive(Default)]
struct RouteAcc {
    hit_count: usize,
    statuses: BTreeSet<i32>,
    sample_request_ids: Vec<u64>,
}

pub fn analyze_backend(
    session_dir: &Path,
    rules: &[BackendRule],
) -> Result<BackendAnalysisResponse, ApiError> {
    let events = load_session_events(session_dir)?;
    let manifest = load_manifest(session_dir)?;
    let manifest_by_id = index_manifest_by_id(&manifest);
    let requests = aggregate_requests(session_dir, &events, &manifest_by_id);

    let mut detections = Vec::new();

    for rule in rules {
        let mut matched_signals: BTreeSet<String> = BTreeSet::new();
        let mut evidence_reqs: BTreeSet<u64> = BTreeSet::new();
        let mut evidence_seqs: BTreeSet<u64> = BTreeSet::new();

        for rec in requests.values() {
            let url_lower = rec.url.to_ascii_lowercase();
            let mut req_matched = false;

            for signal in &rule.signals {
                match signal {
                    RuleSignal::ResponseHeaderExists { key } => {
                        if rec
                            .response_headers
                            .iter()
                            .any(|h| h.name.eq_ignore_ascii_case(key))
                        {
                            matched_signals.insert(format!("response_header:{key}"));
                            req_matched = true;
                        }
                    }
                    RuleSignal::ResponseHeaderContains { key, value } => {
                        let val_lower = value.to_ascii_lowercase();
                        if rec.response_headers.iter().any(|h| {
                            h.name.eq_ignore_ascii_case(key)
                                && h.value.to_ascii_lowercase().contains(&val_lower)
                        }) {
                            matched_signals.insert(format!("response_header:{key}={value}"));
                            req_matched = true;
                        }
                    }
                    RuleSignal::RequestHeaderExists { key } => {
                        if rec
                            .request_headers
                            .iter()
                            .any(|h| h.name.eq_ignore_ascii_case(key))
                        {
                            matched_signals.insert(format!("request_header:{key}"));
                            req_matched = true;
                        }
                    }
                    RuleSignal::CookiePrefix { key } => {
                        let key_lower = key.to_ascii_lowercase();
                        if rec
                            .cookies
                            .iter()
                            .any(|c| c.name.to_ascii_lowercase().starts_with(&key_lower))
                        {
                            matched_signals.insert(format!("cookie:{key}*"));
                            req_matched = true;
                        }
                    }
                    RuleSignal::UrlContains { value } => {
                        if url_lower.contains(&value.to_ascii_lowercase()) {
                            matched_signals.insert(format!("url:{value}"));
                            req_matched = true;
                        }
                    }
                }
            }

            if req_matched {
                evidence_reqs.insert(rec.request_id);
                for &seq in rec.event_seqs.iter().take(4) {
                    evidence_seqs.insert(seq);
                }
            }
        }

        if !matched_signals.is_empty() {
            let confidence = if matched_signals.len() >= 2 {
                "high"
            } else {
                "medium"
            };
            detections.push(BackendDetection {
                rule_id: rule.id.clone(),
                name: rule.name.clone(),
                category: rule.category.clone(),
                confidence: confidence.to_owned(),
                matched_signals: matched_signals.into_iter().collect(),
                evidence_request_ids: evidence_reqs.into_iter().collect(),
                evidence_event_seqs: evidence_seqs.into_iter().collect(),
            });
        }
    }

    detections.sort_by(|a, b| {
        b.matched_signals
            .len()
            .cmp(&a.matched_signals.len())
            .then_with(|| a.name.cmp(&b.name))
    });

    let mut routes_map: BTreeMap<(String, String, String), RouteAcc> = BTreeMap::new();
    for rec in requests.values() {
        let (host, raw_path) = extract_host_and_path(&rec.url);
        if host.is_empty() {
            continue;
        }
        let method = if rec.method.is_empty() {
            "GET".to_owned()
        } else {
            rec.method.clone()
        };
        let pattern = normalize_path_pattern(&raw_path);
        let acc = routes_map.entry((host, method, pattern)).or_default();
        acc.hit_count += 1;
        if rec.status_code != 0 {
            acc.statuses.insert(rec.status_code);
        }
        if acc.sample_request_ids.len() < 8 {
            acc.sample_request_ids.push(rec.request_id);
        }
    }

    let api_routes = routes_map
        .into_iter()
        .map(|((host, method, path_pattern), acc)| ApiRouteCluster {
            host,
            method,
            path_pattern,
            hit_count: acc.hit_count,
            status_codes: acc.statuses.into_iter().collect(),
            sample_request_ids: acc.sample_request_ids,
        })
        .collect();

    Ok(BackendAnalysisResponse {
        detections,
        api_routes,
    })
}
