use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

use foxtrace_proto::event::EventType;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::error::ApiError;
use crate::store::{index_manifest_by_id, load_manifest, load_session_events};
use crate::traffic::{RedirectHop, StackFrame, aggregate_requests_with_aliases};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlowNode {
    pub id: String,
    pub kind: String,
    pub label: String,
    pub url: String,
    pub meta: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlowEdge {
    pub from: String,
    pub to: String,
    pub kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestLineage {
    pub request_id: u64,
    pub url: String,
    pub method: String,
    pub status_code: i32,
    pub invocation_id: u64,
    pub script_urls: Vec<String>,
    pub stack: Vec<StackFrame>,
    pub redirect_chain: Vec<RedirectHop>,
    pub vm_event_seqs: Vec<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlowGraphResponse {
    pub nodes: Vec<FlowNode>,
    pub edges: Vec<FlowEdge>,
    pub lineages: Vec<RequestLineage>,
}

fn short_url_label(url: &str) -> String {
    url.rsplit('/')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or(url)
        .to_owned()
}

fn build_flow_graph_with_aliases(
    session_dir: &Path,
) -> Result<(FlowGraphResponse, HashMap<u64, u64>), ApiError> {
    let events = load_session_events(session_dir)?;
    let manifest = load_manifest(session_dir)?;
    let manifest_by_id = index_manifest_by_id(&manifest);
    let (requests, aliases) =
        aggregate_requests_with_aliases(session_dir, &events, &manifest_by_id);

    let mut nodes: BTreeMap<String, FlowNode> = BTreeMap::new();
    let mut edge_set: BTreeSet<(String, String, String)> = BTreeSet::new();
    let mut vm_by_invocation: BTreeMap<u64, Vec<u64>> = BTreeMap::new();

    for ev in &events {
        match ev.event_type {
            EventType::ScriptCompiled => {
                if let Some(raw) = ev.payload_utf8.as_deref() {
                    let url = serde_json::from_str::<Value>(raw)
                        .ok()
                        .and_then(|v| v.get("url").and_then(Value::as_str).map(str::to_owned))
                        .unwrap_or_else(|| raw.trim().to_owned());
                    if !url.is_empty() {
                        let id = format!("script:{url}");
                        nodes.entry(id.clone()).or_insert_with(|| FlowNode {
                            id,
                            kind: "script".to_owned(),
                            label: short_url_label(&url),
                            url,
                            meta: json!({ "artifact_id": ev.artifact_id, "tab_id": ev.tab_id }),
                        });
                    }
                }
            }
            EventType::WasmDispatchObservation
            | EventType::WasmExecutionOutcome
            | EventType::JsDispatchObservation
            | EventType::JsInvocationStart
            | EventType::JsInvocationSettle
            | EventType::JsInvocationRequest
                if ev.invocation_id != 0 =>
            {
                vm_by_invocation
                    .entry(ev.invocation_id)
                    .or_default()
                    .push(ev.sequence_number);
            }
            _ => {}
        }
    }

    let mut lineages = Vec::with_capacity(requests.len());

    for rec in requests.values() {
        let summary = rec.to_summary();
        let req_node_id = format!("req:{}", summary.request_id);
        nodes.entry(req_node_id.clone()).or_insert_with(|| FlowNode {
            id: req_node_id.clone(),
            kind: "request".to_owned(),
            label: format!("{} {} ({})", summary.method, summary.path, summary.status_code),
            url: summary.url.clone(),
            meta: json!({
                "request_id": summary.request_id,
                "status_code": summary.status_code,
                "tab_id": summary.tab_id,
                "invocation_id": summary.invocation_id,
            }),
        });

        let mut script_urls_set: BTreeSet<String> = BTreeSet::new();
        let mut prev_fn_node: Option<String> = None;

        // Walk stack from outermost caller to innermost initiator so DAG edges point caller -> callee -> request.
        for frame in rec.initiator_stack.iter().rev() {
            if !frame.url.is_empty() {
                script_urls_set.insert(frame.url.clone());
                let script_node_id = format!("script:{}", frame.url);
                nodes.entry(script_node_id.clone()).or_insert_with(|| FlowNode {
                    id: script_node_id.clone(),
                    kind: "script".to_owned(),
                    label: short_url_label(&frame.url),
                    url: frame.url.clone(),
                    meta: json!({}),
                });

                let fn_node_id = format!("fn:{}:{}:{}", frame.url, frame.function_name, frame.line);
                nodes.entry(fn_node_id.clone()).or_insert_with(|| FlowNode {
                    id: fn_node_id.clone(),
                    kind: "function".to_owned(),
                    label: frame.function_name.clone(),
                    url: frame.url.clone(),
                    meta: json!({ "line": frame.line, "column": frame.column }),
                });

                edge_set.insert((script_node_id, fn_node_id.clone(), "defines".to_owned()));
                if let Some(caller) = &prev_fn_node
                    && caller != &fn_node_id
                {
                    edge_set.insert((caller.clone(), fn_node_id.clone(), "calls".to_owned()));
                }
                prev_fn_node = Some(fn_node_id);
            }
        }

        if let Some(initiator_fn) = prev_fn_node {
            edge_set.insert((initiator_fn, req_node_id.clone(), "initiates".to_owned()));
        }

        let vm_event_seqs = if summary.invocation_id != 0 {
            let seqs = vm_by_invocation
                .get(&summary.invocation_id)
                .cloned()
                .unwrap_or_default();
            if !seqs.is_empty() {
                let vm_id = format!("inv:{}", summary.invocation_id);
                nodes.entry(vm_id.clone()).or_insert_with(|| FlowNode {
                    id: vm_id.clone(),
                    kind: "invocation".to_owned(),
                    label: format!("Invocation #{}", summary.invocation_id),
                    url: String::new(),
                    meta: json!({ "invocation_id": summary.invocation_id, "vm_events": seqs.len() }),
                });
                edge_set.insert((vm_id, req_node_id.clone(), "produces".to_owned()));
            }
            seqs
        } else {
            Vec::new()
        };

        lineages.push(RequestLineage {
            request_id: summary.request_id,
            url: summary.url,
            method: summary.method,
            status_code: summary.status_code,
            invocation_id: summary.invocation_id,
            script_urls: script_urls_set.into_iter().collect(),
            stack: rec.initiator_stack.clone(),
            redirect_chain: rec.redirects.clone(),
            vm_event_seqs,
        });
    }

    let edges = edge_set
        .into_iter()
        .map(|(from, to, kind)| FlowEdge { from, to, kind })
        .collect();

    Ok((
        FlowGraphResponse {
            nodes: nodes.into_values().collect(),
            edges,
            lineages,
        },
        aliases,
    ))
}

pub fn build_flow_graph(session_dir: &Path) -> Result<FlowGraphResponse, ApiError> {
    Ok(build_flow_graph_with_aliases(session_dir)?.0)
}

pub fn trace_request_lineage(
    session_dir: &Path,
    request_id: u64,
) -> Result<RequestLineage, ApiError> {
    let (graph, aliases) = build_flow_graph_with_aliases(session_dir)?;
    let canonical_id = aliases.get(&request_id).copied().unwrap_or(request_id);
    graph
        .lineages
        .into_iter()
        .find(|l| l.request_id == canonical_id)
        .ok_or_else(|| ApiError::NotFound(format!("request {request_id} lineage not found")))
}
