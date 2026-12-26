use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::ApiError;
use crate::security::atomic_write_json;
use crate::supervisor::unix_time_ms;
use crate::traffic::HeaderEntry;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NotebookEntry {
    pub id: String,
    pub title: String,
    pub markdown: String,
    #[serde(default)]
    pub pinned_request_ids: Vec<u64>,
    #[serde(default)]
    pub pinned_event_seqs: Vec<u64>,
    #[serde(default)]
    pub pinned_artifact_sha256s: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NotebookDoc {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default)]
    pub updated_at_unix_ms: u64,
    #[serde(default)]
    pub notes: Vec<NotebookEntry>,
}

impl Default for NotebookDoc {
    fn default() -> Self {
        Self {
            version: 1,
            updated_at_unix_ms: 0,
            notes: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CollectionItem {
    pub id: String,
    pub name: String,
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: Vec<HeaderEntry>,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub source_request_id: Option<u64>,
    #[serde(default)]
    pub notes: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CollectionDoc {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default)]
    pub updated_at_unix_ms: u64,
    #[serde(default)]
    pub items: Vec<CollectionItem>,
}

impl Default for CollectionDoc {
    fn default() -> Self {
        Self {
            version: 1,
            updated_at_unix_ms: 0,
            items: Vec::new(),
        }
    }
}

fn default_version() -> u32 {
    1
}

pub fn load_notebook(session_dir: &Path) -> Result<NotebookDoc, ApiError> {
    let path = session_dir.join("notebook.json");
    if !path.is_file() {
        return Ok(NotebookDoc::default());
    }
    let raw = fs::read_to_string(&path)?;
    let doc: NotebookDoc = serde_json::from_str(&raw)?;
    Ok(doc)
}

pub fn save_notebook(session_dir: &Path, mut doc: NotebookDoc) -> Result<NotebookDoc, ApiError> {
    doc.version = 1;
    doc.updated_at_unix_ms = unix_time_ms();
    atomic_write_json(&session_dir.join("notebook.json"), &doc)?;
    Ok(doc)
}

pub fn load_collection(session_dir: &Path) -> Result<CollectionDoc, ApiError> {
    let path = session_dir.join("collection.json");
    if !path.is_file() {
        return Ok(CollectionDoc::default());
    }
    let raw = fs::read_to_string(&path)?;
    let doc: CollectionDoc = serde_json::from_str(&raw)?;
    Ok(doc)
}

pub fn save_collection(
    session_dir: &Path,
    mut doc: CollectionDoc,
) -> Result<CollectionDoc, ApiError> {
    doc.version = 1;
    doc.updated_at_unix_ms = unix_time_ms();
    atomic_write_json(&session_dir.join("collection.json"), &doc)?;
    Ok(doc)
}
