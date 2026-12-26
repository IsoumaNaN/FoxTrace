use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use anyhow::{Context, Result};
use foxtrace_proto::{
    atomic_commit_immutable, unique_temp_path, ArtifactKind, ArtifactManifestEntry, TempFileGuard,
};

pub struct ArtifactCommitRequest {
    pub session_id: u64,
    pub artifact_id: u64,
    pub creator_event_id: u64,
    pub request_id: u64,
    pub kind: ArtifactKind,
    pub sha256: [u8; 32],
    pub byte_length: u64,
    pub metadata: Option<serde_json::Value>,
}

pub struct ArtifactStore {
    blobs_dir: PathBuf,
    tmp_dir: PathBuf,
    manifest: Mutex<BufWriter<File>>,
}

impl ArtifactStore {
    pub fn open(session_dir: &Path) -> Result<Self> {
        let blobs_dir = session_dir.join("blobs");
        let tmp_dir = blobs_dir.join(".tmp");
        fs::create_dir_all(&tmp_dir)
            .with_context(|| format!("failed to create {}", tmp_dir.display()))?;

        let manifest_path = session_dir.join("manifest.jsonl");
        let manifest_file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&manifest_path)
            .with_context(|| format!("failed to open {}", manifest_path.display()))?;

        Ok(Self {
            blobs_dir,
            tmp_dir,
            manifest: Mutex::new(BufWriter::with_capacity(32 * 1024, manifest_file)),
        })
    }

    /// Create a brand-new unique temporary file inside `blobs/.tmp/` paired with
    /// an unconditional drop guard so aborted transfers never leak temp files.
    pub fn create_temp_file(&self) -> io::Result<(File, PathBuf, TempFileGuard)> {
        let tmp_path = unique_temp_path(&self.tmp_dir, "art");
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        let guard = TempFileGuard::new(tmp_path.clone());
        Ok((file, tmp_path, guard))
    }

    /// Atomically move `tmp_path` into `blobs/<aa>/<sha256>.bin` (deduplicating without
    /// ever overwriting an existing blob) and append one JSONL line to `manifest.jsonl`.
    ///
    /// Returns `Ok(deduplicated)`.
    pub fn commit_and_record(
        &self,
        tmp_path: &Path,
        mut guard: TempFileGuard,
        req: ArtifactCommitRequest,
    ) -> Result<bool> {
        let sha_hex = hex::encode(req.sha256);
        let prefix = &sha_hex[..2];
        let bucket_dir = self.blobs_dir.join(prefix);
        fs::create_dir_all(&bucket_dir)
            .with_context(|| format!("failed to create blob bucket {}", bucket_dir.display()))?;

        let blob_abs_path = bucket_dir.join(format!("{sha_hex}.bin"));
        let blob_rel_path = format!("blobs/{prefix}/{sha_hex}.bin");

        let newly_committed = atomic_commit_immutable(tmp_path, &blob_abs_path)
            .with_context(|| format!("failed to commit blob {}", blob_abs_path.display()))?;

        let deduplicated = if newly_committed {
            guard.disarm();
            false
        } else {
            // Destination already existed untouched; dropping `guard` cleans up `tmp_path`.
            drop(guard);
            true
        };

        let entry = ArtifactManifestEntry {
            schema: "foxtrace.artifact.v1".to_owned(),
            session_id: req.session_id,
            artifact_id: req.artifact_id,
            creator_event_id: req.creator_event_id,
            request_id: req.request_id,
            kind: req.kind,
            sha256: sha_hex,
            byte_length: req.byte_length,
            blob_rel_path,
            deduplicated,
            metadata: req.metadata,
        };
        let line = serde_json::to_string(&entry).context("failed to serialize manifest entry")?;

        let mut writer = self
            .manifest
            .lock()
            .map_err(|_| anyhow::anyhow!("artifact manifest mutex poisoned"))?;
        writer.write_all(line.as_bytes())?;
        writer.write_all(b"\n")?;
        writer.flush()?;
        writer.get_ref().sync_data()?;

        Ok(deduplicated)
    }

    pub fn flush_manifest(&self) -> Result<()> {
        let mut writer = self
            .manifest
            .lock()
            .map_err(|_| anyhow::anyhow!("artifact manifest mutex poisoned"))?;
        writer.flush()?;
        writer.get_ref().sync_all()?;
        Ok(())
    }
}
