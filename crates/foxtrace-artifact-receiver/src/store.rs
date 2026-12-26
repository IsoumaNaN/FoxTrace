use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use anyhow::{Context, Result};
use foxtrace_proto::{
    atomic_commit_immutable, unique_temp_path, ArtifactKind, ArtifactManifestEntry, TempFileGuard,
};

const MANIFEST_SYNC_INTERVAL: u64 = 256;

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
    manifest_commits: AtomicU64,
    known_blobs: Mutex<HashSet<String>>,
    created_buckets: Mutex<HashSet<u8>>,
}

fn scan_existing_blobs(blobs_dir: &Path) -> (HashSet<String>, HashSet<u8>) {
    let mut known_blobs = HashSet::new();
    let mut created_buckets = HashSet::new();
    let Ok(entries) = fs::read_dir(blobs_dir) else {
        return (known_blobs, created_buckets);
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if name_str.len() != 2 {
            continue;
        }
        let Ok(bucket_byte) = u8::from_str_radix(name_str, 16) else {
            continue;
        };
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        created_buckets.insert(bucket_byte);
        if let Ok(files) = fs::read_dir(&path) {
            for file_entry in files.flatten() {
                if let Some(fname) = file_entry.file_name().to_str()
                    && let Some(stem) = fname.strip_suffix(".bin")
                    && stem.len() == 64
                    && stem.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    known_blobs.insert(stem.to_ascii_lowercase());
                }
            }
        }
    }
    (known_blobs, created_buckets)
}

impl ArtifactStore {
    pub fn open(session_dir: &Path) -> Result<Self> {
        let blobs_dir = session_dir.join("blobs");
        let tmp_dir = blobs_dir.join(".tmp");
        fs::create_dir_all(&tmp_dir)
            .with_context(|| format!("failed to create {}", tmp_dir.display()))?;

        let (known_blobs, created_buckets) = scan_existing_blobs(&blobs_dir);

        let manifest_path = session_dir.join("manifest.jsonl");
        let manifest_file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&manifest_path)
            .with_context(|| format!("failed to open {}", manifest_path.display()))?;

        Ok(Self {
            blobs_dir,
            tmp_dir,
            manifest: Mutex::new(BufWriter::with_capacity(64 * 1024, manifest_file)),
            manifest_commits: AtomicU64::new(0),
            known_blobs: Mutex::new(known_blobs),
            created_buckets: Mutex::new(created_buckets),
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

    fn is_known_blob(&self, sha_hex: &str) -> bool {
        self.known_blobs
            .lock()
            .map(|set| set.contains(sha_hex))
            .unwrap_or(false)
    }

    fn record_known_blob(&self, sha_hex: String) {
        if let Ok(mut set) = self.known_blobs.lock() {
            set.insert(sha_hex);
        }
    }

    fn ensure_bucket_dir(&self, bucket_byte: u8, prefix: &str) -> Result<PathBuf> {
        let bucket_dir = self.blobs_dir.join(prefix);
        let already_created = self
            .created_buckets
            .lock()
            .map(|set| set.contains(&bucket_byte))
            .unwrap_or(false);
        if !already_created {
            fs::create_dir_all(&bucket_dir)
                .with_context(|| format!("failed to create blob bucket {}", bucket_dir.display()))?;
            if let Ok(mut set) = self.created_buckets.lock() {
                set.insert(bucket_byte);
            }
        }
        Ok(bucket_dir)
    }

    fn append_manifest_entry(&self, entry: &ArtifactManifestEntry) -> Result<()> {
        let line = serde_json::to_string(entry).context("failed to serialize manifest entry")?;
        let mut writer = self
            .manifest
            .lock()
            .map_err(|_| anyhow::anyhow!("artifact manifest mutex poisoned"))?;
        writer.write_all(line.as_bytes())?;
        writer.write_all(b"\n")?;
        writer.flush()?;
        let count = self.manifest_commits.fetch_add(1, Ordering::Relaxed) + 1;
        if count % MANIFEST_SYNC_INTERVAL == 0 {
            writer.get_ref().sync_data()?;
        }
        Ok(())
    }

    /// Fast-path commit for small in-memory artifacts (`<= 256 KiB`):
    /// checks `known_blobs` first and completely skips temp-file creation and directory/rename
    /// syscalls when already deduplicated. Otherwise writes atomically without per-file `sync_all`.
    ///
    /// Returns `Ok(deduplicated)`.
    pub fn commit_in_memory_and_record(
        &self,
        bytes: &[u8],
        req: ArtifactCommitRequest,
    ) -> Result<bool> {
        let sha_hex = hex::encode(req.sha256);
        let prefix = &sha_hex[..2];
        let blob_rel_path = format!("blobs/{prefix}/{sha_hex}.bin");

        let deduplicated = if self.is_known_blob(&sha_hex) {
            true
        } else {
            let bucket_dir = self.ensure_bucket_dir(req.sha256[0], prefix)?;
            let blob_abs_path = bucket_dir.join(format!("{sha_hex}.bin"));
            let (mut file, tmp_path, mut guard) = self
                .create_temp_file()
                .context("failed to allocate temp blob file")?;
            file.write_all(bytes)?;
            file.flush()?;
            drop(file);

            let newly_committed = atomic_commit_immutable(&tmp_path, &blob_abs_path)
                .with_context(|| format!("failed to commit blob {}", blob_abs_path.display()))?;
            if newly_committed {
                guard.disarm();
                self.record_known_blob(sha_hex.clone());
                false
            } else {
                drop(guard);
                self.record_known_blob(sha_hex.clone());
                true
            }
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
        self.append_manifest_entry(&entry)?;
        Ok(deduplicated)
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
        let blob_rel_path = format!("blobs/{prefix}/{sha_hex}.bin");

        let deduplicated = if self.is_known_blob(&sha_hex) {
            // Blob already exists immutably; drop guard to clean up temp file without rename.
            drop(guard);
            true
        } else {
            let bucket_dir = self.ensure_bucket_dir(req.sha256[0], prefix)?;
            let blob_abs_path = bucket_dir.join(format!("{sha_hex}.bin"));
            let newly_committed = atomic_commit_immutable(tmp_path, &blob_abs_path)
                .with_context(|| format!("failed to commit blob {}", blob_abs_path.display()))?;
            if newly_committed {
                guard.disarm();
                self.record_known_blob(sha_hex.clone());
                false
            } else {
                // Destination already existed untouched; dropping `guard` cleans up `tmp_path`.
                drop(guard);
                self.record_known_blob(sha_hex.clone());
                true
            }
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
        self.append_manifest_entry(&entry)?;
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
