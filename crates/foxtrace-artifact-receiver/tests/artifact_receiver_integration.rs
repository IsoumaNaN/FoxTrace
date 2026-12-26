#![cfg(windows)]

use std::error::Error;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use foxtrace_artifact_receiver::{ArtifactReceiverServer, ReceiverConfig};
use foxtrace_proto::win_pipe::open_pipe_client_with_retry;
use foxtrace_proto::{
    generate_token, ArtifactAck, ArtifactAckStatus, ArtifactFrameHeader, ArtifactKind,
    ArtifactManifestEntry, LocalIpcHello, ARTIFACT_ACK_SIZE, ARTIFACT_HEADER_SIZE, ARTIFACT_MAGIC,
    ARTIFACT_VERSION, MAX_ARTIFACT_META_BYTES,
};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;

static SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_session(tag: &str) -> Result<(PathBuf, String), Box<dyn Error>> {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("foxtrace-art-it-{tag}-{pid}-{n}"));
    fs::create_dir_all(&dir)?;
    let pipe = format!(r"\\.\pipe\foxtrace-art-it-{tag}-{pid}-{n}");
    Ok((dir, pipe))
}

fn make_frame(
    session_id: u64,
    artifact_id: u64,
    kind: ArtifactKind,
    meta_len: u32,
    body_len: u64,
) -> ArtifactFrameHeader {
    ArtifactFrameHeader {
        magic: ARTIFACT_MAGIC,
        version: ARTIFACT_VERSION,
        header_size: ARTIFACT_HEADER_SIZE as u16,
        kind: kind as u16,
        flags: 0,
        meta_json_len: meta_len,
        session_id,
        artifact_id,
        creator_event_id: artifact_id * 10,
        request_id: 500,
        declared_len: body_len,
        reserved: [0u8; 8],
    }
}

#[tokio::test]
async fn artifact_atomic_commit_and_deduplication() -> Result<(), Box<dyn Error>> {
    let (dir, pipe) = temp_session("dedup")?;
    let token = generate_token()?;
    let session_id = 0xCAFE_0001u64;

    let config = ReceiverConfig {
        pipe_name: pipe.clone(),
        token,
        session_id,
        session_dir: dir.clone(),
        max_bytes: 1024 * 1024,
        drain_timeout_ms: 2000,
    };

    let server = ArtifactReceiverServer::bind(config)?;
    let (tx_stop, rx_stop) = watch::channel(false);
    let srv_task = tokio::spawn(async move { server.serve(rx_stop).await });

    let mut client = open_pipe_client_with_retry(&pipe, Duration::from_secs(2)).await?;
    client
        .write_all(&LocalIpcHello::new(session_id, token).to_bytes())
        .await?;

    // Stream > 64 KiB body to exercise multi-chunk streaming + SHA-256 hashing.
    let body: Vec<u8> = (0..150_000usize).map(|i| (i % 251) as u8).collect();
    let expected_sha: [u8; 32] = Sha256::digest(&body).into();
    let expected_hex = hex::encode(expected_sha);

    let meta1 = br#"{"url":"https://target.test/app.js","content_type":"application/javascript"}"#;
    let hdr1 = make_frame(
        session_id,
        101,
        ArtifactKind::JavaScript,
        meta1.len() as u32,
        body.len() as u64,
    );
    client.write_all(&hdr1.to_bytes()).await?;
    client.write_all(meta1).await?;
    client.write_all(&body).await?;
    client.flush().await?;

    let mut ack1_buf = [0u8; ARTIFACT_ACK_SIZE];
    client.read_exact(&mut ack1_buf).await?;
    let ack1 = ArtifactAck::from_bytes(&ack1_buf);
    assert_eq!(ack1.magic, ARTIFACT_MAGIC);
    assert_eq!(ack1.status, ArtifactAckStatus::OK);
    assert_eq!(ack1.artifact_id, 101);
    assert_eq!(ack1.sha256, expected_sha);

    // Send a second artifact with identical body bytes -> must deduplicate cleanly.
    let meta2 = br#"{"url":"https://target.test/app-copy.js"}"#;
    let hdr2 = make_frame(
        session_id,
        102,
        ArtifactKind::JavaScript,
        meta2.len() as u32,
        body.len() as u64,
    );
    client.write_all(&hdr2.to_bytes()).await?;
    client.write_all(meta2).await?;
    client.write_all(&body).await?;
    client.flush().await?;

    let mut ack2_buf = [0u8; ARTIFACT_ACK_SIZE];
    client.read_exact(&mut ack2_buf).await?;
    let ack2 = ArtifactAck::from_bytes(&ack2_buf);
    assert_eq!(ack2.status, ArtifactAckStatus::OK);
    assert_eq!(ack2.artifact_id, 102);
    assert_eq!(ack2.sha256, expected_sha);

    drop(client);
    tokio::time::sleep(Duration::from_millis(50)).await;
    let _ = tx_stop.send(true);
    let stats = srv_task.await??;

    assert!(stats.clean_shutdown);
    assert_eq!(stats.committed_artifacts, 2);
    assert_eq!(stats.deduplicated_artifacts, 1);
    assert_eq!(stats.refused_artifacts, 0);
    assert_eq!(stats.auth_failures, 0);

    // Verify blob file content and zero leftover temp files.
    let blob_path = dir
        .join("blobs")
        .join(&expected_hex[..2])
        .join(format!("{expected_hex}.bin"));
    assert_eq!(fs::read(&blob_path)?, body);

    let tmp_entries = fs::read_dir(dir.join("blobs").join(".tmp"))?.count();
    assert_eq!(tmp_entries, 0, "no temp files may remain after commit");

    // Verify manifest.jsonl entries.
    let manifest_raw = fs::read_to_string(dir.join("manifest.jsonl"))?;
    let entries: Vec<ArtifactManifestEntry> = manifest_raw
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(entries.len(), 2);
    assert!(!entries[0].deduplicated);
    assert!(entries[1].deduplicated);
    assert_eq!(entries[0].sha256, expected_hex);
    assert_eq!(entries[1].sha256, expected_hex);
    assert_eq!(
        entries[0].blob_rel_path,
        format!("blobs/{}/{expected_hex}.bin", &expected_hex[..2])
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn artifact_oversized_wrong_token_and_aborted_stream_refusals() -> Result<(), Box<dyn Error>> {
    let (dir, pipe) = temp_session("refusals")?;
    let token = generate_token()?;
    let session_id = 0xCAFE_0002u64;

    let config = ReceiverConfig {
        pipe_name: pipe.clone(),
        token,
        session_id,
        session_dir: dir.clone(),
        max_bytes: 1024,
        drain_timeout_ms: 2000,
    };

    let server = ArtifactReceiverServer::bind(config)?;
    let (tx_stop, rx_stop) = watch::channel(false);
    let srv_task = tokio::spawn(async move { server.serve(rx_stop).await });

    // 1. Wrong-token refusal
    {
        let mut wrong_tok = token;
        wrong_tok[0] ^= 0xAA;
        let mut client = open_pipe_client_with_retry(&pipe, Duration::from_secs(2)).await?;
        client
            .write_all(&LocalIpcHello::new(session_id, wrong_tok).to_bytes())
            .await?;
        client.flush().await?;
        let mut probe = [0u8; 4];
        assert!(client.read_exact(&mut probe).await.is_err());
    }

    // 2. Oversized body refusal (declared 2048 > max_bytes 1024)
    {
        let mut client = open_pipe_client_with_retry(&pipe, Duration::from_secs(2)).await?;
        client
            .write_all(&LocalIpcHello::new(session_id, token).to_bytes())
            .await?;
        let hdr = make_frame(session_id, 201, ArtifactKind::Wasm, 0, 2048);
        client.write_all(&hdr.to_bytes()).await?;
        client.flush().await?;

        let mut ack_buf = [0u8; ARTIFACT_ACK_SIZE];
        client.read_exact(&mut ack_buf).await?;
        let ack = ArtifactAck::from_bytes(&ack_buf);
        assert_eq!(ack.status, ArtifactAckStatus::OVERSIZED);
        assert_eq!(ack.artifact_id, 201);
        assert_eq!(ack.sha256, [0u8; 32]);
    }

    // 3. Oversized metadata refusal (> MAX_ARTIFACT_META_BYTES)
    {
        let mut client = open_pipe_client_with_retry(&pipe, Duration::from_secs(2)).await?;
        client
            .write_all(&LocalIpcHello::new(session_id, token).to_bytes())
            .await?;
        let hdr = make_frame(
            session_id,
            202,
            ArtifactKind::Html,
            MAX_ARTIFACT_META_BYTES + 1,
            16,
        );
        client.write_all(&hdr.to_bytes()).await?;
        client.flush().await?;

        let mut ack_buf = [0u8; ARTIFACT_ACK_SIZE];
        client.read_exact(&mut ack_buf).await?;
        let ack = ArtifactAck::from_bytes(&ack_buf);
        assert_eq!(ack.status, ArtifactAckStatus::OVERSIZED);
        assert_eq!(ack.artifact_id, 202);
    }

    // 4. Aborted mid-stream transfer (declares 512 bytes, sends 64, disconnects)
    {
        let mut client = open_pipe_client_with_retry(&pipe, Duration::from_secs(2)).await?;
        client
            .write_all(&LocalIpcHello::new(session_id, token).to_bytes())
            .await?;
        let hdr = make_frame(session_id, 203, ArtifactKind::HttpResponseBody, 0, 512);
        client.write_all(&hdr.to_bytes()).await?;
        client.write_all(&[0x55u8; 64]).await?;
        client.flush().await?;
        drop(client);
    }

    tokio::time::sleep(Duration::from_millis(80)).await;
    let _ = tx_stop.send(true);
    let stats = srv_task.await??;

    assert!(stats.clean_shutdown);
    assert_eq!(stats.auth_failures, 1);
    assert_eq!(stats.refused_artifacts, 2);
    assert_eq!(stats.aborted_streams, 1);
    assert_eq!(stats.committed_artifacts, 0);

    // Zero blobs committed, zero manifest lines, zero leaked .tmp files!
    let manifest_raw = fs::read_to_string(dir.join("manifest.jsonl"))?;
    assert!(manifest_raw.is_empty());
    let tmp_entries = fs::read_dir(dir.join("blobs").join(".tmp"))?.count();
    assert_eq!(tmp_entries, 0, "aborted stream must not leak temp files");

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn artifact_fast_path_burst_and_large_streaming_dedup() -> Result<(), Box<dyn Error>> {
    let (dir, pipe) = temp_session("burst-large")?;
    let token = generate_token()?;
    let session_id = 0xCAFE_0003u64;

    let config = ReceiverConfig {
        pipe_name: pipe.clone(),
        token,
        session_id,
        session_dir: dir.clone(),
        max_bytes: 2 * 1024 * 1024,
        drain_timeout_ms: 2000,
    };

    let server = ArtifactReceiverServer::bind(config)?;
    let (tx_stop, rx_stop) = watch::channel(false);
    let srv_task = tokio::spawn(async move { server.serve(rx_stop).await });

    let mut client = open_pipe_client_with_retry(&pipe, Duration::from_secs(2)).await?;
    client
        .write_all(&LocalIpcHello::new(session_id, token).to_bytes())
        .await?;

    // 1. Burst 280 small artifacts (<= 256 KiB fast path) across 40 unique payloads (240 dedups)
    //    to also cross the 256-commit periodic sync_data boundary.
    let mut ack_buf = [0u8; ARTIFACT_ACK_SIZE];
    for i in 0..280u64 {
        let bucket = i % 40;
        let body = format!(r#"{{"header_bucket":{bucket},"val":"synthetic-payload"}}"#);
        let expected_sha: [u8; 32] = Sha256::digest(body.as_bytes()).into();
        let hdr = make_frame(
            session_id,
            1000 + i,
            ArtifactKind::HttpRequestBody,
            0,
            body.len() as u64,
        );
        client.write_all(&hdr.to_bytes()).await?;
        client.write_all(body.as_bytes()).await?;
        client.flush().await?;
        client.read_exact(&mut ack_buf).await?;
        let ack = ArtifactAck::from_bytes(&ack_buf);
        assert_eq!(ack.status, ArtifactAckStatus::OK);
        assert_eq!(ack.artifact_id, 1000 + i);
        assert_eq!(ack.sha256, expected_sha);
    }

    // 2. Large (> 256 KiB) streamed artifact + duplicate hitting known_blobs dedup
    let large_body: Vec<u8> = (0..300_000usize).map(|i| ((i * 31) % 251) as u8).collect();
    let large_sha: [u8; 32] = Sha256::digest(&large_body).into();
    let large_hex = hex::encode(large_sha);
    for aid in [5001u64, 5002u64] {
        let hdr = make_frame(
            session_id,
            aid,
            ArtifactKind::JavaScript,
            0,
            large_body.len() as u64,
        );
        client.write_all(&hdr.to_bytes()).await?;
        client.write_all(&large_body).await?;
        client.flush().await?;
        client.read_exact(&mut ack_buf).await?;
        let ack = ArtifactAck::from_bytes(&ack_buf);
        assert_eq!(ack.status, ArtifactAckStatus::OK);
        assert_eq!(ack.artifact_id, aid);
        assert_eq!(ack.sha256, large_sha);
    }

    drop(client);
    tokio::time::sleep(Duration::from_millis(50)).await;
    let _ = tx_stop.send(true);
    let stats = srv_task.await??;

    assert!(stats.clean_shutdown);
    assert_eq!(stats.committed_artifacts, 282);
    assert_eq!(stats.deduplicated_artifacts, 241);
    assert_eq!(stats.refused_artifacts, 0);
    assert_eq!(
        fs::read(
            dir.join("blobs")
                .join(&large_hex[..2])
                .join(format!("{large_hex}.bin"))
        )?,
        large_body
    );
    assert_eq!(fs::read_dir(dir.join("blobs").join(".tmp"))?.count(), 0);
    let manifest_lines = fs::read_to_string(dir.join("manifest.jsonl"))?
        .lines()
        .count();
    assert_eq!(manifest_lines, 282);

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
