use std::error::Error;
use std::fs;
use std::mem::{align_of, offset_of, size_of};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use foxtrace_proto::artifact::{
    ArtifactAck, ArtifactAckStatus, ArtifactDecodeError, ArtifactFrameHeader, ArtifactKind,
    ARTIFACT_ACK_SIZE, ARTIFACT_HEADER_SIZE, ARTIFACT_MAGIC, ARTIFACT_VERSION, MAX_ARTIFACT_BYTES,
    MAX_ARTIFACT_META_BYTES,
};
use foxtrace_proto::event::{
    EventCategory, EventDecodeError, EventFlags, EventHeader, EventRecord, EventType, StoredEvent,
    ALL_CATEGORIES_MASK, EVENT_HEADER_SIZE, EVENT_RECORD_SIZE, INLINE_PAYLOAD_SIZE,
    PROTOCOL_VERSION,
};
use foxtrace_proto::fs_util::{
    atomic_commit_immutable, atomic_write_file, monotonic_time_ns, unique_temp_path,
};
use foxtrace_proto::ipc::{
    IpcHelloError, LocalIpcHello, LOCAL_IPC_HELLO_SIZE, LOCAL_IPC_MAGIC, LOCAL_IPC_TOKEN_SIZE,
    LOCAL_IPC_VERSION,
};
use foxtrace_proto::job::JobObject;
use foxtrace_proto::token::{constant_time_eq, generate_token, load_token_file, write_token_file};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn unique_test_dir(prefix: &str) -> Result<PathBuf, Box<dyn Error>> {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "foxtrace-proto-test-{prefix}-{}-{seq}",
        std::process::id()
    ));
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

#[test]
fn struct_sizes_alignments_and_exact_field_offsets() {
    assert_eq!(size_of::<EventHeader>(), 192);
    assert_eq!(align_of::<EventHeader>(), 8);
    assert_eq!(size_of::<EventRecord>(), 320);
    assert_eq!(align_of::<EventRecord>(), 8);
    assert_eq!(size_of::<LocalIpcHello>(), 64);
    assert_eq!(align_of::<LocalIpcHello>(), 8);
    assert_eq!(size_of::<ArtifactFrameHeader>(), 64);
    assert_eq!(align_of::<ArtifactFrameHeader>(), 8);
    assert_eq!(size_of::<ArtifactAck>(), 48);
    assert_eq!(align_of::<ArtifactAck>(), 8);

    assert_eq!(offset_of!(EventHeader, protocol_version), 0);
    assert_eq!(offset_of!(EventHeader, header_size), 2);
    assert_eq!(offset_of!(EventHeader, category), 4);
    assert_eq!(offset_of!(EventHeader, event_type), 6);
    assert_eq!(offset_of!(EventHeader, payload_size), 8);
    assert_eq!(offset_of!(EventHeader, tab_id), 12);
    assert_eq!(offset_of!(EventHeader, sequence_number), 16);
    assert_eq!(offset_of!(EventHeader, monotonic_time_ns), 24);
    assert_eq!(offset_of!(EventHeader, session_id), 32);
    assert_eq!(offset_of!(EventHeader, process_id), 40);
    assert_eq!(offset_of!(EventHeader, thread_id), 44);
    assert_eq!(offset_of!(EventHeader, navigation_id), 48);
    assert_eq!(offset_of!(EventHeader, frame_id), 56);
    assert_eq!(offset_of!(EventHeader, artifact_id), 64);
    assert_eq!(offset_of!(EventHeader, parent_event_id), 72);
    assert_eq!(offset_of!(EventHeader, request_id), 80);
    assert_eq!(offset_of!(EventHeader, invocation_id), 88);
    assert_eq!(offset_of!(EventHeader, encoded_data_length), 96);
    assert_eq!(offset_of!(EventHeader, decoded_body_length), 104);
    assert_eq!(offset_of!(EventHeader, status_code), 112);
    assert_eq!(offset_of!(EventHeader, error_code), 116);
    assert_eq!(offset_of!(EventHeader, resource_type), 120);
    assert_eq!(offset_of!(EventHeader, flags), 122);
    assert_eq!(offset_of!(EventHeader, stream_id), 124);
    assert_eq!(offset_of!(EventHeader, site_id), 128);
    assert_eq!(offset_of!(EventHeader, reserved_pad), 132);
    assert_eq!(offset_of!(EventHeader, reserved), 136);
    assert_eq!(offset_of!(EventRecord, header), 0);
    assert_eq!(offset_of!(EventRecord, inline_payload), 192);

    assert_eq!(offset_of!(LocalIpcHello, magic), 0);
    assert_eq!(offset_of!(LocalIpcHello, version), 4);
    assert_eq!(offset_of!(LocalIpcHello, size), 6);
    assert_eq!(offset_of!(LocalIpcHello, session_id), 8);
    assert_eq!(offset_of!(LocalIpcHello, token), 16);
    assert_eq!(offset_of!(LocalIpcHello, reserved), 48);

    assert_eq!(offset_of!(ArtifactFrameHeader, magic), 0);
    assert_eq!(offset_of!(ArtifactFrameHeader, version), 4);
    assert_eq!(offset_of!(ArtifactFrameHeader, header_size), 6);
    assert_eq!(offset_of!(ArtifactFrameHeader, kind), 8);
    assert_eq!(offset_of!(ArtifactFrameHeader, flags), 10);
    assert_eq!(offset_of!(ArtifactFrameHeader, meta_json_len), 12);
    assert_eq!(offset_of!(ArtifactFrameHeader, session_id), 16);
    assert_eq!(offset_of!(ArtifactFrameHeader, artifact_id), 24);
    assert_eq!(offset_of!(ArtifactFrameHeader, creator_event_id), 32);
    assert_eq!(offset_of!(ArtifactFrameHeader, request_id), 40);
    assert_eq!(offset_of!(ArtifactFrameHeader, declared_len), 48);
    assert_eq!(offset_of!(ArtifactFrameHeader, reserved), 56);

    assert_eq!(offset_of!(ArtifactAck, magic), 0);
    assert_eq!(offset_of!(ArtifactAck, status), 4);
    assert_eq!(offset_of!(ArtifactAck, artifact_id), 8);
    assert_eq!(offset_of!(ArtifactAck, sha256), 16);
}

#[test]
fn event_record_safe_wire_roundtrip_and_validation() -> Result<(), Box<dyn Error>> {
    let mut rec = EventRecord::default();
    rec.header.category = EventCategory::Network as u16;
    rec.header.event_type = EventType::RequestInitiated as u16;
    rec.header.tab_id = 42;
    rec.header.sequence_number = 0x0102_0304_0506_0708;
    rec.header.monotonic_time_ns = 9_876_543_210;
    rec.header.session_id = 0xDEAD_BEEF_CAFE_BABE;
    rec.header.process_id = 1234;
    rec.header.thread_id = 5678;
    rec.header.navigation_id = 11;
    rec.header.frame_id = 22;
    rec.header.artifact_id = 33;
    rec.header.parent_event_id = 44;
    rec.header.request_id = 55;
    rec.header.invocation_id = 66;
    rec.header.encoded_data_length = -123;
    rec.header.decoded_body_length = 4567;
    rec.header.status_code = 200;
    rec.header.error_code = -5;
    rec.header.resource_type = 9;
    rec.header.flags = EventFlags::FROM_CACHE;
    rec.header.stream_id = 77;
    rec.header.site_id = 88;
    rec.header.reserved_pad = 99;
    rec.header.reserved[0] = 0xAA;
    rec.header.reserved[55] = 0x55;
    rec.set_inline_utf8(r#"{"method":"GET","url":"https://example.test/"}"#);

    let bytes = rec.to_bytes();
    assert_eq!(bytes.len(), EVENT_RECORD_SIZE);
    assert_eq!(&bytes[0..2], &PROTOCOL_VERSION.to_le_bytes());
    assert_eq!(&bytes[2..4], &(EVENT_HEADER_SIZE as u16).to_le_bytes());
    assert_eq!(&bytes[16..24], &0x0102_0304_0506_0708u64.to_le_bytes());
    assert_eq!(&bytes[32..40], &0xDEAD_BEEF_CAFE_BABEu64.to_le_bytes());
    assert_eq!(bytes[136], 0xAA);
    assert_eq!(bytes[191], 0x55);

    let decoded = EventRecord::from_bytes(&bytes);
    assert_eq!(decoded, rec);
    assert_eq!(
        decoded.validate()?,
        (EventCategory::Network, EventType::RequestInitiated)
    );

    let stored = StoredEvent::from_record(&decoded)?;
    assert_eq!(stored.schema, "foxtrace.event.v1");
    assert_eq!(
        stored.payload_utf8.as_deref(),
        Some(r#"{"method":"GET","url":"https://example.test/"}"#)
    );
    assert_eq!(stored.payload_hex, None);

    // Validation error checks
    let mut bad_ver = rec;
    bad_ver.header.protocol_version = 99;
    assert_eq!(
        bad_ver.validate(),
        Err(EventDecodeError::UnsupportedVersion(99))
    );

    let mut bad_hdr = rec;
    bad_hdr.header.header_size = 176;
    assert_eq!(
        bad_hdr.validate(),
        Err(EventDecodeError::InvalidHeaderSize(176))
    );

    let mut bad_cat = rec;
    bad_cat.header.category = 999;
    assert_eq!(
        bad_cat.validate(),
        Err(EventDecodeError::UnknownCategory(999))
    );

    let mut bad_type = rec;
    bad_type.header.event_type = 999;
    assert_eq!(bad_type.validate(), Err(EventDecodeError::UnknownType(999)));

    let mut bad_payload = rec;
    bad_payload.header.payload_size = (INLINE_PAYLOAD_SIZE as u32) + 1;
    assert_eq!(
        bad_payload.validate(),
        Err(EventDecodeError::PayloadTooLarge(
            (INLINE_PAYLOAD_SIZE as u32) + 1
        ))
    );

    // Multibyte UTF-8 truncation preserves valid UTF-8 char boundary
    let mut utf8_rec = EventRecord::default();
    utf8_rec.header.category = EventCategory::Runtime as u16;
    utf8_rec.header.event_type = EventType::ApiCall as u16;
    let long_utf8 = "🦊".repeat(40); // 160 bytes (4 bytes per char)
    utf8_rec.set_inline_utf8(&long_utf8);
    assert_eq!(utf8_rec.header.payload_size, 128);
    assert_ne!(utf8_rec.header.flags & EventFlags::PAYLOAD_TRUNCATED, 0);
    assert!(std::str::from_utf8(utf8_rec.payload_slice()).is_ok());

    let mut unaligned_utf8 = EventRecord::default();
    unaligned_utf8.header.category = EventCategory::Runtime as u16;
    unaligned_utf8.header.event_type = EventType::ApiCall as u16;
    let offset_utf8 = format!("a{}", "🦊".repeat(40)); // 1 + 160 bytes -> 128 lands mid-char
    unaligned_utf8.set_inline_utf8(&offset_utf8);
    assert_eq!(unaligned_utf8.header.payload_size, 125); // 1 + 31*4
    assert!(std::str::from_utf8(unaligned_utf8.payload_slice()).is_ok());

    assert_eq!(ALL_CATEGORIES_MASK & EventCategory::Canvas.bit(), EventCategory::Canvas.bit());
    assert_eq!(ALL_CATEGORIES_MASK & EventCategory::Runtime.bit(), EventCategory::Runtime.bit());
    assert_eq!(EventCategory::Unknown.bit(), 0);

    // Verify as_str() matches serde snake_case serialization for every category and type.
    for raw in 0u16..=64u16 {
        if let Ok(cat) = EventCategory::try_from(raw) {
            let serialized = serde_json::to_string(&cat)?;
            assert_eq!(serialized, format!("\"{}\"", cat.as_str()));
        }
        if let Ok(ty) = EventType::try_from(raw) {
            let serialized = serde_json::to_string(&ty)?;
            assert_eq!(serialized, format!("\"{}\"", ty.as_str()));
        }
    }
    Ok(())
}

#[test]
fn artifact_and_hello_safe_wire_roundtrip() -> Result<(), Box<dyn Error>> {
    let token = [0xABu8; LOCAL_IPC_TOKEN_SIZE];
    let hello = LocalIpcHello::new(0x1122_3344_5566_7788, token);
    let bytes = hello.to_bytes();
    assert_eq!(bytes.len(), LOCAL_IPC_HELLO_SIZE);
    assert_eq!(&bytes[0..4], &LOCAL_IPC_MAGIC.to_le_bytes());
    assert_eq!(&bytes[4..6], &LOCAL_IPC_VERSION.to_le_bytes());
    let decoded = LocalIpcHello::from_bytes(&bytes);
    assert_eq!(decoded, hello);
    decoded.verify(0x1122_3344_5566_7788, &token)?;

    let mut bad_token = token;
    bad_token[31] ^= 0x01;
    assert_eq!(
        decoded.verify(0x1122_3344_5566_7788, &bad_token),
        Err(IpcHelloError::InvalidToken)
    );
    assert_eq!(
        decoded.verify(999, &token),
        Err(IpcHelloError::SessionMismatch {
            got: 0x1122_3344_5566_7788,
            expected: 999,
        })
    );

    let frame = ArtifactFrameHeader {
        magic: ARTIFACT_MAGIC,
        version: ARTIFACT_VERSION,
        header_size: ARTIFACT_HEADER_SIZE as u16,
        kind: ArtifactKind::JavaScript as u16,
        flags: 0x0003,
        meta_json_len: 128,
        session_id: 42,
        artifact_id: 1001,
        creator_event_id: 2002,
        request_id: 3003,
        declared_len: 4096,
        reserved: [1, 2, 3, 4, 5, 6, 7, 8],
    };
    let fbytes = frame.to_bytes();
    assert_eq!(fbytes.len(), ARTIFACT_HEADER_SIZE);
    assert_eq!(ArtifactFrameHeader::from_bytes(&fbytes), frame);
    assert_eq!(frame.validate()?, ArtifactKind::JavaScript);
    assert_eq!(
        frame.validate_with_limit(2048),
        Err(ArtifactDecodeError::BodyTooLarge {
            length: 4096,
            max_bytes: 2048,
        })
    );

    let mut huge_meta = frame;
    huge_meta.meta_json_len = MAX_ARTIFACT_META_BYTES + 1;
    assert_eq!(
        huge_meta.validate(),
        Err(ArtifactDecodeError::MetadataTooLarge(
            MAX_ARTIFACT_META_BYTES + 1
        ))
    );

    let mut huge_body = frame;
    huge_body.declared_len = MAX_ARTIFACT_BYTES + 1;
    assert_eq!(
        huge_body.validate(),
        Err(ArtifactDecodeError::BodyTooLarge {
            length: MAX_ARTIFACT_BYTES + 1,
            max_bytes: MAX_ARTIFACT_BYTES,
        })
    );

    let sha = [0x42u8; 32];
    let ack = ArtifactAck::ok(1001, sha);
    let abytes = ack.to_bytes();
    assert_eq!(abytes.len(), ARTIFACT_ACK_SIZE);
    assert_eq!(ArtifactAck::from_bytes(&abytes), ack);
    assert_eq!(ack.status, ArtifactAckStatus::OK);

    let err_ack = ArtifactAck::err(1001, ArtifactAckStatus::OVERSIZED);
    assert_eq!(err_ack.status, ArtifactAckStatus::OVERSIZED);
    assert_eq!(err_ack.sha256, [0u8; 32]);
    Ok(())
}

#[test]
fn constant_time_token_comparison_and_csprng() -> Result<(), Box<dyn Error>> {
    let t1 = generate_token()?;
    let t2 = generate_token()?;
    assert_ne!(t1, [0u8; LOCAL_IPC_TOKEN_SIZE]);
    assert_ne!(t2, [0u8; LOCAL_IPC_TOKEN_SIZE]);
    assert_ne!(t1, t2);

    assert!(constant_time_eq(&t1, &t1));
    assert!(!constant_time_eq(&t1, &t2));

    let mut first_bit = t1;
    first_bit[0] ^= 0x01;
    assert!(!constant_time_eq(&t1, &first_bit));

    let mut last_bit = t1;
    last_bit[LOCAL_IPC_TOKEN_SIZE - 1] ^= 0x80;
    assert!(!constant_time_eq(&t1, &last_bit));

    let dir = unique_test_dir("token")?;
    let tok_path = dir.join("nested").join("session.token");
    write_token_file(&tok_path, &t1)?;
    let loaded = load_token_file(&tok_path)?;
    assert_eq!(loaded, t1);

    // Invalid hex rejection
    let bad_path = dir.join("bad.token");
    fs::write(&bad_path, "not-valid-hex!!!")?;
    assert!(load_token_file(&bad_path).is_err());

    // Wrong length rejection
    let short_path = dir.join("short.token");
    fs::write(&short_path, "deadbeef")?;
    assert!(load_token_file(&short_path).is_err());

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn atomic_fs_helpers_and_monotonic_clock() -> Result<(), Box<dyn Error>> {
    let t1 = monotonic_time_ns();
    std::thread::sleep(Duration::from_millis(2));
    let t2 = monotonic_time_ns();
    assert!(t1 > 0);
    assert!(t2 >= t1);

    let dir = unique_test_dir("fsutil")?;
    let target = dir.join("state.json");
    atomic_write_file(&target, b"{\"v\":1}")?;
    assert_eq!(fs::read(&target)?, b"{\"v\":1}");
    atomic_write_file(&target, b"{\"v\":2}")?;
    assert_eq!(fs::read(&target)?, b"{\"v\":2}");

    // Immutable blob commit: first succeeds, second deduplicates without overwriting
    let blob_dst = dir.join("blob.bin");
    let tmp1 = unique_temp_path(&dir, "blob1");
    fs::write(&tmp1, b"immutable-payload-v1")?;
    assert!(atomic_commit_immutable(&tmp1, &blob_dst)?);
    assert_eq!(fs::read(&blob_dst)?, b"immutable-payload-v1");

    let tmp2 = unique_temp_path(&dir, "blob2");
    fs::write(&tmp2, b"different-bytes-must-not-overwrite")?;
    assert!(!atomic_commit_immutable(&tmp2, &blob_dst)?);
    assert_eq!(fs::read(&blob_dst)?, b"immutable-payload-v1");
    let _ = fs::remove_file(&tmp2);

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[cfg(windows)]
#[tokio::test]
async fn windows_pipe_dacl_roundtrip_and_wrong_token_refusal() -> Result<(), Box<dyn Error>> {
    use foxtrace_proto::win_pipe::{
        create_restricted_pipe_server, current_user_only_sddl, current_user_sid_string,
        open_pipe_client, query_pipe_dacl_sddl, validate_pipe_name,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // Pipe name validation checks
    assert!(validate_pipe_name(r"\\.\pipe\foxtrace-ok-123").is_ok());
    assert!(validate_pipe_name("foxtrace-missing-prefix").is_err());
    assert!(validate_pipe_name(r"\\.\pipe\").is_err());
    assert!(validate_pipe_name(r"\\.\pipe\a\..\b").is_err());

    let sid = current_user_sid_string()?;
    assert!(sid.starts_with("S-1-"), "unexpected SID: {sid}");
    let expected_sddl = current_user_only_sddl()?;
    assert_eq!(expected_sddl, format!("D:P(A;;GA;;;{sid})"));

    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let pipe_name = format!(
        r"\\.\pipe\foxtrace-proto-test-{}-{seq}",
        std::process::id()
    );
    let session_id = 0x55AA_1234_9988_7766u64;
    let token = generate_token()?;

    let server = create_restricted_pipe_server(&pipe_name, true)?;
    let kernel_sddl = query_pipe_dacl_sddl(&server)?;
    assert!(
        kernel_sddl.starts_with("D:P"),
        "kernel DACL must be protected (D:P), got: {kernel_sddl}"
    );
    assert!(
        kernel_sddl.contains(&sid) || (sid == "S-1-5-18" && kernel_sddl.contains(";;;SY)")),
        "kernel DACL must grant access to current user SID {sid}, got: {kernel_sddl}"
    );
    // Ensure only a single ACE exists in the DACL (no Everyone/Users/Authenticated Users ACEs).
    let ace_count = kernel_sddl.matches('(').count();
    assert_eq!(
        ace_count, 1,
        "kernel DACL must contain exactly 1 ACE for current user, got: {kernel_sddl}"
    );

    // Roundtrip #1: Valid hello + 320B EventRecord
    let pipe_clone = pipe_name.clone();
    let server_task = tokio::spawn(async move {
        let mut srv = server;
        srv.connect().await?;
        let mut hello_buf = [0u8; LOCAL_IPC_HELLO_SIZE];
        srv.read_exact(&mut hello_buf).await?;
        let hello = LocalIpcHello::from_bytes(&hello_buf);
        hello.verify(session_id, &token).map_err(std::io::Error::other)?;

        let mut rec_buf = [0u8; EVENT_RECORD_SIZE];
        srv.read_exact(&mut rec_buf).await?;
        let rec = EventRecord::from_bytes(&rec_buf);
        // Echo back payload size as 4-byte confirmation
        srv.write_all(&rec.header.payload_size.to_le_bytes()).await?;
        srv.flush().await?;
        Ok::<EventRecord, std::io::Error>(rec)
    });

    let mut client = open_pipe_client(&pipe_clone)?;
    let hello = LocalIpcHello::new(session_id, token);
    client.write_all(&hello.to_bytes()).await?;
    let mut rec = EventRecord::default();
    rec.header.category = EventCategory::Canvas as u16;
    rec.header.event_type = EventType::ApiCall as u16;
    rec.header.session_id = session_id;
    rec.header.sequence_number = 1;
    rec.set_inline_utf8("HTMLCanvasElement.toDataURL");
    client.write_all(&rec.to_bytes()).await?;
    client.flush().await?;

    let mut ack = [0u8; 4];
    client.read_exact(&mut ack).await?;
    assert_eq!(u32::from_le_bytes(ack), rec.header.payload_size);
    drop(client);

    let received = server_task.await??;
    assert_eq!(received, rec);

    // Roundtrip #2: Wrong-token refusal
    let seq2 = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let bad_pipe = format!(
        r"\\.\pipe\foxtrace-proto-badtok-{}-{seq2}",
        std::process::id()
    );
    let bad_srv = create_restricted_pipe_server(&bad_pipe, true)?;
    let bad_server_task = tokio::spawn(async move {
        let mut srv = bad_srv;
        srv.connect().await?;
        let mut hello_buf = [0u8; LOCAL_IPC_HELLO_SIZE];
        srv.read_exact(&mut hello_buf).await?;
        let hello = LocalIpcHello::from_bytes(&hello_buf);
        match hello.verify(session_id, &token) {
            Ok(()) => Ok::<bool, std::io::Error>(true),
            Err(_) => {
                // Fail closed: drop server handle immediately without reading more.
                drop(srv);
                Ok::<bool, std::io::Error>(false)
            }
        }
    });

    let mut bad_token = token;
    bad_token[0] ^= 0xFF;
    let mut bad_client = open_pipe_client(&bad_pipe)?;
    let bad_hello = LocalIpcHello::new(session_id, bad_token);
    bad_client.write_all(&bad_hello.to_bytes()).await?;
    bad_client.flush().await?;
    let mut probe = [0u8; 4];
    let read_res = bad_client.read_exact(&mut probe).await;
    assert!(
        read_res.is_err(),
        "client with wrong token must observe closed pipe"
    );
    let accepted = bad_server_task.await??;
    assert!(!accepted, "server must refuse wrong token");
    Ok(())
}

#[cfg(windows)]
#[test]
fn job_object_creation_and_kill_on_close() -> Result<(), Box<dyn Error>> {
    use std::process::{Command, Stdio};

    let job = JobObject::create_kill_on_close()?;
    let mut child = Command::new("cmd.exe")
        .args(["/C", "ping -n 30 127.0.0.1 > NUL"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;

    job.assign_child(&child)?;
    let start = Instant::now();
    // Dropping the JobObject must immediately terminate the assigned child tree.
    drop(job);

    let status = child.wait()?;
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(10),
        "child should have been killed immediately on JobObject close, elapsed={elapsed:?}, status={status}"
    );
    Ok(())
}

#[test]
fn recording_binary_layouts_and_roundtrips() -> Result<(), Box<dyn Error>> {
    use foxtrace_proto::recording::{
        RecordingChunkHeader, RecordingChunkKind, RecordingDecodeError, RecordingFileHeader,
        RecordingFooter, RecordingMode, FTREC_CHUNK_HEADER_SIZE, FTREC_FILE_HEADER_SIZE,
        FTREC_FOOTER_MAGIC, FTREC_FOOTER_SIZE, FTREC_MAGIC, MAX_RECORDING_CHUNK_BYTES,
    };

    assert_eq!(size_of::<RecordingFileHeader>(), FTREC_FILE_HEADER_SIZE);
    assert_eq!(align_of::<RecordingFileHeader>(), 8);
    assert_eq!(size_of::<RecordingChunkHeader>(), FTREC_CHUNK_HEADER_SIZE);
    assert_eq!(align_of::<RecordingChunkHeader>(), 8);
    assert_eq!(size_of::<RecordingFooter>(), FTREC_FOOTER_SIZE);
    assert_eq!(align_of::<RecordingFooter>(), 8);

    assert_eq!(offset_of!(RecordingFileHeader, magic), 0);
    assert_eq!(offset_of!(RecordingFileHeader, session_id), 16);
    assert_eq!(offset_of!(RecordingFileHeader, started_monotonic_ns), 32);
    assert_eq!(offset_of!(RecordingFileHeader, reserved), 40);

    assert_eq!(offset_of!(RecordingChunkHeader, kind), 0);
    assert_eq!(offset_of!(RecordingChunkHeader, payload_len), 4);
    assert_eq!(offset_of!(RecordingChunkHeader, sequence_number), 8);
    assert_eq!(offset_of!(RecordingChunkHeader, invocation_id), 24);
    assert_eq!(offset_of!(RecordingChunkHeader, site_id), 32);

    assert_eq!(offset_of!(RecordingFooter, magic), 0);
    assert_eq!(offset_of!(RecordingFooter, chunk_count), 8);
    assert_eq!(offset_of!(RecordingFooter, total_payload_bytes), 16);
    assert_eq!(offset_of!(RecordingFooter, sha256), 24);

    let fh = RecordingFileHeader::new(0x1234, 88, 99, RecordingMode::Complete, 777_777);
    let fh_bytes = fh.to_bytes();
    assert_eq!(&fh_bytes[0..8], &FTREC_MAGIC);
    assert_eq!(RecordingFileHeader::from_bytes(&fh_bytes), fh);
    assert_eq!(fh.validate()?, RecordingMode::Complete);

    let mut bad_fh = fh;
    bad_fh.magic[0] = b'X';
    assert_eq!(bad_fh.validate(), Err(RecordingDecodeError::InvalidMagic));

    let ch = RecordingChunkHeader::new(RecordingChunkKind::WasmFlow, 256, 42, 888_888, 55, 7);
    let ch_bytes = ch.to_bytes();
    assert_eq!(RecordingChunkHeader::from_bytes(&ch_bytes), ch);
    assert_eq!(ch.validate()?, RecordingChunkKind::WasmFlow);

    let mut huge_ch = ch;
    huge_ch.payload_len = MAX_RECORDING_CHUNK_BYTES + 1;
    assert_eq!(
        huge_ch.validate(),
        Err(RecordingDecodeError::ChunkTooLarge(
            MAX_RECORDING_CHUNK_BYTES + 1
        ))
    );

    let ft = RecordingFooter::new(10, 4096, [0x7Au8; 32]);
    let ft_bytes = ft.to_bytes();
    assert_eq!(&ft_bytes[0..8], &FTREC_FOOTER_MAGIC);
    assert_eq!(RecordingFooter::from_bytes(&ft_bytes), ft);
    ft.validate_magic()?;

    assert_eq!("off".parse::<RecordingMode>()?, RecordingMode::Off);
    assert_eq!("light".parse::<RecordingMode>()?, RecordingMode::Light);
    assert_eq!("complete".parse::<RecordingMode>()?, RecordingMode::Complete);
    assert!("invalid".parse::<RecordingMode>().is_err());
    Ok(())
}

#[tokio::test]
async fn control_request_validation_and_frame_bounds() -> Result<(), Box<dyn Error>> {
    use foxtrace_proto::control::{
        is_exact_http_origin, read_control_frame, ArmedSiteKind, ArmedSiteSpec, ControlCommand,
        ControlError, ControlRequest, DebuggerAction, MAX_CONTROL_FRAME_BYTES,
        MAX_WASM_MEMORY_READ_BYTES,
    };

    let sha = "a".repeat(64);
    let sid = 42u64;

    assert!(is_exact_http_origin("https://example.test"));
    assert!(is_exact_http_origin("http://127.0.0.1:8443"));
    assert!(is_exact_http_origin("http://[::1]:8080"));
    assert!(!is_exact_http_origin("https://*.example.test"));
    assert!(!is_exact_http_origin("https://example.test/path"));
    assert!(!is_exact_http_origin("javascript:alert(1)"));
    assert!(!is_exact_http_origin("https://example.test:0"));

    // Valid requests
    let r_arm = ControlRequest::new(
        1,
        sid,
        ControlCommand::UpdateArmedSites {
            sites: vec![ArmedSiteSpec {
                site_id: 10,
                kind: ArmedSiteKind::WasmBrTable,
                script_sha256: sha.clone(),
                bytecode_offset: 64,
                sample_budget: 256,
                watch_frame_slots: Vec::new(),
                capture_stack_top: 0,
            }],
            replace: true,
        },
    );
    r_arm.validate(sid)?;

    let r_wasm = ControlRequest::new(
        2,
        sid,
        ControlCommand::ReadWasmMemory {
            tab_id: 1,
            frame_id: 2,
            module_sha256: sha.clone(),
            instance_id: 3,
            memory_index: 0,
            offset: 0,
            length: MAX_WASM_MEMORY_READ_BYTES,
        },
    );
    r_wasm.validate(sid)?;

    // Reject > 1 MiB Wasm memory read
    let r_wasm_huge = ControlRequest::new(
        3,
        sid,
        ControlCommand::ReadWasmMemory {
            tab_id: 1,
            frame_id: 2,
            module_sha256: sha.clone(),
            instance_id: 3,
            memory_index: 0,
            offset: 0,
            length: MAX_WASM_MEMORY_READ_BYTES + 1,
        },
    );
    assert!(r_wasm_huge.validate(sid).is_err());

    // Reject wildcard origin in ArmDocumentStart
    let r_wild = ControlRequest::new(
        4,
        sid,
        ControlCommand::ArmDocumentStart {
            origin: "https://*.target.test".to_owned(),
            script_id: "s1".to_owned(),
            source: "1+1".to_owned(),
            enabled: true,
        },
    );
    assert!(r_wild.validate(sid).is_err());

    // Reject out-of-range site_id >= 2048
    let r_site = ControlRequest::new(
        5,
        sid,
        ControlCommand::UpdateArmedSites {
            sites: vec![ArmedSiteSpec {
                site_id: 2048,
                kind: ArmedSiteKind::JsDispatch,
                script_sha256: sha.clone(),
                bytecode_offset: 0,
                sample_budget: 10,
                watch_frame_slots: Vec::new(),
                capture_stack_top: 0,
            }],
            replace: false,
        },
    );
    assert!(r_site.validate(sid).is_err());

    // Reject breakpoint line 0
    let r_bp0 = ControlRequest::new(
        6,
        sid,
        ControlCommand::DebuggerCommand {
            tab_id: 1,
            action: DebuggerAction::SetBreakpoint {
                script_sha256: sha,
                line: 0,
                column: 0,
                condition: None,
            },
        },
    );
    assert!(r_bp0.validate(sid).is_err());

    // Oversized frame header (> 16 MiB) must fail BEFORE allocation!
    let oversized_len = (MAX_CONTROL_FRAME_BYTES as u32) + 1;
    let mut cursor = std::io::Cursor::new(oversized_len.to_le_bytes());
    let frame_err = read_control_frame::<_, ControlRequest>(&mut cursor).await;
    assert!(matches!(
        frame_err,
        Err(ControlError::InvalidFrameLength(len)) if len == MAX_CONTROL_FRAME_BYTES + 1
    ));
    Ok(())
}

#[cfg(windows)]
#[tokio::test]
async fn windows_control_pipe_roundtrip_and_wrong_token_refusal() -> Result<(), Box<dyn Error>> {
    use foxtrace_proto::control::{
        accept_control_hello, read_control_frame, write_control_frame, ArmedSiteKind,
        ArmedSiteSpec, ControlClient, ControlCommand, ControlErrorCode, ControlRequest,
        ControlResponse, DebuggerAction,
    };
    use foxtrace_proto::win_pipe::{create_restricted_pipe_server, open_pipe_client};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let pipe_name = format!(r"\\.\pipe\foxtrace-ctl-test-{}-{seq}", std::process::id());
    let session_id = 0xC710_0001u64;
    let token = generate_token()?;
    let sha = "b".repeat(64);

    let srv = create_restricted_pipe_server(&pipe_name, true)?;
    let server_task = tokio::spawn(async move {
        let mut pipe = srv;
        pipe.connect().await?;
        accept_control_hello(&mut pipe, session_id, &token, Duration::from_secs(2))
            .await
            .map_err(std::io::Error::other)?;

        for _ in 0..6 {
            let req: ControlRequest = read_control_frame(&mut pipe)
                .await
                .map_err(std::io::Error::other)?;
            req.validate(session_id).map_err(std::io::Error::other)?;
            let resp = match req.command {
                ControlCommand::DebuggerCommand { .. } => ControlResponse::err(
                    req.request_id,
                    ControlErrorCode::CapabilityDisabled,
                    "pausing_debugger not enabled",
                ),
                _ => ControlResponse::ok(
                    req.request_id,
                    Some(serde_json::json!({ "handled": req.request_id })),
                ),
            };
            write_control_frame(&mut pipe, &resp)
                .await
                .map_err(std::io::Error::other)?;
        }
        Ok::<(), std::io::Error>(())
    });

    let mut client =
        ControlClient::connect(&pipe_name, session_id, token, Duration::from_secs(2)).await?;

    let requests = [
        ControlRequest::new(
            1,
            session_id,
            ControlCommand::UpdateArmedSites {
                sites: vec![ArmedSiteSpec {
                    site_id: 5,
                    kind: ArmedSiteKind::JsDispatch,
                    script_sha256: sha.clone(),
                    bytecode_offset: 12,
                    sample_budget: 64,
                    watch_frame_slots: vec![0, 1],
                    capture_stack_top: 2,
                }],
                replace: true,
            },
        ),
        ControlRequest::new(
            2,
            session_id,
            ControlCommand::EvalConsole {
                tab_id: 7,
                frame_id: 0,
                expression: "1 + 2".to_owned(),
                ephemeral_context: false,
                timeout_ms: 2000,
            },
        ),
        ControlRequest::new(
            3,
            session_id,
            ControlCommand::ArmDocumentStart {
                origin: "https://example.test".to_owned(),
                script_id: "hook-1".to_owned(),
                source: "console.log('ok')".to_owned(),
                enabled: true,
            },
        ),
        ControlRequest::new(
            4,
            session_id,
            ControlCommand::ReadWasmMemory {
                tab_id: 7,
                frame_id: 0,
                module_sha256: sha.clone(),
                instance_id: 1,
                memory_index: 0,
                offset: 0,
                length: 64,
            },
        ),
        ControlRequest::new(
            5,
            session_id,
            ControlCommand::DebuggerCommand {
                tab_id: 7,
                action: DebuggerAction::StepOver,
            },
        ),
        ControlRequest::new(
            6,
            session_id,
            ControlCommand::RequestShutdownFlush { timeout_ms: 2000 },
        ),
    ];

    for req in &requests {
        let resp = client.send_request(req, Duration::from_secs(2)).await?;
        assert_eq!(resp.request_id, req.request_id);
        if req.request_id == 5 {
            assert!(!resp.ok);
            assert_eq!(resp.error_code, Some(ControlErrorCode::CapabilityDisabled));
        } else {
            assert!(resp.ok);
        }
    }
    drop(client);
    server_task.await??;

    // Wrong-token refusal on control pipe
    let seq2 = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let bad_pipe = format!(r"\\.\pipe\foxtrace-ctl-bad-{}-{seq2}", std::process::id());
    let bad_srv = create_restricted_pipe_server(&bad_pipe, true)?;
    let bad_task = tokio::spawn(async move {
        let mut pipe = bad_srv;
        pipe.connect().await?;
        let auth = accept_control_hello(&mut pipe, session_id, &token, Duration::from_secs(2)).await;
        Ok::<bool, std::io::Error>(auth.is_ok())
    });

    let mut wrong_tok = token;
    wrong_tok[15] ^= 0xFF;
    let mut bad_client = open_pipe_client(&bad_pipe)?;
    bad_client
        .write_all(&LocalIpcHello::new(session_id, wrong_tok).to_bytes())
        .await?;
    bad_client.flush().await?;
    let mut probe = [0u8; 4];
    assert!(bad_client.read_exact(&mut probe).await.is_err());
    assert!(!bad_task.await??);
    Ok(())
}

#[test]
fn m7_wp4_event_recording_and_armed_site_compat_roundtrips() -> Result<(), Box<dyn Error>> {
    use foxtrace_proto::control::{
        ArmedSiteKind, ArmedSiteSpec, ControlCommand, ControlRequest, MAX_CAPTURE_STACK_TOP,
        MAX_WATCH_FRAME_SLOTS,
    };
    use foxtrace_proto::recording::{
        RecordingChunkHeader, RecordingChunkKind, RecordingKindCounts,
    };

    // 1. New EventType variants (46 & 47): binary EventRecord + StoredEvent + serde snake_case.
    for (raw, expected, name, cat) in [
        (
            46u16,
            EventType::SelfReflectionProbe,
            "self_reflection_probe",
            EventCategory::Runtime,
        ),
        (
            47u16,
            EventType::DynamicCodeEvaluated,
            "dynamic_code_evaluated",
            EventCategory::Vm,
        ),
    ] {
        assert_eq!(EventType::try_from(raw)?, expected);
        assert_eq!(expected.as_str(), name);
        assert_eq!(serde_json::to_string(&expected)?, format!("\"{name}\""));

        let mut rec = EventRecord::default();
        rec.header.category = cat as u16;
        rec.header.event_type = raw;
        rec.header.session_id = 0x7777;
        rec.header.sequence_number = u64::from(raw);
        rec.set_inline_utf8(r#"{"probe":"synthetic"}"#);
        let bytes = rec.to_bytes();
        let decoded = EventRecord::from_bytes(&bytes);
        assert_eq!(decoded.validate()?, (cat, expected));
        let stored = StoredEvent::from_record(&decoded)?;
        assert_eq!(stored.event_type, expected);
        assert_eq!(stored.category, cat);
    }

    // 2. RecordingChunkKind::CallSiteMonomorphicValue (7) + legacy RecordingKindCounts compat.
    assert_eq!(
        RecordingChunkKind::try_from(7u16)?,
        RecordingChunkKind::CallSiteMonomorphicValue
    );
    assert_eq!(
        RecordingChunkKind::CallSiteMonomorphicValue.as_str(),
        "call_site_monomorphic_value"
    );
    assert_eq!(
        serde_json::to_string(&RecordingChunkKind::CallSiteMonomorphicValue)?,
        "\"call_site_monomorphic_value\""
    );
    let ch = RecordingChunkHeader::new(
        RecordingChunkKind::CallSiteMonomorphicValue,
        64,
        10,
        1_000_000,
        99,
        128,
    );
    let ch_roundtrip = RecordingChunkHeader::from_bytes(&ch.to_bytes());
    assert_eq!(ch_roundtrip, ch);
    assert_eq!(
        ch_roundtrip.validate()?,
        RecordingChunkKind::CallSiteMonomorphicValue
    );

    let legacy_counts_json = r#"{
        "branch": 5,
        "external_input": 2,
        "wasm_flow": 1,
        "host_return": 0,
        "memory_snapshot": 0,
        "stream_checkpoint": 1
    }"#;
    let mut counts: RecordingKindCounts = serde_json::from_str(legacy_counts_json)?;
    assert_eq!(counts.call_site_monomorphic_value, 0);
    counts.record(RecordingChunkKind::CallSiteMonomorphicValue);
    assert_eq!(counts.call_site_monomorphic_value, 1);
    let mut other = RecordingKindCounts::default();
    other.record(RecordingChunkKind::CallSiteMonomorphicValue);
    counts.add_assign(&other);
    assert_eq!(counts.call_site_monomorphic_value, 2);

    // 3. ArmedSiteSpec backward-compatible JSON + watch_frame_slots / capture_stack_top bounds.
    let sha = "c".repeat(64);
    let legacy_site_json = format!(
        r#"{{"site_id":3,"kind":"js_dispatch","script_sha256":"{sha}","bytecode_offset":48}}"#
    );
    let legacy_site: ArmedSiteSpec = serde_json::from_str(&legacy_site_json)?;
    assert_eq!(legacy_site.sample_budget, 1_024);
    assert!(legacy_site.watch_frame_slots.is_empty());
    assert_eq!(legacy_site.capture_stack_top, 0);

    let max_ok = ControlRequest::new(
        101,
        55,
        ControlCommand::UpdateArmedSites {
            sites: vec![ArmedSiteSpec {
                site_id: 4,
                kind: ArmedSiteKind::JsDispatch,
                script_sha256: sha.clone(),
                bytecode_offset: 64,
                sample_budget: 128,
                watch_frame_slots: (0..MAX_WATCH_FRAME_SLOTS as u16).collect(),
                capture_stack_top: MAX_CAPTURE_STACK_TOP,
            }],
            replace: true,
        },
    );
    max_ok.validate(55)?;
    let encoded_req = serde_json::to_string(&max_ok)?;
    let decoded_req: ControlRequest = serde_json::from_str(&encoded_req)?;
    assert_eq!(decoded_req, max_ok);

    // Reject watch_frame_slots.len() > 8
    let too_many_slots = ControlRequest::new(
        102,
        55,
        ControlCommand::UpdateArmedSites {
            sites: vec![ArmedSiteSpec {
                site_id: 4,
                kind: ArmedSiteKind::JsDispatch,
                script_sha256: sha.clone(),
                bytecode_offset: 64,
                sample_budget: 128,
                watch_frame_slots: (0..=(MAX_WATCH_FRAME_SLOTS as u16)).collect(),
                capture_stack_top: 0,
            }],
            replace: false,
        },
    );
    assert!(too_many_slots.validate(55).is_err());

    // Reject capture_stack_top > 4
    let too_deep_stack = ControlRequest::new(
        103,
        55,
        ControlCommand::UpdateArmedSites {
            sites: vec![ArmedSiteSpec {
                site_id: 4,
                kind: ArmedSiteKind::JsDispatch,
                script_sha256: sha,
                bytecode_offset: 64,
                sample_budget: 128,
                watch_frame_slots: vec![0],
                capture_stack_top: MAX_CAPTURE_STACK_TOP + 1,
            }],
            replace: false,
        },
    );
    assert!(too_deep_stack.validate(55).is_err());

    Ok(())
}
