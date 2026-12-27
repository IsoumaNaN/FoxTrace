/* -*- Mode: C++; tab-width: 2; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// Standalone ABI layout probe and lock-free policy/ring self-test.
// Compiled by tests/abi/verify_cpp_rust_layout.py under both C++17 and C++20.

#include <atomic>
#include <cinttypes>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <memory>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "FoxTraceEvent.h"
#include "FoxTracePolicy.h"
#include "FoxTraceRecording.h"
#include "FoxTraceRing.h"
#include "FoxTraceSha256.h"
#include "FoxTraceControlServer.h"

namespace mozilla::foxtrace {

// Stub out-of-line WebIDL entrypoint for standalone ABI test linkage.
void RecordWebIdlSite(JSContext* /*aCx*/, EventCategory /*aCategory*/,
                      EventType /*aType*/, uint32_t /*aSiteId*/,
                      const char* /*aOpName*/) noexcept {}

}  // namespace mozilla::foxtrace

namespace {

using namespace mozilla::foxtrace;

bool AssertTrue(bool aCond, const char* aMsg) {
  if (!aCond) {
    std::fprintf(stderr, "[FAIL] %s\n", aMsg);
    return false;
  }
  return true;
}

int RunSelfTests() {
  bool ok = true;
  auto check = [&ok](bool aCond, const char* aMsg) {
    if (!AssertTrue(aCond, aMsg)) {
      ok = false;
    }
  };

  // 1. Policy inactive fast-path, first-hit bitmask, armed sites, quiet mode.
  DisableCaptureImmediately();
  ResetFirstHitSites();
  ClearArmedSites();

  check(!IsCategoryActive(EventCategory::Navigator),
        "inactive navigator must be false");
  check((!ShouldRecordSite<EventCategory::Navigator, 42u>()),
        "inactive ShouldRecordSite must be false");

  SessionPolicy pol{};
  pol.session_id = 0x123456789ABCDEF0ULL;
  pol.active_category_mask =
      CategoryBit(EventCategory::Navigator) | CategoryBit(EventCategory::Canvas);
  pol.expiry_ns = 0;
  pol.flags = PolicyFlags::kQuietMode | PolicyFlags::kCaptureCanvasImages;
  ApplySessionPolicy(pol, true);

  check(IsCategoryActive(EventCategory::Navigator),
        "active navigator must be true");
  check(!IsCategoryActive(EventCategory::Network),
        "unmasked network must be false");
  check(IsQuietModeActive(), "quiet mode must be active");
  check(ShouldCaptureCanvasImages(),
        "canvas images capture must be active");

  check((ShouldRecordSite<EventCategory::Navigator, 42u>()),
        "first hit for site 42 must succeed");
  for (int i = 0; i < 1000; ++i) {
    check((!ShouldRecordSite<EventCategory::Navigator, 42u>()),
          "repeat hit for site 42 must be suppressed");
  }
  check((ShouldRecordSite<EventCategory::Navigator, 43u>()),
        "first hit for distinct site 43 must succeed");

  ResetFirstHitSites();
  check((ShouldRecordSite<EventCategory::Navigator, 42u>()),
        "reset must re-arm site 42");

  // Pausing debugger flag overrides quiet mode suppression.
  pol.flags |= PolicyFlags::kPausingDebugger | PolicyFlags::kMetadataOnly;
  ApplySessionPolicy(pol, false);
  check(!IsQuietModeActive(),
        "pausing debugger must override quiet mode");
  check(!ShouldCaptureCanvasImages(),
        "metadata-only must disable canvas images");

  const uint32_t armed[] = {7u, 512u, 2047u, 9999u};
  SetArmedSites(armed, 4u);
  check(IsSiteArmed(7u), "site 7 must be armed");
  check(IsSiteArmed(512u), "site 512 must be armed");
  check(IsSiteArmed(2047u), "site 2047 must be armed");
  check(!IsSiteArmed(8u), "site 8 must not be armed");
  check(!IsSiteArmed(2048u), "out-of-range site must not be armed");

  // Monotonic clock & expiry check.
  const uint64_t t1 = MonotonicTimeNs();
  const uint64_t t2 = MonotonicTimeNs();
  check(t1 > 0 && t2 >= t1, "MonotonicTimeNs must be >0 and monotonic");
  pol.expiry_ns = t1;
  ApplySessionPolicy(pol, false);
  check(!CheckNotExpired(t1 + 1u), "expired session must fail check");
  check(!IsAnyCategoryActive(), "expiry must auto-disable capture");

  // 2. UTF-8 boundary-safe truncation & StreamEnd JSON formatting.
  {
    EventRecord rec{};
    // 127 ASCII 'a' + 3-byte UTF-8 Euro sign (0xE2 0x82 0xAC) -> 130 bytes total.
    std::string text(127, 'a');
    text.push_back(static_cast<char>(0xE2));
    text.push_back(static_cast<char>(0x82));
    text.push_back(static_cast<char>(0xAC));
    SetInlineUtf8(rec, text);
    check(rec.header.payload_size == 127u,
          "UTF-8 truncation must not split 3-byte codepoint");
    check((rec.header.flags & EventFlags::kPayloadTruncated) != 0,
          "truncated flag must be set");

    EventRecord endRec{};
    const size_t n = FormatStreamEndPayload(
        endRec, UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX);
    check(n > 0 && n <= kInlinePayloadSize,
          "StreamEnd UINT64_MAX JSON must fit in 128B");
    check((endRec.header.flags & EventFlags::kPayloadTruncated) == 0,
          "StreamEnd JSON must never truncate");
  }

  // 3. Lock-free MPSC SharedRingBuffer validation, concurrency, overflow, crash drain.
  {
    alignas(64) static uint8_t sRingMem[sizeof(SharedRingBuffer)];
    check(SharedRingBuffer::InitializeInPlace(nullptr, sizeof(sRingMem), 1, 2,
                                              3) == nullptr,
          "null ring memory must fail");
    check(SharedRingBuffer::InitializeInPlace(sRingMem, sizeof(sRingMem) - 1, 1,
                                              2, 3) == nullptr,
          "undersized ring memory must fail");
    check(SharedRingBuffer::AttachConsumerView(sRingMem, sizeof(sRingMem)) ==
              nullptr,
          "uninitialized ring must fail AttachConsumerView");

    SharedRingBuffer* ring = SharedRingBuffer::InitializeInPlace(
        sRingMem, sizeof(sRingMem), 99u, 1234u, 1u);
    check(ring != nullptr, "InitializeInPlace must succeed");

    SharedRingBuffer* view =
        SharedRingBuffer::AttachConsumerView(sRingMem, sizeof(sRingMem));
    check(view == ring, "AttachConsumerView must succeed");

    // 4 producer threads pushing 200 records each = 800 records concurrently.
    constexpr size_t kThreads = 4;
    constexpr size_t kPerThread = 200;
    std::vector<std::thread> producers;
    std::atomic<size_t> pushedOk{0};
    for (size_t t = 0; t < kThreads; ++t) {
      producers.emplace_back([ring, t, &pushedOk]() {
        for (size_t i = 0; i < kPerThread; ++i) {
          EventRecord r{};
          r.header.category = static_cast<uint16_t>(EventCategory::Navigator);
          r.header.event_type = static_cast<uint16_t>(EventType::PropertyRead);
          r.header.session_id = 99u;
          r.header.site_id = static_cast<uint32_t>(t * 1000u + i);
          if (ring->TryPush(r) == PushResult::Ok) {
            pushedOk.fetch_add(1, std::memory_order_relaxed);
          }
        }
      });
    }
    for (auto& th : producers) {
      th.join();
    }
    check(pushedOk.load() == kThreads * kPerThread,
          "all 800 concurrent pushes must succeed");

    RingConsumer consumer(view);
    uint64_t expectedSeq = 1;
    size_t drained = consumer.Drain(kRingSlotCount, [&](const EventRecord& r) {
      check(r.header.sequence_number == expectedSeq,
            "drained sequence numbers must be strictly monotonic");
      check(r.header.process_id == 1234u && r.header.stream_id == 1u,
            "pid/stream_id must be stamped");
      ++expectedSeq;
    });
    check(drained == kThreads * kPerThread,
          "consumer must drain all 800 records");

    // Fill ring to capacity (kRingSlotCount = 32768), verify next push drops non-blockingly.
    check(kRingSlotCount == 32768u, "kRingSlotCount must be 32768");
    for (size_t i = 0; i < kRingSlotCount; ++i) {
      EventRecord r{};
      check(ring->TryPush(r) == PushResult::Ok,
            "fill slot must succeed");
    }
    EventRecord overflowRec{};
    check(ring->TryPush(overflowRec) == PushResult::Full,
          "push past capacity must return Full");

    uint64_t firstSeq = 0, lastSeq = 0, dropped = 0;
    ring->SnapshotLedger(firstSeq, lastSeq, dropped);
    check(firstSeq == 1 && lastSeq == (800u + kRingSlotCount) && dropped == 1u,
          "ledger must reflect exact written & dropped counts");

    // Drain all kRingSlotCount back to empty.
    const size_t drainedFull =
        consumer.Drain(kRingSlotCount, [](const EventRecord&) {});
    check(drainedFull == kRingSlotCount,
          "must drain full ring cleanly");

    // Simulate producer crash leaving 1 slot stuck in Writing followed by Ready.
    EventRecord r1{}, r2{};
    check(ring->TryPush(r1) == PushResult::Ok, "push r1");
    check(ring->TryPush(r2) == PushResult::Ok, "push r2");
    const uint64_t stuckIdx = consumer.LocalReadIndex();
    ring->slots[stuckIdx & kRingSlotMask].state.store(
        static_cast<uint32_t>(SlotState::Writing), std::memory_order_release);

    uint64_t stuckCount = 0;
    size_t recovered = 0;
    consumer.ForceDrainOnShutdown([&](const EventRecord&) { ++recovered; },
                                  stuckCount);
    check(stuckCount == 1u && recovered == 1u,
          "ForceDrainOnShutdown must skip stuck slot and recover Ready");
  }

  // 4. M3/M4 SHA-256 vectors, ArmedSite budget, Wasm memory registry,
  //    Invocation lineage, and ControlServer validators.
  {
    char hexEmpty[65] = {};
    ComputeSha256Hex(nullptr, 0u, hexEmpty);
    check(std::string_view(hexEmpty) ==
              "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
          "SHA-256 of empty string must match NIST vector");

    const char* abc = "abc";
    char hexAbc[65] = {};
    ComputeSha256Hex(reinterpret_cast<const uint8_t*>(abc), 3u, hexAbc);
    check(std::string_view(hexAbc) ==
              "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
          "SHA-256 of 'abc' must match NIST vector");

    InstallPolicyRegistryHooks();
    ArmedSiteEntry spec{};
    spec.site_id = 17u;
    spec.kind = ArmedSiteKind::JsDispatch;
    std::memcpy(spec.script_sha256, hexAbc, 65u);
    spec.bytecode_offset = 128u;
    spec.sample_budget = 2u;
    UpdateArmedSiteTable(&spec, 1u, true);
    check(HasArmedSites(), "HasArmedSites must be true");
    check(ScriptHasActiveProbe(hexAbc), "armed script must be recognized");

    uint32_t matchedId = 0;
    check(MatchArmedSite(ArmedSiteKind::JsDispatch, hexAbc, 128u, &matchedId) &&
              matchedId == 17u,
          "first armed site match must succeed");
    check(MatchArmedSite(ArmedSiteKind::JsDispatch, hexAbc, 128u, &matchedId) &&
              matchedId == 17u,
          "second armed site match must succeed");
    check(!MatchArmedSite(ArmedSiteKind::JsDispatch, hexAbc, 128u, &matchedId),
          "third match must stop once sample_budget exhausted");
    ClearArmedSiteTable();
    check(!HasArmedSites(), "ClearArmedSiteTable must clear count");

    // Live Wasm memory read registry + strict 1 MiB / overflow bounds.
    static const uint8_t kMockMem[16] = {0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4,
                                         5,    6,    7,    8,    9, 0, 1, 2};
    auto reader = [](void* aInst, uint32_t aMemIdx, uint64_t aOff,
                     uint32_t aLen, uint8_t* aOut,
                     uint64_t* aTotal) noexcept -> bool {
      if (aMemIdx != 0 || !aInst) {
        return false;
      }
      *aTotal = sizeof(kMockMem);
      if (aOff > sizeof(kMockMem) || aLen > sizeof(kMockMem) - aOff) {
        return false;
      }
      std::memcpy(aOut, static_cast<const uint8_t*>(aInst) + aOff, aLen);
      return true;
    };
    void* fakeInst = const_cast<uint8_t*>(kMockMem);
    const uint64_t instId =
        NotifyRegisterWasmInstance(fakeInst, hexAbc, 1u, reader);
    check(instId != 0, "RegisterWasmInstance must assign non-zero id");
    uint8_t outBuf[8] = {};
    uint64_t totalMem = 0;
    check(ReadRegisteredWasmMemory(hexAbc, instId, 0u, 0u, 4u, outBuf,
                                   &totalMem) == 0 &&
              totalMem == 16u && outBuf[0] == 0xde && outBuf[3] == 0xef,
          "bounded wasm memory read must return exact bytes");
    check(ReadRegisteredWasmMemory(hexAbc, instId, 0u, 14u, 4u, outBuf,
                                   &totalMem) == 2,
          "OOB wasm memory read must return 2");
    check(ReadRegisteredWasmMemory(hexAbc, instId, 0u, 0u,
                                   kMaxWasmMemoryReadBytes + 1u, outBuf,
                                   &totalMem) == 3,
          "read > 1 MiB must fail closed");
    check(ReadRegisteredWasmMemory(hexAbc, instId, 0u, UINT64_MAX - 2u, 4u,
                                   outBuf, &totalMem) == 3,
          "offset+length overflow must fail closed");
    NotifyUnregisterWasmInstance(fakeInst);
    check(ReadRegisteredWasmMemory(hexAbc, instId, 0u, 0u, 4u, outBuf,
                                   &totalMem) == 1,
          "unregistered instance must return not_found");

    // Invocation lineage & Promise propagation.
    {
      const uint64_t id = AllocateInvocationId();
      ScopedInvocationId scope(id);
      check(CurrentInvocationId() == id, "ScopedInvocationId must set id");
      int dummyReaction = 0;
      BindPromiseInvocation(&dummyReaction, id);
      check(ConsumePromiseInvocation(&dummyReaction) == id,
            "ConsumePromiseInvocation must recover id");
      check(ConsumePromiseInvocation(&dummyReaction) == 0u,
            "ConsumePromiseInvocation must consume once");
    }
    check(CurrentInvocationId() == 0u, "ScopedInvocationId must restore 0");

    // ControlServer validators (exact origin, pipe name, SHA-256).
    check(FoxTraceControlServer::IsValidControlPipeName(
              "\\\\.\\pipe\\foxtrace-ctl-0123456789abcdef-1234"),
          "valid control pipe name must pass");
    check(!FoxTraceControlServer::IsValidControlPipeName(
              "\\\\.\\pipe\\foxtrace-ev-1234"),
          "non-ctl pipe name must fail");
    check(!FoxTraceControlServer::IsValidControlPipeName(
              "\\\\.\\pipe\\foxtrace-ctl-../escape"),
          "path traversal in pipe name must fail");
    check(FoxTraceControlServer::IsExactHttpOrigin("https://example.test"),
          "https exact origin must pass");
    check(FoxTraceControlServer::IsExactHttpOrigin("http://127.0.0.1:8080"),
          "http exact origin with port must pass");
    check(FoxTraceControlServer::IsExactHttpOrigin("http://[::1]:9000"),
          "IPv6 exact origin with port must pass");
    check(!FoxTraceControlServer::IsExactHttpOrigin("https://*.example.test"),
          "wildcard origin must fail");
    check(!FoxTraceControlServer::IsExactHttpOrigin("https://example.test/foo"),
          "origin with path must fail");
    check(!FoxTraceControlServer::IsExactHttpOrigin("file:///C:/test"),
          "non-http scheme must fail");
    check(!FoxTraceControlServer::IsExactHttpOrigin("https://example.test:0"),
          "port 0 origin must fail");
    check(!FoxTraceControlServer::IsExactHttpOrigin("https://a:b:80"),
          "non-IPv6 origin with extra colon must fail");
    check(!FoxTraceControlServer::IsExactHttpOrigin("https://foo[1]"),
          "non-IPv6 origin with brackets must fail");

    // Cross-thread Wasm instance memory isolation (prevents worker memory.grow
    // race when ReadWasmMemory runs on Content Main Thread).
    uint64_t workerInstId = 0;
    std::thread workerThread([&]() {
      workerInstId = NotifyRegisterWasmInstance(
          fakeInst,
          "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          99u, reader);
    });
    workerThread.join();
    check(workerInstId != 0, "worker wasm instance registration must succeed");
    uint8_t xOut[8] = {};
    uint64_t xTotal = 0;
    check(ReadRegisteredWasmMemory(
              "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
              workerInstId, 0, 0, 4, xOut, &xTotal) == 1,
          "cross-thread wasm memory read must skip non-owned thread instance");
    NotifyUnregisterWasmInstance(fakeInst);

    // 5. M7 WP4: new wire enum values, gHasArmedJsSites hot-arming, and
    //    MatchArmedJsSite slot/stack snapshot configuration + budget clearing.
    check(static_cast<uint16_t>(EventType::SelfReflectionProbe) == 46u,
          "EventType::SelfReflectionProbe must be 46");
    check(static_cast<uint16_t>(EventType::DynamicCodeEvaluated) == 47u,
          "EventType::DynamicCodeEvaluated must be 47");
    check(static_cast<uint16_t>(RecordingChunkKind::CallSiteMonomorphicValue) ==
              7u,
          "RecordingChunkKind::CallSiteMonomorphicValue must be 7");

    ClearArmedSiteTable();
    check(!HasArmedJsSites(), "HasArmedJsSites must start false");

    ArmedSiteEntry jsSite{};
    jsSite.site_id = 21u;
    jsSite.kind = ArmedSiteKind::JsDispatch;
    std::memcpy(jsSite.script_sha256, hexAbc, 65u);
    jsSite.bytecode_offset = 64u;
    jsSite.sample_budget = 2u;
    jsSite.watch_frame_slots[0] = 0u;
    jsSite.watch_frame_slots[1] = 3u;
    jsSite.watch_frame_slot_count = 2u;
    jsSite.capture_stack_top = 2u;
    UpdateArmedSiteTable(&jsSite, 1u, true);
    check(HasArmedJsSites(), "HasArmedJsSites must be true after JS arm");

    ArmedJsSiteMatch jsMatch{};
    check(MatchArmedJsSite(hexAbc, 64u, &jsMatch) && jsMatch.site_id == 21u &&
              jsMatch.watch_frame_slot_count == 2u &&
              jsMatch.watch_frame_slots[0] == 0u &&
              jsMatch.watch_frame_slots[1] == 3u &&
              jsMatch.capture_stack_top == 2u,
          "first MatchArmedJsSite must return exact slot/stack config");
    check(HasArmedJsSites(), "HasArmedJsSites must remain true with budget 1");
    check(ScriptHasActiveProbe(hexAbc),
          "ScriptHasActiveProbe must be true while budget > 0");
    check(MatchArmedJsSite(hexAbc, 64u, &jsMatch) && jsMatch.site_id == 21u,
          "second MatchArmedJsSite must succeed");
    check(!HasArmedJsSites(),
          "HasArmedJsSites must auto-clear once JS site budgets exhaust");
    check(!ScriptHasActiveProbe(hexAbc),
          "ScriptHasActiveProbe must clear once budgets exhaust");
    check(!MatchArmedJsSite(hexAbc, 64u, &jsMatch),
          "third MatchArmedJsSite must fail once budget exhausted");

    // Exhausted site at same offset must not shadow a second active site.
    ArmedSiteEntry pairSites[2] = {jsSite, jsSite};
    pairSites[0].site_id = 22u;
    pairSites[0].sample_budget = 1u;
    pairSites[1].site_id = 23u;
    pairSites[1].sample_budget = 1u;
    UpdateArmedSiteTable(pairSites, 2u, true);
    check(MatchArmedJsSite(hexAbc, 64u, &jsMatch) && jsMatch.site_id == 22u,
          "first overlapping site 22 must match");
    check(MatchArmedJsSite(hexAbc, 64u, &jsMatch) && jsMatch.site_id == 23u,
          "exhausted site 22 must not shadow active site 23");
    check(!HasArmedJsSites() && !ScriptHasActiveProbe(hexAbc),
          "both overlapping sites exhausted must clear active gates");

    // Re-arm and verify DisableCaptureImmediately clears gHasArmedJsSites.
    UpdateArmedSiteTable(&jsSite, 1u, true);
    check(HasArmedJsSites(), "HasArmedJsSites must re-enable on re-arm");
    DisableCaptureImmediately();
    check(!HasArmedJsSites(),
          "DisableCaptureImmediately must clear HasArmedJsSites");
    ClearArmedSiteTable();
  }

  return ok ? 0 : 1;
}

void PrintLayoutJson() {
  std::printf("{\n");
  std::printf("  \"constants\": {\n");
  std::printf("    \"PROTOCOL_VERSION\": %u,\n",
              static_cast<unsigned>(kProtocolVersion));
  std::printf("    \"INLINE_PAYLOAD_SIZE\": %zu,\n", kInlinePayloadSize);
  std::printf("    \"EVENT_HEADER_SIZE\": %zu,\n", kEventHeaderSize);
  std::printf("    \"EVENT_RECORD_SIZE\": %zu,\n", kEventRecordSize);
  std::printf("    \"LOCAL_IPC_MAGIC\": %u,\n", kLocalIpcMagic);
  std::printf("    \"LOCAL_IPC_VERSION\": %u,\n",
              static_cast<unsigned>(kLocalIpcVersion));
  std::printf("    \"LOCAL_IPC_TOKEN_SIZE\": %zu,\n", kLocalIpcTokenSize);
  std::printf("    \"LOCAL_IPC_HELLO_SIZE\": %zu,\n", kLocalIpcHelloSize);
  std::printf("    \"ARTIFACT_MAGIC\": %u,\n", kArtifactMagic);
  std::printf("    \"ARTIFACT_VERSION\": %u,\n",
              static_cast<unsigned>(kArtifactVersion));
  std::printf("    \"ARTIFACT_HEADER_SIZE\": %zu,\n", kArtifactHeaderSize);
  std::printf("    \"ARTIFACT_ACK_SIZE\": %zu,\n", kArtifactAckSize);
  std::printf("    \"MAX_ARTIFACT_META_BYTES\": %u,\n", kMaxArtifactMetaBytes);
  std::printf("    \"MAX_ARTIFACT_BYTES\": %" PRIu64 ",\n", kMaxArtifactBytes);
  std::printf("    \"FTREC_VERSION\": %u,\n",
              static_cast<unsigned>(kFtrecVersion));
  std::printf("    \"FTREC_FILE_HEADER_SIZE\": %zu,\n", kFtrecFileHeaderSize);
  std::printf("    \"FTREC_CHUNK_HEADER_SIZE\": %zu,\n", kFtrecChunkHeaderSize);
  std::printf("    \"FTREC_FOOTER_SIZE\": %zu,\n", kFtrecFooterSize);
  std::printf("    \"MAX_RECORDING_CHUNK_BYTES\": %u,\n",
              kMaxRecordingChunkBytes);
  std::printf("    \"DEFAULT_MAX_RECORDING_BYTES\": %" PRIu64 "\n",
              kDefaultMaxRecordingBytes);
  std::printf("  },\n");

  std::printf("  \"structs\": {\n");

  std::printf("    \"EventHeader\": {\n");
  std::printf("      \"size\": %zu, \"align\": %zu,\n", sizeof(EventHeader),
              alignof(EventHeader));
  std::printf("      \"offsets\": {\n");
  std::printf("        \"protocol_version\": %zu,\n", offsetof(EventHeader, protocol_version));
  std::printf("        \"header_size\": %zu,\n", offsetof(EventHeader, header_size));
  std::printf("        \"category\": %zu,\n", offsetof(EventHeader, category));
  std::printf("        \"event_type\": %zu,\n", offsetof(EventHeader, event_type));
  std::printf("        \"payload_size\": %zu,\n", offsetof(EventHeader, payload_size));
  std::printf("        \"tab_id\": %zu,\n", offsetof(EventHeader, tab_id));
  std::printf("        \"sequence_number\": %zu,\n", offsetof(EventHeader, sequence_number));
  std::printf("        \"monotonic_time_ns\": %zu,\n", offsetof(EventHeader, monotonic_time_ns));
  std::printf("        \"session_id\": %zu,\n", offsetof(EventHeader, session_id));
  std::printf("        \"process_id\": %zu,\n", offsetof(EventHeader, process_id));
  std::printf("        \"thread_id\": %zu,\n", offsetof(EventHeader, thread_id));
  std::printf("        \"navigation_id\": %zu,\n", offsetof(EventHeader, navigation_id));
  std::printf("        \"frame_id\": %zu,\n", offsetof(EventHeader, frame_id));
  std::printf("        \"artifact_id\": %zu,\n", offsetof(EventHeader, artifact_id));
  std::printf("        \"parent_event_id\": %zu,\n", offsetof(EventHeader, parent_event_id));
  std::printf("        \"request_id\": %zu,\n", offsetof(EventHeader, request_id));
  std::printf("        \"invocation_id\": %zu,\n", offsetof(EventHeader, invocation_id));
  std::printf("        \"encoded_data_length\": %zu,\n", offsetof(EventHeader, encoded_data_length));
  std::printf("        \"decoded_body_length\": %zu,\n", offsetof(EventHeader, decoded_body_length));
  std::printf("        \"status_code\": %zu,\n", offsetof(EventHeader, status_code));
  std::printf("        \"error_code\": %zu,\n", offsetof(EventHeader, error_code));
  std::printf("        \"resource_type\": %zu,\n", offsetof(EventHeader, resource_type));
  std::printf("        \"flags\": %zu,\n", offsetof(EventHeader, flags));
  std::printf("        \"stream_id\": %zu,\n", offsetof(EventHeader, stream_id));
  std::printf("        \"site_id\": %zu,\n", offsetof(EventHeader, site_id));
  std::printf("        \"reserved_pad\": %zu,\n", offsetof(EventHeader, reserved_pad));
  std::printf("        \"reserved\": %zu\n", offsetof(EventHeader, reserved));
  std::printf("      }\n");
  std::printf("    },\n");

  std::printf("    \"EventRecord\": {\n");
  std::printf("      \"size\": %zu, \"align\": %zu,\n", sizeof(EventRecord),
              alignof(EventRecord));
  std::printf("      \"offsets\": {\n");
  std::printf("        \"header\": %zu,\n", offsetof(EventRecord, header));
  std::printf("        \"inline_payload\": %zu\n", offsetof(EventRecord, inline_payload));
  std::printf("      }\n");
  std::printf("    },\n");

  std::printf("    \"LocalIpcHello\": {\n");
  std::printf("      \"size\": %zu, \"align\": %zu,\n", sizeof(LocalIpcHello),
              alignof(LocalIpcHello));
  std::printf("      \"offsets\": {\n");
  std::printf("        \"magic\": %zu,\n", offsetof(LocalIpcHello, magic));
  std::printf("        \"version\": %zu,\n", offsetof(LocalIpcHello, version));
  std::printf("        \"size\": %zu,\n", offsetof(LocalIpcHello, size));
  std::printf("        \"session_id\": %zu,\n", offsetof(LocalIpcHello, session_id));
  std::printf("        \"token\": %zu,\n", offsetof(LocalIpcHello, token));
  std::printf("        \"reserved\": %zu\n", offsetof(LocalIpcHello, reserved));
  std::printf("      }\n");
  std::printf("    },\n");

  std::printf("    \"ArtifactFrameHeader\": {\n");
  std::printf("      \"size\": %zu, \"align\": %zu,\n",
              sizeof(ArtifactFrameHeader), alignof(ArtifactFrameHeader));
  std::printf("      \"offsets\": {\n");
  std::printf("        \"magic\": %zu,\n", offsetof(ArtifactFrameHeader, magic));
  std::printf("        \"version\": %zu,\n", offsetof(ArtifactFrameHeader, version));
  std::printf("        \"header_size\": %zu,\n", offsetof(ArtifactFrameHeader, header_size));
  std::printf("        \"kind\": %zu,\n", offsetof(ArtifactFrameHeader, kind));
  std::printf("        \"flags\": %zu,\n", offsetof(ArtifactFrameHeader, flags));
  std::printf("        \"meta_json_len\": %zu,\n", offsetof(ArtifactFrameHeader, meta_json_len));
  std::printf("        \"session_id\": %zu,\n", offsetof(ArtifactFrameHeader, session_id));
  std::printf("        \"artifact_id\": %zu,\n", offsetof(ArtifactFrameHeader, artifact_id));
  std::printf("        \"creator_event_id\": %zu,\n", offsetof(ArtifactFrameHeader, creator_event_id));
  std::printf("        \"request_id\": %zu,\n", offsetof(ArtifactFrameHeader, request_id));
  std::printf("        \"declared_len\": %zu,\n", offsetof(ArtifactFrameHeader, declared_len));
  std::printf("        \"reserved\": %zu\n", offsetof(ArtifactFrameHeader, reserved));
  std::printf("      }\n");
  std::printf("    },\n");

  std::printf("    \"ArtifactAck\": {\n");
  std::printf("      \"size\": %zu, \"align\": %zu,\n", sizeof(ArtifactAck),
              alignof(ArtifactAck));
  std::printf("      \"offsets\": {\n");
  std::printf("        \"magic\": %zu,\n", offsetof(ArtifactAck, magic));
  std::printf("        \"status\": %zu,\n", offsetof(ArtifactAck, status));
  std::printf("        \"artifact_id\": %zu,\n", offsetof(ArtifactAck, artifact_id));
  std::printf("        \"sha256\": %zu\n", offsetof(ArtifactAck, sha256));
  std::printf("      }\n");
  std::printf("    },\n");

  std::printf("    \"RecordingFileHeader\": {\n");
  std::printf("      \"size\": %zu, \"align\": %zu,\n",
              sizeof(RecordingFileHeader), alignof(RecordingFileHeader));
  std::printf("      \"offsets\": {\n");
  std::printf("        \"magic\": %zu,\n", offsetof(RecordingFileHeader, magic));
  std::printf("        \"version\": %zu,\n", offsetof(RecordingFileHeader, version));
  std::printf("        \"header_size\": %zu,\n", offsetof(RecordingFileHeader, header_size));
  std::printf("        \"mode\": %zu,\n", offsetof(RecordingFileHeader, mode));
  std::printf("        \"flags\": %zu,\n", offsetof(RecordingFileHeader, flags));
  std::printf("        \"session_id\": %zu,\n", offsetof(RecordingFileHeader, session_id));
  std::printf("        \"process_id\": %zu,\n", offsetof(RecordingFileHeader, process_id));
  std::printf("        \"thread_id\": %zu,\n", offsetof(RecordingFileHeader, thread_id));
  std::printf("        \"started_monotonic_ns\": %zu,\n", offsetof(RecordingFileHeader, started_monotonic_ns));
  std::printf("        \"reserved\": %zu\n", offsetof(RecordingFileHeader, reserved));
  std::printf("      }\n");
  std::printf("    },\n");

  std::printf("    \"RecordingChunkHeader\": {\n");
  std::printf("      \"size\": %zu, \"align\": %zu,\n",
              sizeof(RecordingChunkHeader), alignof(RecordingChunkHeader));
  std::printf("      \"offsets\": {\n");
  std::printf("        \"kind\": %zu,\n", offsetof(RecordingChunkHeader, kind));
  std::printf("        \"flags\": %zu,\n", offsetof(RecordingChunkHeader, flags));
  std::printf("        \"payload_len\": %zu,\n", offsetof(RecordingChunkHeader, payload_len));
  std::printf("        \"sequence_number\": %zu,\n", offsetof(RecordingChunkHeader, sequence_number));
  std::printf("        \"monotonic_time_ns\": %zu,\n", offsetof(RecordingChunkHeader, monotonic_time_ns));
  std::printf("        \"invocation_id\": %zu,\n", offsetof(RecordingChunkHeader, invocation_id));
  std::printf("        \"site_id\": %zu,\n", offsetof(RecordingChunkHeader, site_id));
  std::printf("        \"reserved\": %zu\n", offsetof(RecordingChunkHeader, reserved));
  std::printf("      }\n");
  std::printf("    },\n");

  std::printf("    \"RecordingFooter\": {\n");
  std::printf("      \"size\": %zu, \"align\": %zu,\n",
              sizeof(RecordingFooter), alignof(RecordingFooter));
  std::printf("      \"offsets\": {\n");
  std::printf("        \"magic\": %zu,\n", offsetof(RecordingFooter, magic));
  std::printf("        \"chunk_count\": %zu,\n", offsetof(RecordingFooter, chunk_count));
  std::printf("        \"total_payload_bytes\": %zu,\n", offsetof(RecordingFooter, total_payload_bytes));
  std::printf("        \"sha256\": %zu\n", offsetof(RecordingFooter, sha256));
  std::printf("      }\n");
  std::printf("    }\n");

  std::printf("  }\n");
  std::printf("}\n");
}

}  // namespace

int main(int argc, char** argv) {
  if (argc > 1 && std::string_view(argv[1]) == "--self-test") {
    return RunSelfTests();
  }
  PrintLayoutJson();
  return 0;
}
