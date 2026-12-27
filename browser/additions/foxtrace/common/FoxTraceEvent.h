/* -*- Mode: C++; tab-width: 2; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#ifndef FOXTRACE_COMMON_FOXTRACE_EVENT_H_
#define FOXTRACE_COMMON_FOXTRACE_EVENT_H_

#include <array>
#include <cinttypes>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string_view>
#include <type_traits>

#if defined(__cplusplus) && __cplusplus >= 202002L
#  include <bit>
#endif

namespace mozilla::foxtrace {

#if defined(__cplusplus) && __cplusplus >= 202002L
static_assert(std::endian::native == std::endian::little,
              "FoxTrace wire ABI requires little-endian targets");
#elif defined(__BYTE_ORDER__) && defined(__ORDER_LITTLE_ENDIAN__)
static_assert(__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__,
              "FoxTrace wire ABI requires little-endian targets");
#elif !defined(_M_AMD64) && !defined(_M_IX86) && !defined(_M_ARM64) && \
    !defined(__x86_64__) && !defined(__i386__) && !defined(__aarch64__)
#  error "FoxTrace wire ABI requires little-endian targets"
#endif

inline constexpr uint16_t kProtocolVersion = 1;
inline constexpr size_t kInlinePayloadSize = 128;
inline constexpr size_t kEventHeaderSize = 192;
inline constexpr size_t kEventRecordSize = 320;

inline constexpr uint32_t kLocalIpcMagic = 0x46545243u;  // "FTRC"
inline constexpr uint16_t kLocalIpcVersion = 1;
inline constexpr size_t kLocalIpcTokenSize = 32;
inline constexpr size_t kLocalIpcHelloSize = 64;

inline constexpr uint32_t kArtifactMagic = 0x46544152u;  // "FTAR"
inline constexpr uint16_t kArtifactVersion = 1;
inline constexpr size_t kArtifactHeaderSize = 64;
inline constexpr size_t kArtifactAckSize = 48;
inline constexpr uint32_t kMaxArtifactMetaBytes = 64u * 1024u;
inline constexpr uint64_t kMaxArtifactBytes = 64ull * 1024ull * 1024ull;

enum class EventCategory : uint16_t {
  Unknown = 0,
  Canvas = 1,
  WebGl = 2,
  WebAudio = 3,
  Navigator = 4,
  Permissions = 5,
  Storage = 6,
  WebRtc = 7,
  Wasm = 8,
  Network = 9,
  Vm = 10,
  Artifact = 11,
  Runtime = 12,
};

[[nodiscard]] constexpr uint64_t CategoryBit(EventCategory aCategory) noexcept {
  const uint16_t v = static_cast<uint16_t>(aCategory);
  if (v == 0 || v >= 64) {
    return 0;
  }
  return uint64_t{1} << v;
}

enum class EventType : uint16_t {
  Unknown = 0,
  ApiCall = 1,
  PropertyRead = 2,
  ScriptCompiled = 3,
  WasmModuleCompiled = 4,
  WasmModuleInstantiated = 5,
  RequestInitiated = 8,
  RequestHeaders = 9,
  RequestBody = 10,
  RequestRedirected = 11,
  ResponseHeaders = 12,
  ResponseBody = 13,
  RequestCompleted = 14,
  RequestFailed = 15,
  CookieList = 16,
  ScriptCookieAccess = 17,
  MemoryCacheReuse = 18,
  RequestInitiatorStack = 19,
  WebSocketOpened = 20,
  WebSocketFrame = 21,
  WebSocketClosed = 22,
  ArtifactCaptured = 30,
  ArtifactCaptureFailed = 31,
  WasmDispatchObservation = 40,
  WasmExecutionOutcome = 41,
  JsDispatchObservation = 42,
  JsInvocationStart = 43,
  JsInvocationSettle = 44,
  JsInvocationRequest = 45,
  SelfReflectionProbe = 46,
  DynamicCodeEvaluated = 47,
  Gap = 50,
  BrokerRefusal = 51,
  CaptureStreamEnd = 52,
};

enum class ArtifactKind : uint16_t {
  Unknown = 0,
  JavaScript = 1,
  Wasm = 2,
  Html = 3,
  HttpRequestBody = 4,
  HttpResponseBody = 5,
  CanvasDataUrl = 6,
  WorkerJavaScript = 7,
  WebSocketPayload = 8,
};

enum class ArtifactAckStatus : uint32_t {
  Ok = 0,
  InvalidHeader = 1,
  SessionMismatch = 2,
  Oversized = 3,
  InvalidMetadata = 4,
  IoError = 5,
};

namespace EventFlags {
inline constexpr uint16_t kNone = 0;
inline constexpr uint16_t kPayloadTruncated = 1u << 0u;
inline constexpr uint16_t kFromCache = 1u << 1u;
inline constexpr uint16_t kFromServiceWorker = 1u << 2u;
}  // namespace EventFlags

struct alignas(8) EventHeader {
  uint16_t protocol_version = kProtocolVersion;
  uint16_t header_size = static_cast<uint16_t>(kEventHeaderSize);
  uint16_t category = static_cast<uint16_t>(EventCategory::Unknown);
  uint16_t event_type = static_cast<uint16_t>(EventType::Unknown);
  uint32_t payload_size = 0;
  uint32_t tab_id = 0;
  uint64_t sequence_number = 0;
  uint64_t monotonic_time_ns = 0;
  uint64_t session_id = 0;
  uint32_t process_id = 0;
  uint32_t thread_id = 0;
  uint64_t navigation_id = 0;
  uint64_t frame_id = 0;
  uint64_t artifact_id = 0;
  uint64_t parent_event_id = 0;
  uint64_t request_id = 0;
  uint64_t invocation_id = 0;
  int64_t encoded_data_length = 0;
  int64_t decoded_body_length = 0;
  int32_t status_code = 0;
  int32_t error_code = 0;
  uint16_t resource_type = 0;
  uint16_t flags = EventFlags::kNone;
  uint32_t stream_id = 0;
  uint32_t site_id = 0;
  uint32_t reserved_pad = 0;
  std::array<uint8_t, 56> reserved{};
};

struct alignas(8) EventRecord {
  EventHeader header{};
  std::array<uint8_t, kInlinePayloadSize> inline_payload{};
};

struct alignas(8) LocalIpcHello {
  uint32_t magic = kLocalIpcMagic;
  uint16_t version = kLocalIpcVersion;
  uint16_t size = static_cast<uint16_t>(kLocalIpcHelloSize);
  uint64_t session_id = 0;
  std::array<uint8_t, kLocalIpcTokenSize> token{};
  std::array<uint8_t, 16> reserved{};
};

struct alignas(8) ArtifactFrameHeader {
  uint32_t magic = kArtifactMagic;
  uint16_t version = kArtifactVersion;
  uint16_t header_size = static_cast<uint16_t>(kArtifactHeaderSize);
  uint16_t kind = static_cast<uint16_t>(ArtifactKind::Unknown);
  uint16_t flags = 0;
  uint32_t meta_json_len = 0;
  uint64_t session_id = 0;
  uint64_t artifact_id = 0;
  uint64_t creator_event_id = 0;
  uint64_t request_id = 0;
  uint64_t declared_len = 0;
  std::array<uint8_t, 8> reserved{};
};

struct alignas(8) ArtifactAck {
  uint32_t magic = kArtifactMagic;
  uint32_t status = static_cast<uint32_t>(ArtifactAckStatus::Ok);
  uint64_t artifact_id = 0;
  std::array<uint8_t, 32> sha256{};
};

static_assert(sizeof(EventHeader) == kEventHeaderSize);
static_assert(alignof(EventHeader) == 8);
static_assert(offsetof(EventHeader, protocol_version) == 0);
static_assert(offsetof(EventHeader, header_size) == 2);
static_assert(offsetof(EventHeader, category) == 4);
static_assert(offsetof(EventHeader, event_type) == 6);
static_assert(offsetof(EventHeader, payload_size) == 8);
static_assert(offsetof(EventHeader, tab_id) == 12);
static_assert(offsetof(EventHeader, sequence_number) == 16);
static_assert(offsetof(EventHeader, monotonic_time_ns) == 24);
static_assert(offsetof(EventHeader, session_id) == 32);
static_assert(offsetof(EventHeader, process_id) == 40);
static_assert(offsetof(EventHeader, thread_id) == 44);
static_assert(offsetof(EventHeader, navigation_id) == 48);
static_assert(offsetof(EventHeader, frame_id) == 56);
static_assert(offsetof(EventHeader, artifact_id) == 64);
static_assert(offsetof(EventHeader, parent_event_id) == 72);
static_assert(offsetof(EventHeader, request_id) == 80);
static_assert(offsetof(EventHeader, invocation_id) == 88);
static_assert(offsetof(EventHeader, encoded_data_length) == 96);
static_assert(offsetof(EventHeader, decoded_body_length) == 104);
static_assert(offsetof(EventHeader, status_code) == 112);
static_assert(offsetof(EventHeader, error_code) == 116);
static_assert(offsetof(EventHeader, resource_type) == 120);
static_assert(offsetof(EventHeader, flags) == 122);
static_assert(offsetof(EventHeader, stream_id) == 124);
static_assert(offsetof(EventHeader, site_id) == 128);
static_assert(offsetof(EventHeader, reserved_pad) == 132);
static_assert(offsetof(EventHeader, reserved) == 136);

static_assert(sizeof(EventRecord) == kEventRecordSize);
static_assert(alignof(EventRecord) == 8);
static_assert(offsetof(EventRecord, header) == 0);
static_assert(offsetof(EventRecord, inline_payload) == 192);
static_assert(std::is_trivially_copyable_v<EventRecord>);

static_assert(sizeof(LocalIpcHello) == kLocalIpcHelloSize);
static_assert(alignof(LocalIpcHello) == 8);
static_assert(offsetof(LocalIpcHello, magic) == 0);
static_assert(offsetof(LocalIpcHello, version) == 4);
static_assert(offsetof(LocalIpcHello, size) == 6);
static_assert(offsetof(LocalIpcHello, session_id) == 8);
static_assert(offsetof(LocalIpcHello, token) == 16);
static_assert(offsetof(LocalIpcHello, reserved) == 48);
static_assert(std::is_trivially_copyable_v<LocalIpcHello>);

static_assert(sizeof(ArtifactFrameHeader) == kArtifactHeaderSize);
static_assert(alignof(ArtifactFrameHeader) == 8);
static_assert(offsetof(ArtifactFrameHeader, magic) == 0);
static_assert(offsetof(ArtifactFrameHeader, version) == 4);
static_assert(offsetof(ArtifactFrameHeader, header_size) == 6);
static_assert(offsetof(ArtifactFrameHeader, kind) == 8);
static_assert(offsetof(ArtifactFrameHeader, flags) == 10);
static_assert(offsetof(ArtifactFrameHeader, meta_json_len) == 12);
static_assert(offsetof(ArtifactFrameHeader, session_id) == 16);
static_assert(offsetof(ArtifactFrameHeader, artifact_id) == 24);
static_assert(offsetof(ArtifactFrameHeader, creator_event_id) == 32);
static_assert(offsetof(ArtifactFrameHeader, request_id) == 40);
static_assert(offsetof(ArtifactFrameHeader, declared_len) == 48);
static_assert(offsetof(ArtifactFrameHeader, reserved) == 56);
static_assert(std::is_trivially_copyable_v<ArtifactFrameHeader>);

static_assert(sizeof(ArtifactAck) == kArtifactAckSize);
static_assert(alignof(ArtifactAck) == 8);
static_assert(offsetof(ArtifactAck, magic) == 0);
static_assert(offsetof(ArtifactAck, status) == 4);
static_assert(offsetof(ArtifactAck, artifact_id) == 8);
static_assert(offsetof(ArtifactAck, sha256) == 16);
static_assert(std::is_trivially_copyable_v<ArtifactAck>);

// Copy UTF-8 text into `aRecord.inline_payload`, truncating cleanly on a UTF-8
// codepoint boundary if needed so broker JSONL decoding stays valid UTF-8.
inline void SetInlineUtf8(EventRecord& aRecord, std::string_view aText) noexcept {
  aRecord.inline_payload.fill(0);
  size_t copyLen = aText.size();
  const bool truncated = copyLen > kInlinePayloadSize;
  if (truncated) {
    copyLen = kInlinePayloadSize;
    while (copyLen > 0 &&
           (static_cast<uint8_t>(aText[copyLen]) & 0xC0u) == 0x80u) {
      --copyLen;
    }
    if (copyLen > 0) {
      const size_t lastIdx = copyLen - 1;
      const uint8_t lead = static_cast<uint8_t>(aText[lastIdx]);
      size_t seqLen = 1;
      if ((lead & 0xE0u) == 0xC0u) {
        seqLen = 2;
      } else if ((lead & 0xF0u) == 0xE0u) {
        seqLen = 3;
      } else if ((lead & 0xF8u) == 0xF0u) {
        seqLen = 4;
      }
      if (seqLen > 1 && lastIdx + seqLen > kInlinePayloadSize) {
        copyLen = lastIdx;
      }
    }
  }
  if (copyLen > 0) {
    std::memcpy(aRecord.inline_payload.data(), aText.data(), copyLen);
  }
  aRecord.header.payload_size = static_cast<uint32_t>(copyLen);
  if (truncated) {
    aRecord.header.flags =
        static_cast<uint16_t>(aRecord.header.flags | EventFlags::kPayloadTruncated);
  }
}

inline void SetInlineBytes(EventRecord& aRecord, const uint8_t* aData,
                           size_t aLen) noexcept {
  aRecord.inline_payload.fill(0);
  if (!aData || aLen == 0) {
    aRecord.header.payload_size = 0;
    return;
  }
  const bool truncated = aLen > kInlinePayloadSize;
  const size_t copyLen = truncated ? kInlinePayloadSize : aLen;
  std::memcpy(aRecord.inline_payload.data(), aData, copyLen);
  aRecord.header.payload_size = static_cast<uint32_t>(copyLen);
  if (truncated) {
    aRecord.header.flags =
        static_cast<uint16_t>(aRecord.header.flags | EventFlags::kPayloadTruncated);
  }
}

// Formats a CaptureStreamEnd JSON ledger guaranteed to fit within 128 bytes
// even for UINT64_MAX fields (max length 125 bytes).
inline size_t FormatStreamEndPayload(EventRecord& aRecord, uint64_t aFirstSeq,
                                     uint64_t aLastSeq, uint64_t aDropped,
                                     uint64_t aRefused) noexcept {
  char buf[kInlinePayloadSize + 1];
  const int written = std::snprintf(
      buf, sizeof(buf),
      "{\"first_seq\":%" PRIu64 ",\"last_seq\":%" PRIu64
      ",\"dropped\":%" PRIu64 ",\"refused\":%" PRIu64 "}",
      aFirstSeq, aLastSeq, aDropped, aRefused);
  if (written <= 0) {
    aRecord.inline_payload.fill(0);
    aRecord.header.payload_size = 0;
    return 0;
  }
  const size_t len = static_cast<size_t>(written) < kInlinePayloadSize
                         ? static_cast<size_t>(written)
                         : kInlinePayloadSize;
  SetInlineUtf8(aRecord, std::string_view(buf, len));
  return len;
}

}  // namespace mozilla::foxtrace

#endif  // FOXTRACE_COMMON_FOXTRACE_EVENT_H_
