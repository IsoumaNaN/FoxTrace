/* -*- Mode: C++; tab-width: 2; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#ifndef FOXTRACE_COMMON_FOXTRACE_RECORDING_H_
#define FOXTRACE_COMMON_FOXTRACE_RECORDING_H_

// Byte-for-byte mirror of `crates/foxtrace-proto/src/recording.rs`
// (`foxtrace.recording.v1`, M4 deterministic execution recording container).
//
// File / pipe stream layout:
//   [RecordingFileHeader: 64B]
//   [RecordingChunkHeader: 40B][payload: payload_len bytes] * N
//   [RecordingFooter: 56B]  (written by foxtrace-recorder.exe on EOF)

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <type_traits>

namespace mozilla::foxtrace {

inline constexpr std::array<uint8_t, 8> kFtrecMagic = {'F', 'T', 'R', 'E',
                                                       'C', 0,   0,   0};
inline constexpr std::array<uint8_t, 8> kFtrecFooterMagic = {'F', 'T', 'R', 'E',
                                                             'N', 'D', 0,   0};
inline constexpr uint16_t kFtrecVersion = 1u;
inline constexpr size_t kFtrecFileHeaderSize = 64u;
inline constexpr size_t kFtrecChunkHeaderSize = 40u;
inline constexpr size_t kFtrecFooterSize = 56u;
inline constexpr uint32_t kMaxRecordingChunkBytes = 4u * 1024u * 1024u;
inline constexpr uint64_t kDefaultMaxRecordingBytes = 512ULL * 1024ULL * 1024ULL;

namespace RecordingFlags {
inline constexpr uint16_t kNone = 0u;
inline constexpr uint16_t kTruncatedByCap = 1u << 0u;
}  // namespace RecordingFlags

enum class RecordingMode : uint16_t {
  Off = 0,
  Light = 1,
  Complete = 2,
};

enum class RecordingChunkKind : uint16_t {
  Branch = 1,
  ExternalInput = 2,
  WasmFlow = 3,
  HostReturn = 4,
  MemorySnapshot = 5,
  StreamCheckpoint = 6,
  CallSiteMonomorphicValue = 7,
};

struct alignas(8) RecordingFileHeader {
  std::array<uint8_t, 8> magic = kFtrecMagic;
  uint16_t version = kFtrecVersion;
  uint16_t header_size = static_cast<uint16_t>(kFtrecFileHeaderSize);
  uint16_t mode = static_cast<uint16_t>(RecordingMode::Off);
  uint16_t flags = RecordingFlags::kNone;
  uint64_t session_id = 0;
  uint32_t process_id = 0;
  uint32_t thread_id = 0;
  uint64_t started_monotonic_ns = 0;
  std::array<uint8_t, 24> reserved{};
};

struct alignas(8) RecordingChunkHeader {
  uint16_t kind = 0;
  uint16_t flags = 0;
  uint32_t payload_len = 0;
  uint64_t sequence_number = 0;
  uint64_t monotonic_time_ns = 0;
  uint64_t invocation_id = 0;
  uint32_t site_id = 0;
  uint32_t reserved = 0;
};

struct alignas(8) RecordingFooter {
  std::array<uint8_t, 8> magic = kFtrecFooterMagic;
  uint64_t chunk_count = 0;
  uint64_t total_payload_bytes = 0;
  std::array<uint8_t, 32> sha256{};
};

static_assert(sizeof(RecordingFileHeader) == kFtrecFileHeaderSize,
              "RecordingFileHeader must be exactly 64 bytes");
static_assert(alignof(RecordingFileHeader) == 8u,
              "RecordingFileHeader must be 8-byte aligned");
static_assert(std::is_standard_layout_v<RecordingFileHeader> &&
              std::is_trivially_copyable_v<RecordingFileHeader>);
static_assert(offsetof(RecordingFileHeader, magic) == 0u);
static_assert(offsetof(RecordingFileHeader, version) == 8u);
static_assert(offsetof(RecordingFileHeader, header_size) == 10u);
static_assert(offsetof(RecordingFileHeader, mode) == 12u);
static_assert(offsetof(RecordingFileHeader, flags) == 14u);
static_assert(offsetof(RecordingFileHeader, session_id) == 16u);
static_assert(offsetof(RecordingFileHeader, process_id) == 24u);
static_assert(offsetof(RecordingFileHeader, thread_id) == 28u);
static_assert(offsetof(RecordingFileHeader, started_monotonic_ns) == 32u);
static_assert(offsetof(RecordingFileHeader, reserved) == 40u);

static_assert(sizeof(RecordingChunkHeader) == kFtrecChunkHeaderSize,
              "RecordingChunkHeader must be exactly 40 bytes");
static_assert(alignof(RecordingChunkHeader) == 8u,
              "RecordingChunkHeader must be 8-byte aligned");
static_assert(std::is_standard_layout_v<RecordingChunkHeader> &&
              std::is_trivially_copyable_v<RecordingChunkHeader>);
static_assert(offsetof(RecordingChunkHeader, kind) == 0u);
static_assert(offsetof(RecordingChunkHeader, flags) == 2u);
static_assert(offsetof(RecordingChunkHeader, payload_len) == 4u);
static_assert(offsetof(RecordingChunkHeader, sequence_number) == 8u);
static_assert(offsetof(RecordingChunkHeader, monotonic_time_ns) == 16u);
static_assert(offsetof(RecordingChunkHeader, invocation_id) == 24u);
static_assert(offsetof(RecordingChunkHeader, site_id) == 32u);
static_assert(offsetof(RecordingChunkHeader, reserved) == 36u);

static_assert(sizeof(RecordingFooter) == kFtrecFooterSize,
              "RecordingFooter must be exactly 56 bytes");
static_assert(alignof(RecordingFooter) == 8u,
              "RecordingFooter must be 8-byte aligned");
static_assert(std::is_standard_layout_v<RecordingFooter> &&
              std::is_trivially_copyable_v<RecordingFooter>);
static_assert(offsetof(RecordingFooter, magic) == 0u);
static_assert(offsetof(RecordingFooter, chunk_count) == 8u);
static_assert(offsetof(RecordingFooter, total_payload_bytes) == 16u);
static_assert(offsetof(RecordingFooter, sha256) == 24u);

}  // namespace mozilla::foxtrace

#endif  // FOXTRACE_COMMON_FOXTRACE_RECORDING_H_
