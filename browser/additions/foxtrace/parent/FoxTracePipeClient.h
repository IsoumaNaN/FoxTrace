/* -*- Mode: C++; tab-width: 2; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#ifndef FOXTRACE_PARENT_FOXTRACE_PIPE_CLIENT_H_
#define FOXTRACE_PARENT_FOXTRACE_PIPE_CLIENT_H_

// Parent-process-only Windows Named Pipe transport client.
// Content/Worker processes MUST NEVER instantiate or link callers to this.
// Keeps <windows.h> strictly confined to FoxTracePipeClient.cpp.

#include <array>
#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "FoxTraceEvent.h"
#include "FoxTraceRecording.h"

namespace mozilla::foxtrace {

struct PipeClientConfig {
  std::string eventPipeName;
  std::string artifactPipeName;
  std::string recordingPipeName;
  RecordingMode recordingMode = RecordingMode::Off;
  uint64_t sessionId = 0;
  std::array<uint8_t, kLocalIpcTokenSize> token{};
  bool artifactEventsEnabled = true;
  uint32_t connectTimeoutMs = 3000;
  uint32_t ioTimeoutMs = 5000;
};

struct PendingRecordingChunk {
  RecordingChunkKind kind = RecordingChunkKind::Branch;
  uint16_t flags = 0;
  uint64_t monotonicTimeNs = 0;
  uint64_t invocationId = 0;
  uint32_t siteId = 0;
  std::vector<uint8_t> payload;
};

struct PendingArtifact {
  ArtifactKind kind = ArtifactKind::Unknown;
  uint16_t flags = 0;
  uint64_t artifactId = 0;
  uint64_t creatorEventId = 0;
  uint64_t requestId = 0;
  std::string metaJson;
  std::vector<uint8_t> body;
};

class FoxTracePipeClient final {
 public:
  static constexpr size_t kMaxPendingEvents = 65536;
  static constexpr size_t kControlEventReserve = 1024;
  static constexpr size_t kMaxPendingArtifacts = 2048;
  static constexpr size_t kMaxPendingArtifactBytes = 128u * 1024u * 1024u;
  static constexpr size_t kMaxPendingRecordingChunks = 4096;
  static constexpr size_t kMaxPendingRecordingBytes = 16u * 1024u * 1024u;

  using DisconnectCallback = std::function<void()>;

  FoxTracePipeClient() = default;
  ~FoxTracePipeClient();

  FoxTracePipeClient(const FoxTracePipeClient&) = delete;
  FoxTracePipeClient& operator=(const FoxTracePipeClient&) = delete;

  // Validates local pipe names (`\\.\pipe\...`), connects event and optional
  // artifact pipes, completes 64B LocalIpcHello auth, and starts bounded
  // background writer threads. Wipes `aConfig.token` copy internally after
  // handshake. Fails closed on any validation/auth error.
  bool Start(const PipeClientConfig& aConfig,
             DisconnectCallback aOnDisconnect = nullptr);

  // Enqueues an already-sequenced 320-byte EventRecord (e.g., drained from a
  // Content process SHM ring) for non-blocking background delivery.
  // Control records (CaptureStreamEnd, Gap, BrokerRefusal) use reserved queue
  // headroom so completeness accounting survives event bursts.
  bool EnqueueEvent(const EventRecord& aRecord) noexcept;

  // Atomically stamps `sequence_number` (for Parent stream 0 or 1) and pushes
  // `aRecord` under `mEventMutex` so concurrent Parent threads can never emit
  // seq N+1 ahead of seq N and trigger false Gaps in foxtrace-broker.
  bool EnqueueSequencedEvent(EventRecord& aRecord, uint32_t aStreamId) noexcept;

  // Atomically emits a CaptureStreamEnd control record for Parent stream
  // `aStreamId` (0 or 1) under `mEventMutex` with `sequence_number = last+1`.
  bool EnqueueParentStreamEnd(uint32_t aStreamId, uint64_t aExtraDropped,
                              uint64_t aRefused) noexcept;

  // Controls whether ArtifactCaptured/ArtifactCaptureFailed lifecycle events
  // are emitted (latched from policy so in-flight artifacts draining during
  // shutdown still emit ArtifactCaptured after DisableCaptureImmediately).
  void SetArtifactEventsEnabled(bool aEnabled) noexcept {
    mArtifactEventsEnabled.store(aEnabled, std::memory_order_release);
  }

  // Enqueues a bounded artifact payload for delivery to
  // `foxtrace-artifact-receiver.exe`. On rejection or I/O failure, emits an
  // `ArtifactCaptureFailed` event automatically.
  bool EnqueueArtifact(PendingArtifact&& aArtifact) noexcept;

  // Enqueues a bounded M4 deterministic recording chunk for streaming to
  // `foxtrace-recorder.exe` (`FOXTRACE_PIPE_REC`).
  bool EnqueueRecordingChunk(PendingRecordingChunk&& aChunk) noexcept;

  // Gracefully drains queued events and artifacts up to `aTimeoutMs`, flushes
  // pipe buffers, closes handles, and joins writer threads.
  void ShutdownAndDrain(uint32_t aTimeoutMs = 3000);

  [[nodiscard]] bool IsEventConnected() const noexcept {
    return mEventConnected.load(std::memory_order_acquire);
  }
  [[nodiscard]] bool IsArtifactConnected() const noexcept {
    return mArtifactConnected.load(std::memory_order_acquire);
  }
  [[nodiscard]] bool IsRecordingConnected() const noexcept {
    return mRecordingConnected.load(std::memory_order_acquire);
  }
  [[nodiscard]] uint64_t DroppedEventCount() const noexcept {
    return mDroppedEvents.load(std::memory_order_acquire);
  }
  [[nodiscard]] uint64_t DroppedArtifactCount() const noexcept {
    return mDroppedArtifacts.load(std::memory_order_acquire);
  }

  // Validates a local Windows Named Pipe path (`\\.\pipe\foxtrace-...`).
  [[nodiscard]] static bool IsValidLocalPipeName(
      std::string_view aPipeName) noexcept;

  // Reads and decodes a 64-hex-character (32-byte) token file fail-closed.
  // Supports arbitrary UTF-8 paths on Windows via CreateFileW.
  [[nodiscard]] static bool LoadTokenFile(
      std::string_view aPath,
      std::array<uint8_t, kLocalIpcTokenSize>& aOutToken) noexcept;

  // Reads a UTF-8 environment variable safely on Windows (GetEnvironmentVariableW).
  [[nodiscard]] static bool ReadEnvUtf8(std::string_view aName,
                                        std::string& aOut);

 private:
  void EventWriterLoop();
  void ArtifactWriterLoop();
  void RecordingWriterLoop();
  void HandleDisconnect(bool aIsArtifactPipe);
  void EmitArtifactLifecycleEvent(EventType aType, uint64_t aArtifactId,
                                  uint64_t aCreatorEventId, uint64_t aRequestId,
                                  int64_t aBodyLen, int32_t aErrorCode,
                                  std::string_view aPayload) noexcept;

  uint64_t mSessionId = 0;
  uint32_t mIoTimeoutMs = 5000;

  // Opaque Win32 HANDLEs stored as uintptr_t to keep <windows.h> out of header.
  std::uintptr_t mEventPipe = 0;
  std::uintptr_t mArtifactPipe = 0;
  std::uintptr_t mRecordingPipe = 0;
  std::uintptr_t mStopEvent = 0;

  std::atomic<bool> mStarted{false};
  std::atomic<bool> mStopping{false};
  std::atomic<bool> mEventConnected{false};
  std::atomic<bool> mArtifactConnected{false};
  std::atomic<bool> mRecordingConnected{false};
  std::atomic<bool> mDisconnectSignaled{false};
  std::atomic<uint64_t> mDroppedEvents{0};
  std::atomic<uint64_t> mDroppedArtifacts{0};
  std::atomic<uint64_t> mDroppedRecordingChunks{0};
  std::atomic<bool> mArtifactEventsEnabled{true};
  std::atomic<bool> mArtifactStopping{false};
  std::atomic<bool> mRecordingStopping{false};

  DisconnectCallback mOnDisconnect;

  std::mutex mEventMutex;
  std::condition_variable mEventCv;
  std::condition_variable mEventDrainedCv;
  std::deque<EventRecord> mEventQueue;
  // Monotonic Parent stream sequence counters protected strictly by mEventMutex.
  uint64_t mStream0Seq = 0;
  uint64_t mStream1Seq = 0;
  bool mStream0Ended = false;
  bool mStream1Ended = false;

  std::mutex mArtifactMutex;
  std::condition_variable mArtifactCv;
  std::condition_variable mArtifactDrainedCv;
  std::deque<PendingArtifact> mArtifactQueue;
  size_t mQueuedArtifactBytes = 0;

  std::mutex mRecordingMutex;
  std::condition_variable mRecordingCv;
  std::condition_variable mRecordingDrainedCv;
  std::deque<PendingRecordingChunk> mRecordingQueue;
  size_t mQueuedRecordingBytes = 0;
  uint64_t mRecordingSeq = 0;

  std::thread mEventThread;
  std::thread mArtifactThread;
  std::thread mRecordingThread;
};

}  // namespace mozilla::foxtrace

#endif  // FOXTRACE_PARENT_FOXTRACE_PIPE_CLIENT_H_
