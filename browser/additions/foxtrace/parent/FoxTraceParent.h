/* -*- Mode: C++; tab-width: 2; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#ifndef FOXTRACE_PARENT_FOXTRACE_PARENT_H_
#define FOXTRACE_PARENT_FOXTRACE_PARENT_H_

// Browser Parent process coordinator, SHM ring drainer, BrowsingContext ->
// tab_id resolver (with bounded tombstone map), Necko capture bridge, and
// M3/M4 authenticated Control Named Pipe Server + Recording Pipe forwarder.

#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "mozilla/RefPtr.h"
#include "mozilla/foxtrace/PFoxTraceParent.h"
#include "mozilla/ipc/SharedMemoryMapping.h"
#include "nsISupportsImpl.h"

#include "foxtrace/FoxTraceControlServer.h"
#include "foxtrace/FoxTraceEvent.h"
#include "foxtrace/FoxTracePipeClient.h"
#include "foxtrace/FoxTracePolicy.h"
#include "foxtrace/FoxTraceRecording.h"
#include "foxtrace/FoxTraceRing.h"

namespace mozilla::foxtrace {

class FoxTraceParent;

struct StoredDocumentStartSpec {
  std::string origin;
  std::string scriptId;
  std::string source;
  bool enabled = true;
};

// Bounded memory accumulator used by Necko stream listener tee to copy
// HTTP response/request bodies without blocking network delivery.
class FoxTraceBodyTeeBuffer final {
 public:
  static constexpr size_t kDefaultMaxBytes = 16u * 1024u * 1024u;

  explicit FoxTraceBodyTeeBuffer(size_t aMaxBytes = kDefaultMaxBytes) noexcept
      : mMaxBytes(aMaxBytes < kMaxArtifactBytes
                      ? aMaxBytes
                      : static_cast<size_t>(kMaxArtifactBytes)) {}

  void Append(const uint8_t* aData, size_t aLen) noexcept;

  [[nodiscard]] const std::vector<uint8_t>& Bytes() const noexcept {
    return mBytes;
  }
  [[nodiscard]] std::vector<uint8_t> TakeBytes() noexcept {
    return std::move(mBytes);
  }
  [[nodiscard]] uint64_t TotalSeenBytes() const noexcept {
    return mTotalSeenBytes;
  }
  [[nodiscard]] bool IsTruncated() const noexcept { return mTruncated; }

 private:
  size_t mMaxBytes = kDefaultMaxBytes;
  uint64_t mTotalSeenBytes = 0;
  bool mTruncated = false;
  std::vector<uint8_t> mBytes;
};

// Process-wide singleton in Browser Parent owning the Windows Named Pipe
// client (events, artifacts, recording), Control Named Pipe server, session
// policy, BrowsingContext -> tab_id map, and Content actor registry.
class FoxTraceParentService final {
 public:
  static constexpr size_t kMaxTombstones = 4096;
  static constexpr uint32_t kParentMainStreamId = 0u;
  static constexpr size_t kMaxDocumentStartSpecs = 64u;

  static FoxTraceParentService& Get();

  // Reads FOXTRACE_PIPE_EV, FOXTRACE_PIPE_ART, FOXTRACE_PIPE_CTL,
  // FOXTRACE_PIPE_REC, FOXTRACE_TOKEN_FILE, FOXTRACE_SESSION_ID,
  // FOXTRACE_CATEGORY_MASK, FOXTRACE_EXPIRY_NS, FOXTRACE_QUIET_MODE,
  // FOXTRACE_METADATA_ONLY, FOXTRACE_CAPTURE_CANVAS[_IMAGES],
  // FOXTRACE_WASM_DISPATCH, FOXTRACE_RECORDING_MODE, FOXTRACE_PAUSING_DEBUGGER.
  // No-op when unset.
  void InitializeFromEnvironment();

  // Stops control server, flushes all Content actors, emits Parent
  // CaptureStreamEnd, drains event/artifact/recording pipes (idempotent).
  void ShutdownAndFlushAll(uint32_t aTimeoutMs = 3000);

  // Idempotent telemetry flush & clean pipe close (also invoked directly by
  // ControlCommandKind::RequestShutdownFlush without deadlocking the control
  // server thread).
  void FlushStreamsAndClosePipes(uint32_t aTimeoutMs = 3000);

  void RegisterActor(FoxTraceParent* aActor);
  void UnregisterActor(FoxTraceParent* aActor);

  void BroadcastPolicy(const SessionPolicy& aPolicy, bool aResetFirstHit);
  void BroadcastArmedSites(const std::vector<uint32_t>& aSiteIds);
  void BroadcastArmedSitesSpec(const std::vector<ArmedSiteEntry>& aSpecs,
                               bool aReplace);
  void BroadcastDocumentStart(const StoredDocumentStartSpec& aSpec);

  // Maps 64-bit Top BrowsingContext ID -> stable 32-bit tab_id and remembers
  // frame_id -> tab_id + reverse tab_id -> top BrowsingContext ID.
  uint32_t ResolveTabId(uint64_t aFrameId,
                        uint64_t aTopBrowsingContextId) noexcept;
  uint32_t ResolveTabIdByFrame(uint64_t aFrameId) noexcept;
  uint64_t ResolveBrowsingContextIdForTab(uint32_t aTabId) noexcept;
  void RecordTabClosed(uint64_t aTopBrowsingContextId) noexcept;

  // Parent-side event, artifact, and recording bridges.
  bool ForwardValidatedEvent(const EventRecord& aRecord) noexcept;
  bool ForwardArtifact(PendingArtifact&& aArtifact) noexcept;
  bool ForwardRecordingChunk(PendingRecordingChunk&& aChunk) noexcept;

  bool EmitParentEvent(EventRecord& aRecord) noexcept;

  [[nodiscard]] static uint64_t AllocateParentArtifactId() noexcept;

  // Necko HTTP / WebSocket / Cookie capture helpers (Parent process).
  void EmitNetworkEvent(EventType aType, uint64_t aRequestId, uint32_t aTabId,
                        uint64_t aFrameId, int32_t aStatusCode,
                        int32_t aErrorCode, int64_t aEncodedLen,
                        int64_t aDecodedLen, uint16_t aResourceType,
                        uint16_t aFlags, std::string_view aPayloadUtf8,
                        uint64_t aArtifactId = 0) noexcept;

  uint64_t SubmitParentArtifact(ArtifactKind aKind, uint64_t aCreatorEventId,
                                uint64_t aRequestId, std::string_view aMetaJson,
                                std::vector<uint8_t>&& aBody,
                                uint16_t aFlags = 0) noexcept;

  // Control Named Pipe response completion called from FoxTraceParent IPDL.
  void CompleteControlRequest(uint64_t aRequestId, bool aHandled, bool aOk,
                              std::string_view aErrorCode,
                              std::string_view aErrorMessage,
                              std::string_view aPayloadJson);

  [[nodiscard]] SessionPolicy CurrentPolicy() const noexcept;
  [[nodiscard]] std::vector<uint32_t> CurrentArmedSites() const;
  [[nodiscard]] std::vector<ArmedSiteEntry> CurrentArmedSiteSpecs() const;
  [[nodiscard]] std::vector<StoredDocumentStartSpec> CurrentDocumentStartSpecs()
      const;
  [[nodiscard]] RecordingMode CurrentRecordingMode() const noexcept;

 private:
  struct PendingControlWait {
    std::mutex mutex;
    std::condition_variable cv;
    size_t remainingActors = 0;
    bool resolved = false;
    ControlReplyData reply;
  };

  FoxTraceParentService() = default;
  ~FoxTraceParentService() = default;

  void OnPipeDisconnected();
  ControlReplyData HandleControlRequest(const ControlRequestData& aReq);
  ControlReplyData DispatchControlToChildren(
      const ControlRequestData& aReq, uint64_t aTargetBcId, uint32_t aTimeoutMs);

  std::mutex mInitMutex;
  bool mInitialized = false;
  std::atomic<bool> mShutdownFlushed{false};

  FoxTracePipeClient mPipeClient;
  FoxTraceControlServer mControlServer;

  mutable std::mutex mPolicyMutex;
  SessionPolicy mPolicy{};
  RecordingMode mRecordingMode = RecordingMode::Off;
  std::vector<uint32_t> mArmedSites;
  std::vector<ArmedSiteEntry> mArmedSiteSpecs;
  std::vector<StoredDocumentStartSpec> mDocumentStartSpecs;

  std::mutex mActorsMutex;
  std::vector<FoxTraceParent*> mActors;

  std::mutex mPendingControlMutex;
  std::atomic<uint64_t> mNextInternalControlId{1};
  std::unordered_map<uint64_t, std::shared_ptr<PendingControlWait>>
      mPendingControls;

  std::mutex mTabMutex;
  uint32_t mNextTabId = 1u;
  std::unordered_map<uint64_t, uint32_t> mTopBcToTabId;
  std::unordered_map<uint32_t, uint64_t> mTabIdToTopBc;
  std::unordered_map<uint64_t, uint32_t> mFrameToTabId;
  std::unordered_map<uint64_t, uint32_t> mClosedTabTombstones;
  std::deque<uint64_t> mTombstoneOrder;

  std::atomic<uint64_t> mParentDropped{0};
};

// Per-ContentParent IPDL actor draining SHM rings, reassembling chunked
// artifacts, forwarding M4 recording chunks, and dispatching M3/M4 control
// commands to a single sandboxed Content process.
class FoxTraceParent final : public PFoxTraceParent {
  friend class PFoxTraceParent;

 public:
  NS_INLINE_DECL_THREADSAFE_REFCOUNTING(FoxTraceParent, override)

  static constexpr size_t kMaxStreamsPerChild = 16;
  static constexpr size_t kMaxPartialArtifactsPerChild = 16;
  static constexpr size_t kMaxChildReassemblyBytes = 32u * 1024u * 1024u;

  explicit FoxTraceParent(uint32_t aChildPid = 0);

  void InitForContentProcess();
  void SendPolicyUpdate(const SessionPolicy& aPolicy, bool aResetFirstHit);
  void SendArmedSitesUpdate(const std::vector<uint32_t>& aSiteIds);
  void SendArmedSitesSpecUpdate(const std::vector<ArmedSiteEntry>& aSpecs,
                                bool aReplace);
  void SendRecordingModeUpdate(RecordingMode aMode);
  void SendArmDocumentStartUpdate(const StoredDocumentStartSpec& aSpec);
  void SendEvalConsoleRequest(uint64_t aInternalId, uint64_t aBcId,
                              uint64_t aFrameId, const std::string& aExpression,
                              bool aEphemeral, uint32_t aTimeoutMs);
  void SendReadWasmMemoryRequest(uint64_t aInternalId, uint64_t aBcId,
                                 uint64_t aFrameId,
                                 const std::string& aModuleSha256,
                                 uint64_t aInstanceId, uint32_t aMemoryIndex,
                                 uint64_t aOffset, uint32_t aLength);
  void SendDebuggerCommandRequest(uint64_t aInternalId, uint64_t aBcId,
                                  const ControlRequestData& aReq);
  void RequestStopAndFlush();

  // Synchronously drains all attached Content SHM rings in Parent before pipe
  // close so trailing Content events (and CaptureStreamEnd ledgers) are never
  // dropped during browser shutdown.
  void DrainAllRingsNow(bool aEmitStreamEndIfMissing = false);
  [[nodiscard]] bool AllStreamsEnded() const;

  // IPDL child -> parent handlers.
  mozilla::ipc::IPCResult RecvAttachRingBuffer(
      uint32_t aStreamId,
      mozilla::ipc::MutableSharedMemoryHandle&& aHandle,
      uint64_t aByteLength);
  mozilla::ipc::IPCResult RecvWakeDrain(uint32_t aStreamId);
  mozilla::ipc::IPCResult RecvSubmitArtifactChunk(
      const FoxTraceArtifactChunk& aChunk);
  mozilla::ipc::IPCResult RecvSubmitRecordingChunk(
      uint16_t aKind, uint32_t aSiteId, uint64_t aInvocationId,
      uint64_t aMonotonicTimeNs, nsTArray<uint8_t>&& aPayload);
  mozilla::ipc::IPCResult RecvControlCommandResult(
      uint64_t aRequestId, bool aHandled, bool aOk,
      const nsCString& aErrorCode, const nsCString& aErrorMessage,
      const nsCString& aPayloadJson);
  mozilla::ipc::IPCResult RecvStreamEnded(const FoxTraceStreamLedger& aLedger);

  void ActorDestroy(ActorDestroyReason aReason) override;

 private:
  ~FoxTraceParent() override;

  struct AttachedRing {
    uint32_t streamId = 0;
    uint32_t processId = 0;
    mozilla::ipc::SharedMemoryMapping mapping;
    RingConsumer consumer;
    uint64_t lastEmittedSeq = 0;
    bool streamEndEmitted = false;
  };

  struct PartialArtifact {
    PendingArtifact item;
    uint64_t declaredLen = 0;
    uint64_t receivedBytes = 0;
  };

  void DrainRing(AttachedRing& aRing, bool aForceShutdown);
  bool HandleDrainedRecord(const EventRecord& aRecord, uint32_t aExpectedPid,
                           uint32_t aExpectedStreamId);
  void EmitSyntheticStreamEnd(uint32_t aPid, uint32_t aStreamId,
                              uint64_t aSessionId, uint64_t aFirstSeq,
                              uint64_t aLastSeq, uint64_t aDropped,
                              uint64_t aRefused);
  void ErasePartialArtifactLocked(uint64_t aArtifactId);

  uint32_t mChildPid = 0;
  std::atomic<bool> mActorAlive{false};

  mutable std::mutex mRingsMutex;
  std::unordered_map<uint32_t, AttachedRing> mRings;

  std::mutex mArtifactsMutex;
  std::unordered_map<uint64_t, PartialArtifact> mPartialArtifacts;
  size_t mPartialArtifactBytes = 0;
};

}  // namespace mozilla::foxtrace

#endif  // FOXTRACE_PARENT_FOXTRACE_PARENT_H_
