/* -*- Mode: C++; tab-width: 2; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#ifndef FOXTRACE_CHILD_FOXTRACE_CHILD_H_
#define FOXTRACE_CHILD_FOXTRACE_CHILD_H_

// Sandboxed Content/Worker process actor & probe emitter.
// STRICT SANDBOX INVARIANT:
//   This component NEVER opens Windows Named Pipes and NEVER touches disk.
//   All events go through the lock-free MPSC SharedMemory ring buffer, and
//   artifacts/recording chunks flow via bounded PFoxTrace IPDL to Parent.

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "mozilla/RefPtr.h"
#include "mozilla/foxtrace/PFoxTraceChild.h"
#include "mozilla/ipc/SharedMemoryMapping.h"
#include "nsCOMPtr.h"
#include "nsISerialEventTarget.h"
#include "nsISupportsImpl.h"

#include "foxtrace/FoxTraceEvent.h"
#include "foxtrace/FoxTracePolicy.h"
#include "foxtrace/FoxTraceRecording.h"
#include "foxtrace/FoxTraceRing.h"

class nsPIDOMWindowInner;

namespace mozilla::dom {
class Document;
}  // namespace mozilla::dom

namespace mozilla::foxtrace {

class FoxTraceChild final : public PFoxTraceChild {
  friend class PFoxTraceChild;

 public:
  NS_INLINE_DECL_THREADSAFE_REFCOUNTING(FoxTraceChild, override)

  static constexpr size_t kArtifactChunkBytes = 256u * 1024u;
  static constexpr size_t kMaxInFlightArtifactBytes = 16u * 1024u * 1024u;
  static constexpr uint32_t kDefaultContentStreamId = 1u;
  static constexpr size_t kMaxDocumentStartScripts = 64u;
  static constexpr size_t kMaxDocumentStartSourceBytes = 2u * 1024u * 1024u;
  static constexpr size_t kMaxBreakpoints = 256u;
  static constexpr size_t kMaxInternedUrlArtifacts = 4096u;
  static constexpr size_t kMaxInternedUrlBytes = 4096u;
  static constexpr size_t kMaxWp4DedupEntries = 2048u;
  static constexpr size_t kMaxMonomorphicSites = 4096u;

  FoxTraceChild();

  // Initializes the shared-memory MPSC ring and attaches it to Browser Parent.
  // Called on the Content process main thread immediately after PContent
  // constructs PFoxTrace (before any web document loads).
  void InitializeOnMainThread();

  // Flushes ring state and sends CaptureStreamEnd ledger before shutdown.
  void FlushAndEndStream();

  // Thread-safe access to the process-wide Content actor (returns nullptr in
  // Parent process or after ActorDestroy).
  static RefPtr<FoxTraceChild> GetSingleton();

  // Lock-free MPSC event emit usable from Main Thread and DOM Worker threads.
  bool EmitEvent(EventRecord& aRecord) noexcept;

  // Generates a globally unique, collision-free 64-bit artifact ID across all
  // processes in the session without any IPC roundtrip.
  [[nodiscard]] static uint64_t AllocateArtifactId() noexcept;

  // Submits a bounded binary/text artifact to Parent via chunked PFoxTrace IPC.
  bool SubmitArtifact(ArtifactKind aKind, uint64_t aArtifactId,
                      uint64_t aCreatorEventId, uint64_t aRequestId,
                      std::string_view aMetaJson, const uint8_t* aData,
                      size_t aLen) noexcept;

  // Forwards a bounded M4 deterministic recording chunk to Parent over IPDL.
  void SubmitRecordingChunk(RecordingChunkKind aKind, uint32_t aSiteId,
                            uint64_t aInvocationId, const uint8_t* aPayload,
                            uint32_t aPayloadLen) noexcept;

  // High-level probe helpers invoked by SpiderMonkey, Canvas, and Fetch/XHR.
  uint64_t SubmitRuntimeSource(ArtifactKind aKind, uint64_t aCreatorEventId,
                               std::string_view aOriginKind,
                               std::string_view aUrl, const uint8_t* aBytes,
                               size_t aLen) noexcept;

  uint64_t SubmitCanvasDataUrl(uint64_t aArtifactId, uint64_t aCreatorEventId,
                               uint32_t aWidth, uint32_t aHeight,
                               std::string_view aDataBytes, bool aIsPng = true,
                               std::string_view aScriptUrl = {}) noexcept;

  // Interns a full script URL (up to kMaxInternedUrlBytes) ONCE per process as
  // an ArtifactKind::Unknown metadata blob {"kind":"script_url","url":"..."},
  // caching url -> artifact_id (bounded to kMaxInternedUrlArtifacts) so
  // subsequent events from the same script reuse artifact_id with zero
  // duplicate artifacts.
  uint64_t InternScriptUrlArtifact(std::string_view aUrl) noexcept;

  // Emits the HTMLCanvasElement.toDataURL fingerprint event FIRST (recording
  // caller script attribution and obtaining its real stamped sequence_number),
  // then submits the optional Canvas artifact with creator_event_id set to
  // that exact sequence_number and script_url embedded in metaJson.
  void EmitCanvasDataUrlCapture(uint32_t aWidth, uint32_t aHeight,
                                std::string_view aDataBytes, bool aIsPng,
                                JSContext* aCx = nullptr) noexcept;

  void EmitRequestInitiatorStack(uint64_t aRequestId, uint64_t aFrameId,
                                 uint32_t aTabId,
                                 std::string_view aStackSummary,
                                 uint64_t aArtifactId = 0,
                                 uint64_t aInvocationId = 0) noexcept;

  // Captures up to 32 JS frames synchronously on the current JS call stack
  // (plus the active 64-bit invocation_id) without emitting yet, so async
  // FetchDriver::HttpFetch can later emit RequestInitiatorStack +
  // JsInvocationRequest stamped with the exact nsIIdentChannel::ChannelId().
  static bool CaptureJsStackSnapshot(JSContext* aCx, std::string& aOutSummary,
                                     std::string& aOutFramesJson,
                                     uint64_t& aOutInvocationId) noexcept;

  // Emits a previously captured initiator stack snapshot stamped with the
  // resolved Necko channel ID (submitting the full JSON stack artifact via
  // bounded IPDL when inline summary exceeds 128 bytes).
  static void EmitCapturedRequestInitiatorStack(
      uint64_t aRequestId, uint64_t aFrameId, uint32_t aTabId,
      uint64_t aInvocationId, std::string_view aStackSummary,
      std::string_view aFramesJson) noexcept;

  // Captures up to 32 JS frames via JS::CaptureCurrentStack without leaking
  // exceptions to page JS, emitting RequestInitiatorStack (and
  // JsInvocationRequest when CurrentInvocationId() != 0).
  static void CaptureRequestInitiatorStack(JSContext* aCx, uint64_t aRequestId,
                                           uint64_t aFrameId,
                                           uint32_t aTabId = 0) noexcept;

  // M3: Runs armed exact-origin document-start scripts using Camoucat hidden
  // eval introduction before any HTML parser or page script executes.
  static void RunDocumentStartScripts(nsPIDOMWindowInner* aInnerWindow,
                                      dom::Document* aDocument) noexcept;

  // M4: Opt-in pausing native debugger check called from JS Interpreter when
  // FOXTRACE_PAUSING_DEBUGGER=1 and active breakpoints/stepping exist.
  void CheckAndPauseIfNeeded(JSContext* aCx, const char* aScriptSha256,
                             const char* aUrl, uint32_t aLine,
                             uint32_t aColumn,
                             bool aIsDebuggerStmt) noexcept;

  // M7 WP4: Enriched JS dispatch observation (locals + operand stack),
  // self-reflection probes (fn.toString / Error.stack), dynamic code lineage
  // (eval / new Function), and Complete-mode monomorphic call-site chunks.
  void EmitJsDispatchSample(const char* aScriptSha256, const char* aUrl,
                            const JsDispatchSample& aSample) noexcept;
  void EmitSelfReflectionProbe(uint8_t aProbeKind, const char* aTargetSha256,
                               uint32_t aTargetStart, uint32_t aTargetEnd,
                               const char* aCallerSha256,
                               uint32_t aCallerOffset, bool aHasNewlines,
                               const char* aTargetName,
                               const char* aCallerUrl) noexcept;
  void EmitDynamicCodeEvaluated(const char* aChildSha256,
                                const char* aParentSha256,
                                uint32_t aParentOffset, bool aIsIndirectEval,
                                const char* aIntroKind,
                                const char* aParentUrl) noexcept;
  void RecordMonomorphicCallValue(const char* aScriptSha256, const char* aUrl,
                                  uint32_t aBytecodeOffset,
                                  const char* aUtf8Value,
                                  uint32_t aValueLen) noexcept;

  // IPDL parent -> child handlers.
  mozilla::ipc::IPCResult RecvUpdateSessionPolicy(
      const FoxTracePolicyUpdate& aPolicy);
  mozilla::ipc::IPCResult RecvUpdateArmedSites(
      nsTArray<uint32_t>&& aSiteIds);
  mozilla::ipc::IPCResult RecvUpdateArmedSitesSpec(
      nsTArray<FoxTraceArmedSite>&& aSites, bool aReplace);
  mozilla::ipc::IPCResult RecvUpdateRecordingMode(uint16_t aMode);
  mozilla::ipc::IPCResult RecvArmDocumentStart(const nsCString& aOrigin,
                                               const nsCString& aScriptId,
                                               const nsCString& aSource,
                                               bool aEnabled);
  mozilla::ipc::IPCResult RecvEvalConsole(uint64_t aRequestId,
                                          uint64_t aBrowsingContextId,
                                          uint64_t aFrameId,
                                          const nsCString& aExpression,
                                          bool aEphemeralContext,
                                          uint32_t aTimeoutMs);
  mozilla::ipc::IPCResult RecvReadWasmMemory(uint64_t aRequestId,
                                             uint64_t aBrowsingContextId,
                                             uint64_t aFrameId,
                                             const nsCString& aModuleSha256,
                                             uint64_t aInstanceId,
                                             uint32_t aMemoryIndex,
                                             uint64_t aOffset,
                                             uint32_t aLength);
  mozilla::ipc::IPCResult RecvDebuggerCommand(
      uint64_t aRequestId, uint64_t aBrowsingContextId,
      const nsCString& aAction, const nsCString& aScriptSha256, uint32_t aLine,
      uint32_t aColumn, const nsCString& aCondition, uint64_t aBreakpointId,
      uint32_t aMaxFrames);
  mozilla::ipc::IPCResult RecvStopAndFlush();

  void ActorDestroy(ActorDestroyReason aReason) override;

 private:
  ~FoxTraceChild() override;

  struct DocumentStartEntry {
    std::string origin;
    std::string scriptId;
    std::string source;
    bool enabled = true;
  };

  struct BreakpointEntry {
    uint64_t id = 0;
    std::string scriptSha256;
    uint32_t line = 0;
    uint32_t column = 0;
    std::string condition;
  };

  enum class DebugStepMode : uint8_t {
    None = 0,
    Over = 1,
    Into = 2,
    Out = 3,
  };

  void DispatchWakeDrain();
  bool TryReserveArtifactCredits(size_t aBytes) noexcept;
  void ReleaseArtifactCredits(size_t aBytes) noexcept;
  void SendControlResult(uint64_t aRequestId, bool aHandled, bool aOk,
                         std::string_view aErrorCode,
                         std::string_view aErrorMessage,
                         std::string_view aPayloadJson) noexcept;
  std::string BuildDebuggerStateJson(uint32_t aMaxFrames) const;

  nsCOMPtr<nsISerialEventTarget> mMainThread;
  // Lifetime invariant: mRingMapping stays mapped until ~FoxTraceChild() runs
  // (after every Worker thread holding RefPtr<FoxTraceChild> has exited
  // EmitEvent). ActorDestroy MUST NOT unmap mRingMapping directly.
  mozilla::ipc::SharedMemoryMapping mRingMapping;
  std::atomic<SharedRingBuffer*> mRing{nullptr};
  std::atomic<bool> mActorAlive{false};
  std::atomic<bool> mStreamEndSent{false};
  std::atomic<size_t> mInFlightArtifactBytes{0};
  uint32_t mStreamId = kDefaultContentStreamId;
  uint32_t mProcessId = 0;

  // Bounded per-process script URL -> artifact_id interning cache.
  std::mutex mInternedUrlMutex;
  std::unordered_map<std::string, uint64_t> mInternedUrlArtifacts;

  // M7 WP4 bounded dedup/monomorphic caches (cleared on session switch & destroy).
  struct MonomorphicSiteState {
    std::string firstValue;
    bool polymorphic = false;
  };
  std::mutex mWp4ProbeMutex;
  std::unordered_set<std::string> mSeenSelfReflectionKeys;
  std::unordered_set<std::string> mSeenDynamicCodeKeys;
  std::unordered_map<std::string, MonomorphicSiteState> mMonomorphicCallSites;

  // M3 exact-origin document-start scripts (protected by mDocStartMutex).
  std::mutex mDocStartMutex;
  std::vector<DocumentStartEntry> mDocStartScripts;

  // M4 opt-in pausing debugger state (only active when
  // FOXTRACE_PAUSING_DEBUGGER=1; fail-closed otherwise).
  mutable std::mutex mDebugMutex;
  std::vector<BreakpointEntry> mBreakpoints;
  uint64_t mNextBreakpointId = 1u;
  std::atomic<bool> mDebugPaused{false};
  std::atomic<bool> mDebugResumeRequested{false};
  std::atomic<uint8_t> mDebugStepMode{0};
  std::string mPausedUrl;
  uint32_t mPausedLine = 0;
  uint32_t mPausedColumn = 0;
  std::string mLastStepUrl;
  uint32_t mLastStepLine = 0;
  std::string mPausedReason;
  std::string mPausedFramesJson;
};

}  // namespace mozilla::foxtrace

#endif  // FOXTRACE_CHILD_FOXTRACE_CHILD_H_
