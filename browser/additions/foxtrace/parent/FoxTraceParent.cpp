/* -*- Mode: C++; tab-width: 2; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "FoxTraceParent.h"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <thread>
#include <utility>

#include "mozilla/ipc/SharedMemoryHandle.h"
#include "nsTArray.h"
#include "nsThreadUtils.h"

namespace mozilla::foxtrace {

namespace {

std::atomic<uint32_t> gParentArtifactLocalSeq{1};

bool ReadEnvString(const char* aName, std::string& aOut) {
  if (!aName) {
    aOut.clear();
    return false;
  }
  return FoxTracePipeClient::ReadEnvUtf8(aName, aOut);
}

bool ParseUint64(std::string_view aText, uint64_t& aOut) noexcept {
  if (aText.empty()) {
    return false;
  }
  std::string tmp(aText);
  char* endPtr = nullptr;
  int base = 10;
  const char* start = tmp.c_str();
  if (tmp.size() > 2 && tmp[0] == '0' && (tmp[1] == 'x' || tmp[1] == 'X')) {
    base = 16;
    start += 2;
  }
  errno = 0;
  const unsigned long long parsed = std::strtoull(start, &endPtr, base);
  if (errno != 0 || endPtr == start || *endPtr != '\0') {
    return false;
  }
  aOut = static_cast<uint64_t>(parsed);
  return true;
}

bool ReadEnvBool(const char* aName) {
  std::string val;
  if (!ReadEnvString(aName, val)) {
    return false;
  }
  return val == "1" || val == "true" || val == "TRUE" || val == "yes";
}

RecordingMode ParseRecordingModeEnv() {
  std::string val;
  if (!ReadEnvString("FOXTRACE_RECORDING_MODE", val)) {
    return RecordingMode::Off;
  }
  for (char& c : val) {
    if (c >= 'A' && c <= 'Z') {
      c = static_cast<char>(c - 'A' + 'a');
    }
  }
  if (val == "light") {
    return RecordingMode::Light;
  }
  if (val == "complete") {
    return RecordingMode::Complete;
  }
  return RecordingMode::Off;
}

bool ValidateDrainedRecord(const EventRecord& aRecord,
                           uint64_t aExpectedSessionId) noexcept {
  if (aRecord.header.protocol_version != kProtocolVersion) {
    return false;
  }
  if (aRecord.header.header_size != kEventHeaderSize) {
    return false;
  }
  if (aRecord.header.payload_size > kInlinePayloadSize) {
    return false;
  }
  if (aExpectedSessionId != 0 &&
      aRecord.header.session_id != aExpectedSessionId) {
    return false;
  }
  return true;
}

}  // namespace

// ============================================================================
// FoxTraceBodyTeeBuffer
// ============================================================================

void FoxTraceBodyTeeBuffer::Append(const uint8_t* aData, size_t aLen) noexcept {
  if (!aData || aLen == 0) {
    return;
  }
  mTotalSeenBytes += static_cast<uint64_t>(aLen);
  if (IsMetadataOnly()) {
    mTruncated = true;
    return;
  }
  if (mBytes.size() >= mMaxBytes) {
    mTruncated = true;
    return;
  }
  const size_t avail = mMaxBytes - mBytes.size();
  const size_t toCopy = aLen < avail ? aLen : avail;
  if (toCopy < aLen) {
    mTruncated = true;
  }
  mBytes.insert(mBytes.end(), aData, aData + toCopy);
}

// ============================================================================
// FoxTraceParentService
// ============================================================================

/* static */
FoxTraceParentService& FoxTraceParentService::Get() {
  static FoxTraceParentService sInstance;
  return sInstance;
}

/* static */
uint64_t FoxTraceParentService::AllocateParentArtifactId() noexcept {
  const uint64_t pidPart = static_cast<uint64_t>(CurrentProcessId()) << 32u;
  const uint64_t localPart = static_cast<uint64_t>(
      gParentArtifactLocalSeq.fetch_add(1, std::memory_order_relaxed));
  return pidPart | (localPart == 0 ? 1u : localPart);
}

void FoxTraceParentService::InitializeFromEnvironment() {
  std::lock_guard<std::mutex> lock(mInitMutex);
  if (mInitialized) {
    return;
  }
  mInitialized = true;

  std::string evPipe;
  std::string tokenFile;
  std::string sessionStr;
  if (!ReadEnvString("FOXTRACE_PIPE_EV", evPipe) ||
      !ReadEnvString("FOXTRACE_TOKEN_FILE", tokenFile) ||
      !ReadEnvString("FOXTRACE_SESSION_ID", sessionStr)) {
    // Inactive launch: leave gActiveCategoryMask == 0 (single relaxed load).
    return;
  }

  uint64_t sessionId = 0;
  if (!ParseUint64(sessionStr, sessionId) || sessionId == 0) {
    return;
  }

  PipeClientConfig cfg{};
  cfg.eventPipeName = std::move(evPipe);
  ReadEnvString("FOXTRACE_PIPE_ART", cfg.artifactPipeName);
  ReadEnvString("FOXTRACE_PIPE_REC", cfg.recordingPipeName);
  cfg.recordingMode = ParseRecordingModeEnv();
  cfg.sessionId = sessionId;

  if (!FoxTracePipeClient::LoadTokenFile(tokenFile, cfg.token)) {
    return;
  }

  uint64_t catMask = 0;
  std::string maskStr;
  if (ReadEnvString("FOXTRACE_CATEGORY_MASK", maskStr)) {
    (void)ParseUint64(maskStr, catMask);
  }
  if (catMask == 0) {
    for (uint16_t c = 1; c <= 12; ++c) {
      catMask |= (uint64_t{1} << c);
    }
  }

  uint64_t expiryNs = 0;
  std::string expiryStr;
  if (ReadEnvString("FOXTRACE_EXPIRY_NS", expiryStr)) {
    (void)ParseUint64(expiryStr, expiryNs);
  }

  uint32_t flags = PolicyFlags::kNone;
  if (ReadEnvBool("FOXTRACE_QUIET_MODE")) {
    flags |= PolicyFlags::kQuietMode;
  }
  if (ReadEnvBool("FOXTRACE_METADATA_ONLY")) {
    flags |= PolicyFlags::kMetadataOnly;
  }
  if (ReadEnvBool("FOXTRACE_CAPTURE_CANVAS") ||
      ReadEnvBool("FOXTRACE_CAPTURE_CANVAS_IMAGES")) {
    flags |= PolicyFlags::kCaptureCanvasImages;
  }
  if (ReadEnvBool("FOXTRACE_WASM_DISPATCH")) {
    flags |= PolicyFlags::kWasmDispatch;
  }
  if (ReadEnvBool("FOXTRACE_JS_DISPATCH")) {
    flags |= PolicyFlags::kJsDispatch;
  }
  if (ReadEnvBool("FOXTRACE_PAUSING_DEBUGGER")) {
    flags |= PolicyFlags::kPausingDebugger;
  }

  std::string ctlPipeName;
  ReadEnvString("FOXTRACE_PIPE_CTL", ctlPipeName);

  cfg.artifactEventsEnabled =
      (catMask & CategoryBit(EventCategory::Artifact)) != 0;
  const bool connected =
      mPipeClient.Start(cfg, [this]() { OnPipeDisconnected(); });

  if (!connected) {
    cfg.token.fill(0);
    DisableCaptureImmediately();
    return;
  }

  SessionPolicy policy{};
  policy.session_id = sessionId;
  policy.active_category_mask = catMask;
  policy.expiry_ns = expiryNs;
  policy.flags = flags;

  const RecordingMode activeRecMode =
      mPipeClient.IsRecordingConnected() ? cfg.recordingMode
                                         : RecordingMode::Off;
  {
    std::lock_guard<std::mutex> policyLock(mPolicyMutex);
    mPolicy = policy;
    mRecordingMode = activeRecMode;
  }
  ApplySessionPolicy(policy, /*aResetFirstHit=*/true);
  SetRecordingMode(activeRecMode);

  if (!ctlPipeName.empty()) {
    ControlServerConfig ctlCfg{};
    ctlCfg.pipeName = std::move(ctlPipeName);
    ctlCfg.sessionId = sessionId;
    ctlCfg.token = cfg.token;
    (void)mControlServer.Start(
        ctlCfg,
        [this](const ControlRequestData& aReq) {
          return HandleControlRequest(aReq);
        });
    ctlCfg.token.fill(0);
  }
  cfg.token.fill(0);
}

void FoxTraceParentService::FlushStreamsAndClosePipes(uint32_t aTimeoutMs) {
  if (mShutdownFlushed.exchange(true, std::memory_order_acq_rel)) {
    return;
  }

  DisableCaptureImmediately();

  std::vector<RefPtr<FoxTraceParent>> actorsCopy;
  {
    std::lock_guard<std::mutex> lock(mActorsMutex);
    actorsCopy.reserve(mActors.size());
    for (FoxTraceParent* actor : mActors) {
      actorsCopy.emplace_back(actor);
    }
  }
  for (auto& actor : actorsCopy) {
    actor->RequestStopAndFlush();
  }

  // Give Content processes a brief bounded window to deliver final IPDL
  // SendStreamEnded, artifact chunks, and recording chunks before Parent
  // force-closes rings and telemetry pipes.
  if (!actorsCopy.empty()) {
    const uint32_t waitCapMs = (aTimeoutMs / 4u) > 300u
                                   ? 300u
                                   : ((aTimeoutMs / 4u) > 50u
                                          ? (aTimeoutMs / 4u)
                                          : 50u);
    const auto waitDeadline = std::chrono::steady_clock::now() +
                              std::chrono::milliseconds(waitCapMs);
    while (std::chrono::steady_clock::now() < waitDeadline) {
      bool allEnded = true;
      for (const auto& actor : actorsCopy) {
        if (!actor->AllStreamsEnded()) {
          allEnded = false;
          break;
        }
      }
      if (allEnded) {
        break;
      }
      if (NS_IsMainThread()) {
        if (!NS_ProcessNextEvent(nullptr, false)) {
          std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
      } else {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
      }
    }
  }

  for (auto& actor : actorsCopy) {
    actor->DrainAllRingsNow(/*aEmitStreamEndIfMissing=*/true);
  }

  const SessionPolicy snap = CurrentPolicy();
  if (snap.session_id != 0) {
    const uint64_t dropped =
        mParentDropped.load(std::memory_order_acquire) +
        mPipeClient.DroppedEventCount();
    (void)mPipeClient.EnqueueParentStreamEnd(kParentMainStreamId, dropped, 0);
  }

  mPipeClient.ShutdownAndDrain(aTimeoutMs);
}

void FoxTraceParentService::ShutdownAndFlushAll(uint32_t aTimeoutMs) {
  mControlServer.Stop();
  {
    std::lock_guard<std::mutex> lock(mPendingControlMutex);
    for (auto& kv : mPendingControls) {
      std::lock_guard<std::mutex> wlock(kv.second->mutex);
      kv.second->resolved = true;
      kv.second->reply =
          ControlReplyData::Err("internal_error", "browser shutting down");
      kv.second->cv.notify_all();
    }
    mPendingControls.clear();
  }

  FlushStreamsAndClosePipes(aTimeoutMs);
}

void FoxTraceParentService::RegisterActor(FoxTraceParent* aActor) {
  if (!aActor) {
    return;
  }
  std::lock_guard<std::mutex> lock(mActorsMutex);
  mActors.push_back(aActor);
}

void FoxTraceParentService::UnregisterActor(FoxTraceParent* aActor) {
  if (!aActor) {
    return;
  }
  std::lock_guard<std::mutex> lock(mActorsMutex);
  mActors.erase(std::remove(mActors.begin(), mActors.end(), aActor),
                mActors.end());
}

void FoxTraceParentService::BroadcastPolicy(const SessionPolicy& aPolicy,
                                            bool aResetFirstHit) {
  {
    std::lock_guard<std::mutex> lock(mPolicyMutex);
    mPolicy = aPolicy;
  }
  if (aPolicy.active_category_mask != 0) {
    mPipeClient.SetArtifactEventsEnabled(
        (aPolicy.active_category_mask & CategoryBit(EventCategory::Artifact)) !=
        0);
  }
  ApplySessionPolicy(aPolicy, aResetFirstHit);

  std::vector<RefPtr<FoxTraceParent>> actorsCopy;
  {
    std::lock_guard<std::mutex> lock(mActorsMutex);
    actorsCopy.reserve(mActors.size());
    for (FoxTraceParent* actor : mActors) {
      actorsCopy.emplace_back(actor);
    }
  }
  for (auto& actor : actorsCopy) {
    actor->SendPolicyUpdate(aPolicy, aResetFirstHit);
  }
}

void FoxTraceParentService::BroadcastArmedSites(
    const std::vector<uint32_t>& aSiteIds) {
  {
    std::lock_guard<std::mutex> lock(mPolicyMutex);
    mArmedSites = aSiteIds;
  }
  SetArmedSites(aSiteIds.data(), aSiteIds.size());

  std::vector<RefPtr<FoxTraceParent>> actorsCopy;
  {
    std::lock_guard<std::mutex> lock(mActorsMutex);
    actorsCopy.reserve(mActors.size());
    for (FoxTraceParent* actor : mActors) {
      actorsCopy.emplace_back(actor);
    }
  }
  for (auto& actor : actorsCopy) {
    actor->SendArmedSitesUpdate(aSiteIds);
  }
}

void FoxTraceParentService::BroadcastArmedSitesSpec(
    const std::vector<ArmedSiteEntry>& aSpecs, bool aReplace) {
  std::vector<uint32_t> siteIds;
  {
    std::lock_guard<std::mutex> lock(mPolicyMutex);
    if (aReplace) {
      mArmedSiteSpecs = aSpecs;
    } else {
      for (const auto& entry : aSpecs) {
        bool updated = false;
        for (auto& existing : mArmedSiteSpecs) {
          if (existing.site_id == entry.site_id) {
            existing = entry;
            updated = true;
            break;
          }
        }
        if (!updated && mArmedSiteSpecs.size() < kMaxArmedSites) {
          mArmedSiteSpecs.push_back(entry);
        }
      }
    }
    siteIds.reserve(mArmedSiteSpecs.size());
    for (const auto& s : mArmedSiteSpecs) {
      siteIds.push_back(s.site_id);
    }
    mArmedSites = siteIds;
  }
  UpdateArmedSiteTable(aSpecs.empty() ? nullptr : aSpecs.data(), aSpecs.size(),
                       aReplace);

  std::vector<RefPtr<FoxTraceParent>> actorsCopy;
  {
    std::lock_guard<std::mutex> lock(mActorsMutex);
    actorsCopy.reserve(mActors.size());
    for (FoxTraceParent* actor : mActors) {
      actorsCopy.emplace_back(actor);
    }
  }
  for (auto& actor : actorsCopy) {
    actor->SendArmedSitesSpecUpdate(aSpecs, aReplace);
  }
}

void FoxTraceParentService::BroadcastDocumentStart(
    const StoredDocumentStartSpec& aSpec) {
  {
    std::lock_guard<std::mutex> lock(mPolicyMutex);
    bool updated = false;
    for (auto& existing : mDocumentStartSpecs) {
      if (existing.scriptId == aSpec.scriptId) {
        existing = aSpec;
        updated = true;
        break;
      }
    }
    if (!updated) {
      if (aSpec.enabled &&
          mDocumentStartSpecs.size() < kMaxDocumentStartSpecs) {
        mDocumentStartSpecs.push_back(aSpec);
      }
    } else if (!aSpec.enabled && aSpec.source.empty()) {
      mDocumentStartSpecs.erase(
          std::remove_if(mDocumentStartSpecs.begin(), mDocumentStartSpecs.end(),
                         [&](const StoredDocumentStartSpec& s) {
                           return s.scriptId == aSpec.scriptId;
                         }),
          mDocumentStartSpecs.end());
    }
  }

  std::vector<RefPtr<FoxTraceParent>> actorsCopy;
  {
    std::lock_guard<std::mutex> lock(mActorsMutex);
    actorsCopy.reserve(mActors.size());
    for (FoxTraceParent* actor : mActors) {
      actorsCopy.emplace_back(actor);
    }
  }
  for (auto& actor : actorsCopy) {
    actor->SendArmDocumentStartUpdate(aSpec);
  }
}

void FoxTraceParentService::OnPipeDisconnected() {
  SessionPolicy disabled = CurrentPolicy();
  disabled.active_category_mask = 0;
  disabled.flags = PolicyFlags::kNone;
  BroadcastPolicy(disabled, /*aResetFirstHit=*/false);
}

ControlReplyData FoxTraceParentService::HandleControlRequest(
    const ControlRequestData& aReq) {
  switch (aReq.kind) {
    case ControlCommandKind::UpdateArmedSites: {
      // M7 WP4: JsDispatch sites can be hot-armed dynamically without
      // requiring wasm_dispatch=true at startup; Wasm sites remain gated.
      bool hasWasmSite = false;
      for (const auto& s : aReq.armedSites) {
        if (s.kind != ArmedSiteKind::JsDispatch) {
          hasWasmSite = true;
          break;
        }
      }
      if (hasWasmSite && !IsWasmDispatchEnabled()) {
        return ControlReplyData::Err(
            "capability_disabled",
            "wasm_dispatch is not enabled for this session");
      }
      BroadcastArmedSitesSpec(aReq.armedSites, aReq.replaceArmedSites);
      return ControlReplyData::Ok("{\"ok\":true}");
    }
    case ControlCommandKind::ArmDocumentStart: {
      StoredDocumentStartSpec spec{};
      spec.origin = aReq.origin;
      spec.scriptId = aReq.scriptId;
      spec.source = aReq.source;
      spec.enabled = aReq.enabled;
      BroadcastDocumentStart(spec);
      return ControlReplyData::Ok("{\"ok\":true}");
    }
    case ControlCommandKind::RequestShutdownFlush: {
      const uint32_t flushMs =
          aReq.timeoutMs > 0 && aReq.timeoutMs <= 15000u ? aReq.timeoutMs
                                                         : 3000u;
      FlushStreamsAndClosePipes(flushMs);
      return ControlReplyData::Ok("{\"ok\":true,\"flushed\":true}");
    }
    case ControlCommandKind::ReadWasmMemory: {
      if (!IsWasmDispatchEnabled()) {
        return ControlReplyData::Err(
            "capability_disabled",
            "wasm_dispatch is not enabled for this session");
      }
      const uint64_t targetBcId =
          ResolveBrowsingContextIdForTab(aReq.tabId);
      return DispatchControlToChildren(aReq, targetBcId, 5000u);
    }
    case ControlCommandKind::EvalConsole: {
      const uint64_t targetBcId =
          ResolveBrowsingContextIdForTab(aReq.tabId);
      const uint32_t waitMs =
          aReq.timeoutMs < 55000u ? (aReq.timeoutMs + 1000u) : 60000u;
      return DispatchControlToChildren(aReq, targetBcId, waitMs);
    }
    case ControlCommandKind::DebuggerCommand: {
      // Strict fail-closed gate: pausing debugger is disabled by default.
      if (!IsPausingDebuggerEnabled()) {
        return ControlReplyData::Err(
            "capability_disabled",
            "pausing_debugger is not enabled for this session");
      }
      const uint64_t targetBcId =
          ResolveBrowsingContextIdForTab(aReq.tabId);
      return DispatchControlToChildren(aReq, targetBcId, 5000u);
    }
    default:
      return ControlReplyData::Err("invalid_request",
                                   "unsupported control command");
  }
}

ControlReplyData FoxTraceParentService::DispatchControlToChildren(
    const ControlRequestData& aReq, uint64_t aTargetBcId, uint32_t aTimeoutMs) {
  std::vector<RefPtr<FoxTraceParent>> actorsCopy;
  {
    std::lock_guard<std::mutex> lock(mActorsMutex);
    actorsCopy.reserve(mActors.size());
    for (FoxTraceParent* actor : mActors) {
      actorsCopy.emplace_back(actor);
    }
  }
  if (actorsCopy.empty()) {
    return ControlReplyData::Err("not_found",
                                 "no active content process available");
  }

  const uint64_t internalId =
      mNextInternalControlId.fetch_add(1u, std::memory_order_relaxed);
  auto wait = std::make_shared<PendingControlWait>();
  wait->remainingActors = actorsCopy.size();
  {
    std::lock_guard<std::mutex> lock(mPendingControlMutex);
    mPendingControls[internalId] = wait;
  }

  for (auto& actor : actorsCopy) {
    if (aReq.kind == ControlCommandKind::EvalConsole) {
      actor->SendEvalConsoleRequest(internalId, aTargetBcId, aReq.frameId,
                                    aReq.expression, aReq.ephemeralContext,
                                    aReq.timeoutMs);
    } else if (aReq.kind == ControlCommandKind::ReadWasmMemory) {
      actor->SendReadWasmMemoryRequest(internalId, aTargetBcId, aReq.frameId,
                                       aReq.moduleSha256, aReq.instanceId,
                                       aReq.memoryIndex, aReq.memoryOffset,
                                       aReq.memoryLength);
    } else if (aReq.kind == ControlCommandKind::DebuggerCommand) {
      actor->SendDebuggerCommandRequest(internalId, aTargetBcId, aReq);
    }
  }

  ControlReplyData result;
  {
    std::unique_lock<std::mutex> wlock(wait->mutex);
    const bool done = wait->cv.wait_for(
        wlock, std::chrono::milliseconds(aTimeoutMs),
        [&]() { return wait->resolved || wait->remainingActors == 0; });
    if (done && wait->resolved) {
      result = std::move(wait->reply);
    } else if (!done) {
      result = ControlReplyData::Err("timeout",
                                     "content process control request timed out");
    } else {
      result = ControlReplyData::Err(
          "not_found", "target tab, frame, or Wasm instance not found");
    }
  }

  {
    std::lock_guard<std::mutex> lock(mPendingControlMutex);
    mPendingControls.erase(internalId);
  }
  return result;
}

void FoxTraceParentService::CompleteControlRequest(
    uint64_t aRequestId, bool aHandled, bool aOk, std::string_view aErrorCode,
    std::string_view aErrorMessage, std::string_view aPayloadJson) {
  std::shared_ptr<PendingControlWait> wait;
  {
    std::lock_guard<std::mutex> lock(mPendingControlMutex);
    auto it = mPendingControls.find(aRequestId);
    if (it == mPendingControls.end()) {
      return;
    }
    wait = it->second;
  }
  std::lock_guard<std::mutex> wlock(wait->mutex);
  if (wait->remainingActors > 0) {
    --wait->remainingActors;
  }
  if (aHandled && !wait->resolved) {
    wait->resolved = true;
    if (aOk) {
      wait->reply = ControlReplyData::Ok(
          aPayloadJson.empty() ? std::string("{}") : std::string(aPayloadJson));
    } else {
      wait->reply = ControlReplyData::Err(std::string(aErrorCode),
                                          std::string(aErrorMessage));
    }
    wait->cv.notify_all();
  } else if (wait->remainingActors == 0) {
    wait->cv.notify_all();
  }
}

uint32_t FoxTraceParentService::ResolveTabId(
    uint64_t aFrameId, uint64_t aTopBrowsingContextId) noexcept {
  if (aTopBrowsingContextId == 0) {
    return ResolveTabIdByFrame(aFrameId);
  }
  std::lock_guard<std::mutex> lock(mTabMutex);
  uint32_t tabId = 0;
  auto it = mTopBcToTabId.find(aTopBrowsingContextId);
  if (it != mTopBcToTabId.end()) {
    tabId = it->second;
  } else {
    auto tomb = mClosedTabTombstones.find(aTopBrowsingContextId);
    if (tomb != mClosedTabTombstones.end()) {
      tabId = tomb->second;
    } else {
      tabId = mNextTabId++;
      if (mNextTabId == 0) {
        mNextTabId = 1u;
      }
      mTopBcToTabId.emplace(aTopBrowsingContextId, tabId);
      mTabIdToTopBc[tabId] = aTopBrowsingContextId;
    }
  }
  if (aFrameId != 0) {
    if (mFrameToTabId.size() > 65536u) {
      mFrameToTabId.clear();
    }
    mFrameToTabId[aFrameId] = tabId;
  }
  return tabId;
}

uint32_t FoxTraceParentService::ResolveTabIdByFrame(
    uint64_t aFrameId) noexcept {
  if (aFrameId == 0) {
    return 0;
  }
  std::lock_guard<std::mutex> lock(mTabMutex);
  auto it = mFrameToTabId.find(aFrameId);
  if (it != mFrameToTabId.end()) {
    return it->second;
  }
  auto topIt = mTopBcToTabId.find(aFrameId);
  if (topIt != mTopBcToTabId.end()) {
    return topIt->second;
  }
  auto tomb = mClosedTabTombstones.find(aFrameId);
  if (tomb != mClosedTabTombstones.end()) {
    return tomb->second;
  }
  return 0;
}

uint64_t FoxTraceParentService::ResolveBrowsingContextIdForTab(
    uint32_t aTabId) noexcept {
  if (aTabId == 0) {
    return 0;
  }
  std::lock_guard<std::mutex> lock(mTabMutex);
  auto it = mTabIdToTopBc.find(aTabId);
  if (it != mTabIdToTopBc.end()) {
    return it->second;
  }
  return 0;
}

void FoxTraceParentService::RecordTabClosed(
    uint64_t aTopBrowsingContextId) noexcept {
  if (aTopBrowsingContextId == 0) {
    return;
  }
  std::lock_guard<std::mutex> lock(mTabMutex);
  auto it = mTopBcToTabId.find(aTopBrowsingContextId);
  if (it == mTopBcToTabId.end()) {
    return;
  }
  const uint32_t tabId = it->second;
  mTopBcToTabId.erase(it);
  mTabIdToTopBc.erase(tabId);

  if (mClosedTabTombstones.find(aTopBrowsingContextId) ==
      mClosedTabTombstones.end()) {
    if (mTombstoneOrder.size() >= kMaxTombstones) {
      const uint64_t oldest = mTombstoneOrder.front();
      mTombstoneOrder.pop_front();
      mClosedTabTombstones.erase(oldest);
    }
    mTombstoneOrder.push_back(aTopBrowsingContextId);
  }
  mClosedTabTombstones[aTopBrowsingContextId] = tabId;
}

bool FoxTraceParentService::ForwardValidatedEvent(
    const EventRecord& aRecord) noexcept {
  return mPipeClient.EnqueueEvent(aRecord);
}

bool FoxTraceParentService::ForwardArtifact(
    PendingArtifact&& aArtifact) noexcept {
  return mPipeClient.EnqueueArtifact(std::move(aArtifact));
}

bool FoxTraceParentService::ForwardRecordingChunk(
    PendingRecordingChunk&& aChunk) noexcept {
  return mPipeClient.EnqueueRecordingChunk(std::move(aChunk));
}

bool FoxTraceParentService::EmitParentEvent(EventRecord& aRecord) noexcept {
  const EventCategory cat = static_cast<EventCategory>(aRecord.header.category);
  const EventType evType = static_cast<EventType>(aRecord.header.event_type);
  const bool isControl = (evType == EventType::CaptureStreamEnd ||
                          evType == EventType::Gap ||
                          evType == EventType::BrokerRefusal);

  const SessionPolicy policy = LoadPolicyAcquire();
  if (!isControl) {
    if (policy.session_id == 0 ||
        (policy.active_category_mask & CategoryBit(cat)) == 0) {
      return false;
    }
  } else if (policy.session_id == 0) {
    return false;
  }

  const uint64_t nowNs = MonotonicTimeNs();
  if (!isControl && !CheckNotExpired(nowNs)) {
    return false;
  }

  aRecord.header.protocol_version = kProtocolVersion;
  aRecord.header.header_size = static_cast<uint16_t>(kEventHeaderSize);
  aRecord.header.session_id = policy.session_id;
  aRecord.header.process_id = CurrentProcessId();
  aRecord.header.thread_id = CurrentThreadId();
  aRecord.header.monotonic_time_ns = nowNs;

  if (!mPipeClient.EnqueueSequencedEvent(aRecord, kParentMainStreamId)) {
    mParentDropped.fetch_add(1, std::memory_order_relaxed);
    return false;
  }
  return true;
}

void FoxTraceParentService::EmitNetworkEvent(
    EventType aType, uint64_t aRequestId, uint32_t aTabId, uint64_t aFrameId,
    int32_t aStatusCode, int32_t aErrorCode, int64_t aEncodedLen,
    int64_t aDecodedLen, uint16_t aResourceType, uint16_t aFlags,
    std::string_view aPayloadUtf8, uint64_t aArtifactId) noexcept {
  if (!IsCategoryActive(EventCategory::Network)) {
    return;
  }
  EventRecord rec{};
  rec.header.category = static_cast<uint16_t>(EventCategory::Network);
  rec.header.event_type = static_cast<uint16_t>(aType);
  rec.header.request_id = aRequestId;
  rec.header.tab_id = aTabId != 0 ? aTabId : ResolveTabIdByFrame(aFrameId);
  rec.header.frame_id = aFrameId;
  rec.header.status_code = aStatusCode;
  rec.header.error_code = aErrorCode;
  rec.header.encoded_data_length = aEncodedLen;
  rec.header.decoded_body_length = aDecodedLen;
  rec.header.resource_type = aResourceType;
  rec.header.flags = aFlags;
  rec.header.artifact_id = aArtifactId;
  if (!aPayloadUtf8.empty()) {
    SetInlineUtf8(rec, aPayloadUtf8);
  }
  EmitParentEvent(rec);
}

uint64_t FoxTraceParentService::SubmitParentArtifact(
    ArtifactKind aKind, uint64_t aCreatorEventId, uint64_t aRequestId,
    std::string_view aMetaJson, std::vector<uint8_t>&& aBody,
    uint16_t aFlags) noexcept {
  if (!IsAnyCategoryActive()) {
    return 0;
  }
  if (IsMetadataOnly() && (aKind == ArtifactKind::HttpRequestBody ||
                           aKind == ArtifactKind::HttpResponseBody ||
                           aKind == ArtifactKind::CanvasDataUrl ||
                           aKind == ArtifactKind::WebSocketPayload)) {
    return 0;
  }
  const uint64_t artifactId = AllocateParentArtifactId();
  PendingArtifact item{};
  item.kind = aKind;
  item.flags = aFlags;
  item.artifactId = artifactId;
  item.creatorEventId = aCreatorEventId;
  item.requestId = aRequestId;
  item.metaJson.assign(aMetaJson.data(), aMetaJson.size());
  item.body = std::move(aBody);
  if (!mPipeClient.EnqueueArtifact(std::move(item))) {
    return 0;
  }
  return artifactId;
}

SessionPolicy FoxTraceParentService::CurrentPolicy() const noexcept {
  std::lock_guard<std::mutex> lock(mPolicyMutex);
  return mPolicy;
}

std::vector<uint32_t> FoxTraceParentService::CurrentArmedSites() const {
  std::lock_guard<std::mutex> lock(mPolicyMutex);
  return mArmedSites;
}

std::vector<ArmedSiteEntry> FoxTraceParentService::CurrentArmedSiteSpecs()
    const {
  std::lock_guard<std::mutex> lock(mPolicyMutex);
  return mArmedSiteSpecs;
}

std::vector<StoredDocumentStartSpec>
FoxTraceParentService::CurrentDocumentStartSpecs() const {
  std::lock_guard<std::mutex> lock(mPolicyMutex);
  return mDocumentStartSpecs;
}

RecordingMode FoxTraceParentService::CurrentRecordingMode() const noexcept {
  std::lock_guard<std::mutex> lock(mPolicyMutex);
  return mRecordingMode;
}

// ============================================================================
// FoxTraceParent (per-ContentParent IPDL Actor)
// ============================================================================

FoxTraceParent::FoxTraceParent(uint32_t aChildPid) : mChildPid(aChildPid) {}

FoxTraceParent::~FoxTraceParent() {
  FoxTraceParentService::Get().UnregisterActor(this);
}

void FoxTraceParent::InitForContentProcess() {
  mActorAlive.store(true, std::memory_order_release);
  auto& svc = FoxTraceParentService::Get();
  svc.InitializeFromEnvironment();
  svc.RegisterActor(this);

  const SessionPolicy policy = svc.CurrentPolicy();
  if (policy.session_id != 0 && policy.active_category_mask != 0) {
    SendPolicyUpdate(policy, /*aResetFirstHit=*/true);
  }
  const RecordingMode recMode = svc.CurrentRecordingMode();
  if (recMode != RecordingMode::Off) {
    SendRecordingModeUpdate(recMode);
  }
  const std::vector<ArmedSiteEntry> specs = svc.CurrentArmedSiteSpecs();
  if (!specs.empty()) {
    SendArmedSitesSpecUpdate(specs, /*aReplace=*/true);
  } else {
    const std::vector<uint32_t> armed = svc.CurrentArmedSites();
    if (!armed.empty()) {
      SendArmedSitesUpdate(armed);
    }
  }
  const std::vector<StoredDocumentStartSpec> docStarts =
      svc.CurrentDocumentStartSpecs();
  for (const auto& ds : docStarts) {
    SendArmDocumentStartUpdate(ds);
  }
}

void FoxTraceParent::SendPolicyUpdate(const SessionPolicy& aPolicy,
                                      bool aResetFirstHit) {
  if (!mActorAlive.load(std::memory_order_acquire)) {
    return;
  }
  FoxTracePolicyUpdate upd{};
  upd.sessionId() = aPolicy.session_id;
  upd.activeCategoryMask() = aPolicy.active_category_mask;
  upd.expiryNs() = aPolicy.expiry_ns;
  upd.flags() = aPolicy.flags;
  upd.resetFirstHit() = aResetFirstHit;

  if (NS_IsMainThread()) {
    (void)SendUpdateSessionPolicy(upd);
  } else {
    RefPtr<FoxTraceParent> self = this;
    NS_DispatchToMainThread(NS_NewRunnableFunction(
        "FoxTraceParent::SendPolicyUpdate", [self, upd]() {
          if (self->mActorAlive.load(std::memory_order_acquire)) {
            (void)self->SendUpdateSessionPolicy(upd);
          }
        }));
  }
}

void FoxTraceParent::SendArmedSitesUpdate(
    const std::vector<uint32_t>& aSiteIds) {
  if (!mActorAlive.load(std::memory_order_acquire)) {
    return;
  }
  nsTArray<uint32_t> arr;
  arr.AppendElements(aSiteIds.data(), aSiteIds.size());
  if (NS_IsMainThread()) {
    (void)SendUpdateArmedSites(arr);
  } else {
    RefPtr<FoxTraceParent> self = this;
    NS_DispatchToMainThread(NS_NewRunnableFunction(
        "FoxTraceParent::SendArmedSitesUpdate",
        [self, arr = std::move(arr)]() {
          if (self->mActorAlive.load(std::memory_order_acquire)) {
            (void)self->SendUpdateArmedSites(arr);
          }
        }));
  }
}

void FoxTraceParent::SendArmedSitesSpecUpdate(
    const std::vector<ArmedSiteEntry>& aSpecs, bool aReplace) {
  if (!mActorAlive.load(std::memory_order_acquire)) {
    return;
  }
  nsTArray<FoxTraceArmedSite> arr;
  arr.SetCapacity(aSpecs.size());
  for (const auto& s : aSpecs) {
    FoxTraceArmedSite wire{};
    wire.siteId() = s.site_id;
    wire.kind() = static_cast<uint8_t>(s.kind);
    wire.scriptSha256().Assign(s.script_sha256,
                               strnlen(s.script_sha256, 64u));
    wire.bytecodeOffset() = s.bytecode_offset;
    wire.sampleBudget() = s.sample_budget;
    const uint8_t nSlots = s.watch_frame_slot_count <= kMaxWatchFrameSlots
                               ? s.watch_frame_slot_count
                               : static_cast<uint8_t>(kMaxWatchFrameSlots);
    if (nSlots > 0) {
      wire.watchFrameSlots().AppendElements(s.watch_frame_slots, nSlots);
    }
    wire.captureStackTop() = s.capture_stack_top <= kMaxCaptureStackTop
                                 ? s.capture_stack_top
                                 : kMaxCaptureStackTop;
    arr.AppendElement(std::move(wire));
  }
  if (NS_IsMainThread()) {
    (void)SendUpdateArmedSitesSpec(arr, aReplace);
  } else {
    RefPtr<FoxTraceParent> self = this;
    NS_DispatchToMainThread(NS_NewRunnableFunction(
        "FoxTraceParent::SendArmedSitesSpecUpdate",
        [self, arr = std::move(arr), aReplace]() {
          if (self->mActorAlive.load(std::memory_order_acquire)) {
            (void)self->SendUpdateArmedSitesSpec(arr, aReplace);
          }
        }));
  }
}

void FoxTraceParent::SendRecordingModeUpdate(RecordingMode aMode) {
  if (!mActorAlive.load(std::memory_order_acquire)) {
    return;
  }
  const uint16_t rawMode = static_cast<uint16_t>(aMode);
  if (NS_IsMainThread()) {
    (void)SendUpdateRecordingMode(rawMode);
  } else {
    RefPtr<FoxTraceParent> self = this;
    NS_DispatchToMainThread(NS_NewRunnableFunction(
        "FoxTraceParent::SendRecordingModeUpdate", [self, rawMode]() {
          if (self->mActorAlive.load(std::memory_order_acquire)) {
            (void)self->SendUpdateRecordingMode(rawMode);
          }
        }));
  }
}

void FoxTraceParent::SendArmDocumentStartUpdate(
    const StoredDocumentStartSpec& aSpec) {
  if (!mActorAlive.load(std::memory_order_acquire)) {
    return;
  }
  nsCString origin(aSpec.origin.data(), aSpec.origin.size());
  nsCString scriptId(aSpec.scriptId.data(), aSpec.scriptId.size());
  nsCString source(aSpec.source.data(), aSpec.source.size());
  const bool enabled = aSpec.enabled;
  if (NS_IsMainThread()) {
    (void)SendArmDocumentStart(origin, scriptId, source, enabled);
  } else {
    RefPtr<FoxTraceParent> self = this;
    NS_DispatchToMainThread(NS_NewRunnableFunction(
        "FoxTraceParent::SendArmDocumentStartUpdate",
        [self, origin = std::move(origin), scriptId = std::move(scriptId),
         source = std::move(source), enabled]() {
          if (self->mActorAlive.load(std::memory_order_acquire)) {
            (void)self->SendArmDocumentStart(origin, scriptId, source, enabled);
          }
        }));
  }
}

void FoxTraceParent::SendEvalConsoleRequest(uint64_t aInternalId,
                                            uint64_t aBcId, uint64_t aFrameId,
                                            const std::string& aExpression,
                                            bool aEphemeral,
                                            uint32_t aTimeoutMs) {
  nsCString expr(aExpression.data(), aExpression.size());
  RefPtr<FoxTraceParent> self = this;
  auto dispatch = [self, aInternalId, aBcId, aFrameId, expr = std::move(expr),
                   aEphemeral, aTimeoutMs]() {
    if (!self->mActorAlive.load(std::memory_order_acquire) ||
        !self->SendEvalConsole(aInternalId, aBcId, aFrameId, expr, aEphemeral,
                               aTimeoutMs)) {
      FoxTraceParentService::Get().CompleteControlRequest(
          aInternalId, false, false, "not_found", "actor_dead", "");
    }
  };
  if (NS_IsMainThread()) {
    dispatch();
  } else {
    NS_DispatchToMainThread(NS_NewRunnableFunction(
        "FoxTraceParent::SendEvalConsoleRequest", std::move(dispatch)));
  }
}

void FoxTraceParent::SendReadWasmMemoryRequest(
    uint64_t aInternalId, uint64_t aBcId, uint64_t aFrameId,
    const std::string& aModuleSha256, uint64_t aInstanceId,
    uint32_t aMemoryIndex, uint64_t aOffset, uint32_t aLength) {
  nsCString modSha(aModuleSha256.data(), aModuleSha256.size());
  RefPtr<FoxTraceParent> self = this;
  auto dispatch = [self, aInternalId, aBcId, aFrameId,
                   modSha = std::move(modSha), aInstanceId, aMemoryIndex,
                   aOffset, aLength]() {
    if (!self->mActorAlive.load(std::memory_order_acquire) ||
        !self->SendReadWasmMemory(aInternalId, aBcId, aFrameId, modSha,
                                  aInstanceId, aMemoryIndex, aOffset,
                                  aLength)) {
      FoxTraceParentService::Get().CompleteControlRequest(
          aInternalId, false, false, "not_found", "actor_dead", "");
    }
  };
  if (NS_IsMainThread()) {
    dispatch();
  } else {
    NS_DispatchToMainThread(NS_NewRunnableFunction(
        "FoxTraceParent::SendReadWasmMemoryRequest", std::move(dispatch)));
  }
}

void FoxTraceParent::SendDebuggerCommandRequest(
    uint64_t aInternalId, uint64_t aBcId, const ControlRequestData& aReq) {
  nsCString act(aReq.debuggerAction.data(), aReq.debuggerAction.size());
  nsCString sha(aReq.scriptSha256.data(), aReq.scriptSha256.size());
  nsCString cond(aReq.condition.data(), aReq.condition.size());
  const uint32_t line = aReq.line;
  const uint32_t col = aReq.column;
  const uint64_t bpId = aReq.breakpointId;
  const uint32_t maxFrames = aReq.maxFrames;
  RefPtr<FoxTraceParent> self = this;
  auto dispatch = [self, aInternalId, aBcId, act = std::move(act),
                   sha = std::move(sha), line, col, cond = std::move(cond),
                   bpId, maxFrames]() {
    if (!self->mActorAlive.load(std::memory_order_acquire) ||
        !self->SendDebuggerCommand(aInternalId, aBcId, act, sha, line, col,
                                   cond, bpId, maxFrames)) {
      FoxTraceParentService::Get().CompleteControlRequest(
          aInternalId, false, false, "not_found", "actor_dead", "");
    }
  };
  if (NS_IsMainThread()) {
    dispatch();
  } else {
    NS_DispatchToMainThread(NS_NewRunnableFunction(
        "FoxTraceParent::SendDebuggerCommandRequest", std::move(dispatch)));
  }
}

void FoxTraceParent::RequestStopAndFlush() {
  if (!mActorAlive.load(std::memory_order_acquire)) {
    return;
  }
  if (NS_IsMainThread()) {
    (void)SendStopAndFlush();
  } else {
    RefPtr<FoxTraceParent> self = this;
    NS_DispatchToMainThread(NS_NewRunnableFunction(
        "FoxTraceParent::RequestStopAndFlush", [self]() {
          if (self->mActorAlive.load(std::memory_order_acquire)) {
            (void)self->SendStopAndFlush();
          }
        }));
  }
}

bool FoxTraceParent::AllStreamsEnded() const {
  std::lock_guard<std::mutex> lock(mRingsMutex);
  for (const auto& kv : mRings) {
    if (!kv.second.streamEndEmitted) {
      return false;
    }
  }
  return true;
}

void FoxTraceParent::DrainAllRingsNow(bool aEmitStreamEndIfMissing) {
  std::lock_guard<std::mutex> lock(mRingsMutex);
  const SessionPolicy snap = FoxTraceParentService::Get().CurrentPolicy();
  for (auto& kv : mRings) {
    AttachedRing& ring = kv.second;
    DrainRing(ring, /*aForceShutdown=*/false);
    if (aEmitStreamEndIfMissing && !ring.streamEndEmitted &&
        ring.consumer.IsAttached() && snap.session_id != 0) {
      ring.consumer.Raw()->MarkClosed();
      DrainRing(ring, /*aForceShutdown=*/false);
      ring.streamEndEmitted = true;
      uint64_t firstSeq = 0;
      uint64_t lastSeq = 0;
      uint64_t dropped = 0;
      ring.consumer.Raw()->SnapshotLedger(firstSeq, lastSeq, dropped);
      const uint64_t effectiveLast = ring.lastEmittedSeq;
      const uint64_t effectiveFirst = effectiveLast > 0 ? 1u : 0u;
      const uint64_t unDrainedDelta =
          lastSeq > effectiveLast ? (lastSeq - effectiveLast) : 0u;
      if (effectiveLast > 0 || dropped > 0 || unDrainedDelta > 0) {
        EmitSyntheticStreamEnd(ring.processId, ring.streamId, snap.session_id,
                               effectiveFirst, effectiveLast,
                               dropped + unDrainedDelta, 0);
      }
    }
  }
}

mozilla::ipc::IPCResult FoxTraceParent::RecvAttachRingBuffer(
    uint32_t aStreamId, mozilla::ipc::MutableSharedMemoryHandle&& aHandle,
    uint64_t aByteLength) {
  if (aByteLength != sizeof(SharedRingBuffer) || !aHandle) {
    return IPC_OK();
  }

  auto mapping = aHandle.Map();
  if (!mapping || mapping.Size() < sizeof(SharedRingBuffer)) {
    return IPC_OK();
  }

  SharedRingBuffer* ring = SharedRingBuffer::AttachConsumerView(
      mapping.Address(), mapping.Size());
  if (!ring) {
    return IPC_OK();
  }

  const uint32_t pid =
      mChildPid != 0 ? mChildPid
                     : ring->header.process_id.load(std::memory_order_relaxed);

  std::lock_guard<std::mutex> lock(mRingsMutex);
  if (mRings.find(aStreamId) != mRings.end() ||
      mRings.size() >= kMaxStreamsPerChild) {
    return IPC_OK();
  }

  AttachedRing entry{};
  entry.streamId = aStreamId;
  entry.processId = pid;
  entry.mapping = std::move(mapping);
  entry.consumer = RingConsumer(ring);
  entry.streamEndEmitted = false;
  mRings[aStreamId] = std::move(entry);
  return IPC_OK();
}

mozilla::ipc::IPCResult FoxTraceParent::RecvWakeDrain(uint32_t aStreamId) {
  std::lock_guard<std::mutex> lock(mRingsMutex);
  auto it = mRings.find(aStreamId);
  if (it != mRings.end()) {
    DrainRing(it->second, /*aForceShutdown=*/false);
  }
  return IPC_OK();
}

void FoxTraceParent::DrainRing(AttachedRing& aRing, bool aForceShutdown) {
  if (!aRing.consumer.IsAttached()) {
    return;
  }
  const uint32_t expectedPid = aRing.processId;
  const uint32_t expectedStream = aRing.streamId;

  if (!aForceShutdown) {
    aRing.consumer.Drain(kRingSlotCount,
                         [this, &aRing, expectedPid, expectedStream](
                             const EventRecord& aRec) {
                           if (HandleDrainedRecord(aRec, expectedPid,
                                                   expectedStream) &&
                               aRec.header.sequence_number >
                                   aRing.lastEmittedSeq) {
                             aRing.lastEmittedSeq = aRec.header.sequence_number;
                           }
                         });
  } else {
    uint64_t stuckSlots = 0;
    aRing.consumer.ForceDrainOnShutdown(
        [this, &aRing, expectedPid, expectedStream](const EventRecord& aRec) {
          if (HandleDrainedRecord(aRec, expectedPid, expectedStream) &&
              aRec.header.sequence_number > aRing.lastEmittedSeq) {
            aRing.lastEmittedSeq = aRec.header.sequence_number;
          }
        },
        stuckSlots);

    if (!aRing.streamEndEmitted) {
      aRing.streamEndEmitted = true;
      uint64_t firstSeq = 0;
      uint64_t lastSeq = 0;
      uint64_t dropped = 0;
      aRing.consumer.Raw()->SnapshotLedger(firstSeq, lastSeq, dropped);
      const uint64_t effectiveLast = aRing.lastEmittedSeq;
      const uint64_t effectiveFirst = effectiveLast > 0 ? 1u : 0u;
      const uint64_t unDrainedDelta =
          lastSeq > effectiveLast ? (lastSeq - effectiveLast) : 0u;
      const uint64_t extraLost =
          unDrainedDelta > stuckSlots ? unDrainedDelta : stuckSlots;
      const SessionPolicy snap = FoxTraceParentService::Get().CurrentPolicy();
      if (snap.session_id != 0 &&
          (effectiveLast > 0 || dropped > 0 || extraLost > 0)) {
        EmitSyntheticStreamEnd(expectedPid, expectedStream, snap.session_id,
                               effectiveFirst, effectiveLast,
                               dropped + extraLost, 0);
      }
    }
  }
}

bool FoxTraceParent::HandleDrainedRecord(const EventRecord& aRecord,
                                         uint32_t aExpectedPid,
                                         uint32_t aExpectedStreamId) {
  auto& svc = FoxTraceParentService::Get();
  const SessionPolicy snap = svc.CurrentPolicy();
  if (!ValidateDrainedRecord(aRecord, snap.session_id)) {
    return false;
  }

  EventRecord normalized = aRecord;
  if (aExpectedPid != 0) {
    normalized.header.process_id = aExpectedPid;
  }
  normalized.header.stream_id = aExpectedStreamId;

  if (normalized.header.tab_id == 0 && normalized.header.frame_id != 0) {
    normalized.header.tab_id =
        svc.ResolveTabIdByFrame(normalized.header.frame_id);
  }
  return svc.ForwardValidatedEvent(normalized);
}

void FoxTraceParent::ErasePartialArtifactLocked(uint64_t aArtifactId) {
  auto it = mPartialArtifacts.find(aArtifactId);
  if (it == mPartialArtifacts.end()) {
    return;
  }
  const size_t accounted =
      it->second.item.metaJson.size() + it->second.item.body.size();
  mPartialArtifactBytes =
      mPartialArtifactBytes >= accounted ? (mPartialArtifactBytes - accounted)
                                         : 0;
  mPartialArtifacts.erase(it);
}

mozilla::ipc::IPCResult FoxTraceParent::RecvSubmitArtifactChunk(
    const FoxTraceArtifactChunk& aChunk) {
  if (aChunk.declaredLen() > kMaxArtifactBytes ||
      aChunk.declaredLen() > kMaxChildReassemblyBytes ||
      aChunk.metaJson().Length() > kMaxArtifactMetaBytes ||
      aChunk.data().Length() > kMaxChildReassemblyBytes) {
    return IPC_OK();
  }

  PendingArtifact completed{};
  bool readyToForward = false;

  {
    std::lock_guard<std::mutex> lock(mArtifactsMutex);
    auto it = mPartialArtifacts.find(aChunk.artifactId());
    if (aChunk.chunkOffset() == 0) {
      if (it != mPartialArtifacts.end()) {
        ErasePartialArtifactLocked(aChunk.artifactId());
      }
      if (mPartialArtifacts.size() >= kMaxPartialArtifactsPerChild) {
        return IPC_OK();
      }
      const size_t metaLen = aChunk.metaJson().Length();
      const size_t dataLen = aChunk.data().Length();
      if (dataLen > kMaxChildReassemblyBytes - metaLen) {
        return IPC_OK();
      }
      const size_t newBytes = metaLen + dataLen;
      if (newBytes > kMaxChildReassemblyBytes - mPartialArtifactBytes) {
        return IPC_OK();
      }

      PartialArtifact part{};
      part.declaredLen = aChunk.declaredLen();
      part.item.kind = static_cast<ArtifactKind>(aChunk.kind());
      part.item.flags = aChunk.flags();
      part.item.artifactId = aChunk.artifactId();
      part.item.creatorEventId = aChunk.creatorEventId();
      part.item.requestId = aChunk.requestId();
      part.item.metaJson.assign(aChunk.metaJson().BeginReading(),
                                aChunk.metaJson().Length());
      part.item.body.reserve(static_cast<size_t>(
          aChunk.declaredLen() < 1024u * 1024u ? aChunk.declaredLen()
                                               : 1024u * 1024u));
      if (!aChunk.data().IsEmpty()) {
        part.item.body.insert(part.item.body.end(), aChunk.data().Elements(),
                              aChunk.data().Elements() +
                                  aChunk.data().Length());
      }
      part.receivedBytes = static_cast<uint64_t>(part.item.body.size());
      mPartialArtifactBytes += newBytes;

      if (aChunk.isFinal()) {
        if (part.receivedBytes == part.declaredLen) {
          completed = std::move(part.item);
          readyToForward = true;
        }
        mPartialArtifactBytes = mPartialArtifactBytes >= newBytes
                                    ? (mPartialArtifactBytes - newBytes)
                                    : 0;
      } else {
        mPartialArtifacts.emplace(aChunk.artifactId(), std::move(part));
      }
    } else {
      if (it == mPartialArtifacts.end()) {
        return IPC_OK();
      }
      PartialArtifact& part = it->second;
      if (aChunk.chunkOffset() != part.receivedBytes ||
          aChunk.declaredLen() != part.declaredLen) {
        ErasePartialArtifactLocked(aChunk.artifactId());
        return IPC_OK();
      }
      const size_t chunkBytes = aChunk.data().Length();
      if (chunkBytes > part.declaredLen - part.receivedBytes ||
          chunkBytes > kMaxChildReassemblyBytes - mPartialArtifactBytes) {
        ErasePartialArtifactLocked(aChunk.artifactId());
        return IPC_OK();
      }
      if (chunkBytes > 0) {
        part.item.body.insert(part.item.body.end(), aChunk.data().Elements(),
                              aChunk.data().Elements() + chunkBytes);
        part.receivedBytes += static_cast<uint64_t>(chunkBytes);
        mPartialArtifactBytes += chunkBytes;
      }
      if (aChunk.isFinal()) {
        if (part.receivedBytes == part.declaredLen) {
          completed = std::move(part.item);
          readyToForward = true;
        }
        ErasePartialArtifactLocked(aChunk.artifactId());
      }
    }
  }

  if (readyToForward) {
    FoxTraceParentService::Get().ForwardArtifact(std::move(completed));
  }
  return IPC_OK();
}

mozilla::ipc::IPCResult FoxTraceParent::RecvSubmitRecordingChunk(
    uint16_t aKind, uint32_t aSiteId, uint64_t aInvocationId,
    uint64_t aMonotonicTimeNs, nsTArray<uint8_t>&& aPayload) {
  if (aKind < 1u ||
      aKind > static_cast<uint16_t>(
                  RecordingChunkKind::CallSiteMonomorphicValue) ||
      aPayload.Length() > kMaxRecordingChunkBytes) {
    return IPC_OK();
  }
  PendingRecordingChunk chunk{};
  chunk.kind = static_cast<RecordingChunkKind>(aKind);
  chunk.siteId = aSiteId;
  chunk.invocationId = aInvocationId;
  chunk.monotonicTimeNs = aMonotonicTimeNs;
  if (!aPayload.IsEmpty()) {
    chunk.payload.assign(aPayload.Elements(),
                         aPayload.Elements() + aPayload.Length());
  }
  (void)FoxTraceParentService::Get().ForwardRecordingChunk(std::move(chunk));
  return IPC_OK();
}

mozilla::ipc::IPCResult FoxTraceParent::RecvControlCommandResult(
    uint64_t aRequestId, bool aHandled, bool aOk, const nsCString& aErrorCode,
    const nsCString& aErrorMessage, const nsCString& aPayloadJson) {
  FoxTraceParentService::Get().CompleteControlRequest(
      aRequestId, aHandled, aOk,
      std::string_view(aErrorCode.BeginReading(), aErrorCode.Length()),
      std::string_view(aErrorMessage.BeginReading(), aErrorMessage.Length()),
      std::string_view(aPayloadJson.BeginReading(), aPayloadJson.Length()));
  return IPC_OK();
}

mozilla::ipc::IPCResult FoxTraceParent::RecvStreamEnded(
    const FoxTraceStreamLedger& aLedger) {
  const SessionPolicy snap = FoxTraceParentService::Get().CurrentPolicy();
  const uint64_t sessionId =
      snap.session_id != 0 ? snap.session_id : aLedger.sessionId();
  uint32_t authPid = mChildPid != 0 ? mChildPid : aLedger.processId();
  bool foundRing = false;
  {
    std::lock_guard<std::mutex> lock(mRingsMutex);
    auto it = mRings.find(aLedger.streamId());
    if (it != mRings.end()) {
      foundRing = true;
      DrainRing(it->second, /*aForceShutdown=*/false);
      if (it->second.streamEndEmitted) {
        return IPC_OK();
      }
      if (it->second.processId != 0) {
        authPid = it->second.processId;
      }
      const uint64_t effectiveLast = it->second.lastEmittedSeq;
      const uint64_t extraDrop = aLedger.lastSeq() > effectiveLast
                                     ? (aLedger.lastSeq() - effectiveLast)
                                     : 0u;
      const uint64_t effectiveFirst = effectiveLast > 0 ? 1u : 0u;
      if (sessionId != 0 &&
          (effectiveLast > 0 || aLedger.droppedCount() > 0 || extraDrop > 0)) {
        EmitSyntheticStreamEnd(authPid, aLedger.streamId(), sessionId,
                               effectiveFirst, effectiveLast,
                               aLedger.droppedCount() + extraDrop,
                               aLedger.refusedCount());
      }
      // Publish streamEndEmitted ONLY after EmitSyntheticStreamEnd has enqueued
      // CaptureStreamEnd so FlushStreamsAndClosePipes cannot observe
      // AllStreamsEnded() and close mEventPipe ahead of the record.
      it->second.streamEndEmitted = true;
      return IPC_OK();
    }
  }

  if (!foundRing && sessionId != 0 &&
      (aLedger.lastSeq() > 0 || aLedger.droppedCount() > 0)) {
    const uint64_t effectiveFirst = aLedger.lastSeq() > 0 ? 1u : 0u;
    EmitSyntheticStreamEnd(authPid, aLedger.streamId(), sessionId,
                           effectiveFirst, aLedger.lastSeq(),
                           aLedger.droppedCount(), aLedger.refusedCount());
  }
  return IPC_OK();
}

void FoxTraceParent::EmitSyntheticStreamEnd(
    uint32_t aPid, uint32_t aStreamId, uint64_t aSessionId, uint64_t aFirstSeq,
    uint64_t aLastSeq, uint64_t aDropped, uint64_t aRefused) {
  EventRecord rec{};
  rec.header.category = static_cast<uint16_t>(EventCategory::Runtime);
  rec.header.event_type = static_cast<uint16_t>(EventType::CaptureStreamEnd);
  rec.header.session_id = aSessionId;
  rec.header.process_id = aPid;
  rec.header.thread_id = CurrentThreadId();
  rec.header.stream_id = aStreamId;
  rec.header.sequence_number = aLastSeq + 1u;
  rec.header.monotonic_time_ns = MonotonicTimeNs();
  FormatStreamEndPayload(rec, aFirstSeq, aLastSeq, aDropped, aRefused);
  FoxTraceParentService::Get().ForwardValidatedEvent(rec);
}

void FoxTraceParent::ActorDestroy(ActorDestroyReason aReason) {
  (void)aReason;
  mActorAlive.store(false, std::memory_order_release);

  {
    std::lock_guard<std::mutex> lock(mRingsMutex);
    for (auto& kv : mRings) {
      DrainRing(kv.second, /*aForceShutdown=*/true);
    }
    mRings.clear();
  }

  {
    std::lock_guard<std::mutex> lock(mArtifactsMutex);
    mPartialArtifacts.clear();
    mPartialArtifactBytes = 0;
  }

  FoxTraceParentService::Get().UnregisterActor(this);
}

}  // namespace mozilla::foxtrace
