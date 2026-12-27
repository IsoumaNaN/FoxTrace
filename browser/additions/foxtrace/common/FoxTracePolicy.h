/* -*- Mode: C++; tab-width: 2; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#ifndef FOXTRACE_COMMON_FOXTRACE_POLICY_H_
#define FOXTRACE_COMMON_FOXTRACE_POLICY_H_

// IMPORTANT: This header is included by hot WebIDL bindings and SpiderMonkey
// translation units. It MUST NEVER include <windows.h> or Gecko internal
// headers so Win32 macros never pollute Gecko/DOM compilation units and
// inactive probes stay a single relaxed atomic load (~1-2 ns).

#include <atomic>
#include <cstddef>
#include <cstdint>

#include "FoxTraceEvent.h"
#include "FoxTraceRecording.h"

struct JSContext;

#ifndef FOXTRACE_LIKELY
#  if defined(__clang__) || defined(__GNUC__)
#    define FOXTRACE_LIKELY(x) __builtin_expect(!!(x), 1)
#    define FOXTRACE_UNLIKELY(x) __builtin_expect(!!(x), 0)
#  else
#    define FOXTRACE_LIKELY(x) (x)
#    define FOXTRACE_UNLIKELY(x) (x)
#  endif
#endif

namespace mozilla::foxtrace {

inline constexpr uint32_t kMaxFirstHitSites = 2048u;
inline constexpr size_t kFirstHitWords = kMaxFirstHitSites / 64u;

inline constexpr uint32_t kMaxArmedSites = 2048u;
inline constexpr size_t kArmedSiteWords = kMaxArmedSites / 64u;
inline constexpr size_t kMaxWatchFrameSlots = 8u;
inline constexpr uint8_t kMaxCaptureStackTop = 4u;
inline constexpr uint32_t kMaxMonomorphicCallChunks = 8192u;

// Site ID partitioning across the 2048-bit first-hit bitmask:
//   0          : unassigned / dynamic
//   1..1499    : WebIDL Codegen sites (codegen/fingerprint_allowlist.json)
//   1500..1799 : manual Gecko C++ hooks (Canvas2D, WebGL, WebAudio, Cookies)
//   1800..2047 : SpiderMonkey Runtime hooks (Math, Intl, Date, Eval/Compile)
inline constexpr uint32_t kFirstManualGeckoSiteId = 1500u;
inline constexpr uint32_t kFirstSpiderMonkeySiteId = 1800u;

namespace PolicyFlags {
inline constexpr uint32_t kNone = 0u;
inline constexpr uint32_t kQuietMode = 1u << 0u;
inline constexpr uint32_t kMetadataOnly = 1u << 1u;
inline constexpr uint32_t kCaptureCanvasImages = 1u << 2u;
inline constexpr uint32_t kWasmDispatch = 1u << 3u;
inline constexpr uint32_t kJsDispatch = 1u << 4u;
inline constexpr uint32_t kPausingDebugger = 1u << 5u;
}  // namespace PolicyFlags

struct SessionPolicy {
  uint64_t session_id = 0;
  uint64_t active_category_mask = 0;
  uint64_t expiry_ns = 0;
  uint32_t flags = PolicyFlags::kNone;
};

// Global lock-free capture state (zero-initialized in .bss, C++17 inline).
// Cache-line aligned so the hot read-mostly category mask does not share a
// cache line with mutated per-site bitmasks.
alignas(64) inline std::atomic<uint64_t> gActiveCategoryMask{0};
inline std::atomic<uint64_t> gSessionId{0};
inline std::atomic<uint64_t> gExpiryNs{0};
inline std::atomic<uint32_t> gPolicyFlags{PolicyFlags::kNone};

// Lock-free 2048-site first-hit bitmask for anti-bot getter cost parity.
// Static storage duration guarantees zero-initialization before dynamic init.
alignas(64) inline std::atomic<uint64_t> gFirstHitSites[kFirstHitWords];

// Lock-free 2048-site armed bytecode/Wasm dispatch site bitmask (M3).
alignas(64) inline std::atomic<uint64_t> gArmedSites[kArmedSiteWords];

// Fast single-load M3/M4 opt-in gates (0 when inactive, ~1-2 ns load).
alignas(64) inline std::atomic<uint16_t> gRecordingMode{
    static_cast<uint16_t>(RecordingMode::Off)};
alignas(64) inline std::atomic<uint32_t> gArmedSiteCount{0};
alignas(64) inline std::atomic<bool> gHasArmedJsSites{false};
alignas(64) inline std::atomic<uint32_t> gMonomorphicCallChunkCount{0};
alignas(64) inline std::atomic<uint32_t> gDocumentStartCount{0};
alignas(64) inline std::atomic<uint32_t> gActiveBreakpointCount{0};
alignas(64) inline std::atomic<bool> gDebugSteppingActive{false};
alignas(64) inline std::atomic<uint64_t> gNextInvocationId{1};

// Per-thread 64-bit invocation lineage ID (header-only inline thread_local so
// js/src/ has zero out-of-line linker dependencies).
inline thread_local uint64_t tCurrentInvocationId = 0;

static_assert(std::atomic<uint64_t>::is_always_lock_free,
              "FoxTrace policy atomics must be lock-free");
static_assert(std::atomic<uint32_t>::is_always_lock_free,
              "FoxTrace policy flags atomic must be lock-free");

// Out-of-line OS clock / PID / TID helpers (implemented in FoxTracePolicy.cpp
// using QueryPerformanceCounter on Windows so <windows.h> stays isolated).
uint64_t MonotonicTimeNs() noexcept;
uint32_t CurrentProcessId() noexcept;
uint32_t CurrentThreadId() noexcept;

// Lightweight forward declaration for generated WebIDL bindings so bindings
// only need `#include "foxtrace/FoxTracePolicy.h"` (never IPDL headers).
void RecordWebIdlSite(JSContext* aCx, EventCategory aCategory, EventType aType,
                      uint32_t aSiteId, const char* aOpName) noexcept;

// Zero-dependency SpiderMonkey callback bridge: js/src/ only includes
// FoxTracePolicy.h and calls these inline wrappers without linking XPCOM/IPDL.
enum class ArmedSiteKind : uint8_t {
  JsDispatch = 0,
  WasmBrTable = 1,
  WasmCallIndirect = 2,
};

struct ArmedSiteEntry {
  uint32_t site_id = 0;
  ArmedSiteKind kind = ArmedSiteKind::JsDispatch;
  char script_sha256[65] = {};
  uint32_t bytecode_offset = 0;
  uint32_t sample_budget = 1024u;
  uint16_t watch_frame_slots[kMaxWatchFrameSlots] = {};
  uint8_t watch_frame_slot_count = 0;
  uint8_t capture_stack_top = 0;
};

struct ArmedJsSiteMatch {
  uint32_t site_id = 0;
  uint16_t watch_frame_slots[kMaxWatchFrameSlots] = {};
  uint8_t watch_frame_slot_count = 0;
  uint8_t capture_stack_top = 0;
};

enum class JsValueTag : uint8_t {
  Missing = 0,
  Undefined = 1,
  Null = 2,
  Boolean = 3,
  Int32 = 4,
  Double = 5,
  String = 6,
  Object = 7,
  BigInt = 8,
  Symbol = 9,
  Magic = 10,
};

struct JsObservedValue {
  JsValueTag tag = JsValueTag::Missing;
  uint8_t str_len = 0;
  uint16_t slot_index = 0;
  int32_t int_val = 0;
  double double_val = 0.0;
  char str_preview[32] = {};
};

struct JsDispatchSample {
  uint32_t site_id = 0;
  uint32_t bytecode_offset = 0;
  int32_t discriminant = 0;
  bool has_discriminant = false;
  uint8_t local_count = 0;
  uint8_t stack_count = 0;
  JsObservedValue locals[kMaxWatchFrameSlots] = {};
  JsObservedValue stack[kMaxCaptureStackTop] = {};
};

using JsRuntimeSiteHook = void (*)(EventCategory aCategory, EventType aType,
                                   uint32_t aSiteId,
                                   const char* aOpName) noexcept;
using JsScriptCompiledHook = void (*)(const char* aOriginKind, const char* aUrl,
                                      const uint8_t* aUtf8Bytes,
                                      size_t aLen) noexcept;
using WasmModuleCompiledHook = void (*)(const char* aUrl,
                                        const uint8_t* aWasmBytes,
                                        size_t aLen) noexcept;

// M3/M4 SpiderMonkey extension hooks (header-only atomic function pointers).
using WasmDispatchHook = void (*)(uint8_t aKind, const char* aModuleSha256,
                                  uint32_t aFuncIndex, uint32_t aBytecodeOffset,
                                  int64_t aArmSelector, uint32_t aTableIndex,
                                  uint32_t aSlotIndex,
                                  uint32_t aCalleeFuncIndex) noexcept;
using WasmTrapHook = void (*)(const char* aModuleSha256, uint32_t aFuncIndex,
                              uint32_t aBytecodeOffset,
                              const char* aTrapName) noexcept;
using JsDispatchHook = void (*)(uint32_t aSiteId, const char* aScriptSha256,
                                const char* aUrl, uint32_t aBytecodeOffset,
                                int32_t aDiscriminant) noexcept;
using JsInvocationHook = void (*)(uint8_t aKind, uint64_t aInvocationId,
                                  uint64_t aRequestId,
                                  const char* aLabel) noexcept;
using RecordingChunkHook = void (*)(uint16_t aChunkKind, uint32_t aSiteId,
                                    uint64_t aInvocationId,
                                    const uint8_t* aPayload,
                                    uint32_t aPayloadLen) noexcept;
using DebuggerCheckHook = void (*)(JSContext* aCx, const char* aScriptSha256,
                                   const char* aUrl, uint32_t aLine,
                                   uint32_t aColumn,
                                   bool aIsDebuggerStmt) noexcept;
using WasmMemoryReadFn = bool (*)(void* aInstance, uint32_t aMemoryIndex,
                                  uint64_t aOffset, uint32_t aLength,
                                  uint8_t* aOutBuf,
                                  uint64_t* aOutTotalBytes) noexcept;
using RegisterWasmInstanceHook = uint64_t (*)(void* aInstance,
                                              const char* aModuleSha256,
                                              uint64_t aRealmTag,
                                              WasmMemoryReadFn aReader) noexcept;
using UnregisterWasmInstanceHook = void (*)(void* aInstance) noexcept;
using RegisterHashByKeyHook = void (*)(uint64_t aKey,
                                       const char* aSha256) noexcept;
using LookupHashByKeyHook = bool (*)(uint64_t aKey, char aOutHex[65]) noexcept;
using MatchArmedSiteHook = bool (*)(ArmedSiteKind aKind,
                                    const char* aScriptSha256,
                                    uint32_t aBytecodeOffset,
                                    uint32_t* aOutSiteId) noexcept;
using ScriptHasActiveProbeHook = bool (*)(const char* aScriptSha256) noexcept;
using BindPromiseInvocationHook = void (*)(uint64_t aReactionKey,
                                           uint64_t aInvocationId) noexcept;
using ConsumePromiseInvocationHook = uint64_t (*)(uint64_t aReactionKey) noexcept;

// M7 WP4 SpiderMonkey extension hooks (header-only atomic function pointers).
using JsDispatchSampleHook = void (*)(const char* aScriptSha256,
                                      const char* aUrl,
                                      const JsDispatchSample* aSample) noexcept;
using SelfReflectionProbeHook = void (*)(
    uint8_t aProbeKind, const char* aTargetSha256, uint32_t aTargetStart,
    uint32_t aTargetEnd, const char* aCallerSha256, uint32_t aCallerOffset,
    bool aHasNewlines, const char* aTargetName,
    const char* aCallerUrl) noexcept;
using DynamicCodeEvaluatedHook = void (*)(
    const char* aChildSha256, const char* aParentSha256, uint32_t aParentOffset,
    bool aIsIndirectEval, const char* aIntroKind,
    const char* aParentUrl) noexcept;
using MonomorphicCallValueHook = void (*)(
    const char* aScriptSha256, const char* aUrl, uint32_t aBytecodeOffset,
    const char* aUtf8Value, uint32_t aValueLen) noexcept;
using MatchArmedJsSiteHook = bool (*)(const char* aScriptSha256,
                                      uint32_t aBytecodeOffset,
                                      ArmedJsSiteMatch* aOutMatch) noexcept;

inline std::atomic<JsRuntimeSiteHook> gJsRuntimeSiteHook{nullptr};
inline std::atomic<JsScriptCompiledHook> gJsScriptCompiledHook{nullptr};
inline std::atomic<WasmModuleCompiledHook> gWasmModuleCompiledHook{nullptr};
inline std::atomic<WasmDispatchHook> gWasmDispatchHook{nullptr};
inline std::atomic<WasmTrapHook> gWasmTrapHook{nullptr};
inline std::atomic<JsDispatchHook> gJsDispatchHook{nullptr};
inline std::atomic<JsInvocationHook> gJsInvocationHook{nullptr};
inline std::atomic<RecordingChunkHook> gRecordingChunkHook{nullptr};
inline std::atomic<DebuggerCheckHook> gDebuggerCheckHook{nullptr};
inline std::atomic<RegisterWasmInstanceHook> gRegisterWasmInstanceHook{nullptr};
inline std::atomic<UnregisterWasmInstanceHook> gUnregisterWasmInstanceHook{
    nullptr};
inline std::atomic<RegisterHashByKeyHook> gRegisterWasmHashHook{nullptr};
inline std::atomic<LookupHashByKeyHook> gLookupWasmHashHook{nullptr};
inline std::atomic<RegisterHashByKeyHook> gRegisterScriptHashHook{nullptr};
inline std::atomic<LookupHashByKeyHook> gLookupScriptHashHook{nullptr};
inline std::atomic<MatchArmedSiteHook> gMatchArmedSiteHook{nullptr};
inline std::atomic<ScriptHasActiveProbeHook> gScriptHasActiveProbeHook{nullptr};
inline std::atomic<BindPromiseInvocationHook> gBindPromiseInvocationHook{
    nullptr};
inline std::atomic<ConsumePromiseInvocationHook> gConsumePromiseInvocationHook{
    nullptr};
inline std::atomic<JsDispatchSampleHook> gJsDispatchSampleHook{nullptr};
inline std::atomic<SelfReflectionProbeHook> gSelfReflectionProbeHook{nullptr};
inline std::atomic<DynamicCodeEvaluatedHook> gDynamicCodeEvaluatedHook{nullptr};
inline std::atomic<MonomorphicCallValueHook> gMonomorphicCallValueHook{nullptr};
inline std::atomic<MatchArmedJsSiteHook> gMatchArmedJsSiteHook{nullptr};

inline void RegisterSpiderMonkeyHooks(
    JsRuntimeSiteHook aSiteHook, JsScriptCompiledHook aScriptHook,
    WasmModuleCompiledHook aWasmHook) noexcept {
  gJsRuntimeSiteHook.store(aSiteHook, std::memory_order_release);
  gJsScriptCompiledHook.store(aScriptHook, std::memory_order_release);
  gWasmModuleCompiledHook.store(aWasmHook, std::memory_order_release);
}

inline void RegisterSpiderMonkeyM3M4Hooks(
    WasmDispatchHook aWasmDispatch, WasmTrapHook aWasmTrap,
    JsDispatchHook aJsDispatch, JsInvocationHook aJsInvocation,
    RecordingChunkHook aRecChunk, DebuggerCheckHook aDbgCheck) noexcept {
  gWasmDispatchHook.store(aWasmDispatch, std::memory_order_release);
  gWasmTrapHook.store(aWasmTrap, std::memory_order_release);
  gJsDispatchHook.store(aJsDispatch, std::memory_order_release);
  gJsInvocationHook.store(aJsInvocation, std::memory_order_release);
  gRecordingChunkHook.store(aRecChunk, std::memory_order_release);
  gDebuggerCheckHook.store(aDbgCheck, std::memory_order_release);
}

inline void RegisterSpiderMonkeyRegistryHooks(
    RegisterWasmInstanceHook aRegInst, UnregisterWasmInstanceHook aUnregInst,
    RegisterHashByKeyHook aRegWasmHash, LookupHashByKeyHook aLookupWasmHash,
    RegisterHashByKeyHook aRegScriptHash, LookupHashByKeyHook aLookupScriptHash,
    MatchArmedSiteHook aMatchArmed, ScriptHasActiveProbeHook aScriptActive,
    BindPromiseInvocationHook aBindPromise,
    ConsumePromiseInvocationHook aConsumePromise) noexcept {
  gRegisterWasmInstanceHook.store(aRegInst, std::memory_order_release);
  gUnregisterWasmInstanceHook.store(aUnregInst, std::memory_order_release);
  gRegisterWasmHashHook.store(aRegWasmHash, std::memory_order_release);
  gLookupWasmHashHook.store(aLookupWasmHash, std::memory_order_release);
  gRegisterScriptHashHook.store(aRegScriptHash, std::memory_order_release);
  gLookupScriptHashHook.store(aLookupScriptHash, std::memory_order_release);
  gMatchArmedSiteHook.store(aMatchArmed, std::memory_order_release);
  gScriptHasActiveProbeHook.store(aScriptActive, std::memory_order_release);
  gBindPromiseInvocationHook.store(aBindPromise, std::memory_order_release);
  gConsumePromiseInvocationHook.store(aConsumePromise,
                                      std::memory_order_release);
}

inline void RegisterSpiderMonkeyWp4Hooks(
    JsDispatchSampleHook aJsSample, SelfReflectionProbeHook aSelfReflect,
    DynamicCodeEvaluatedHook aDynCode,
    MonomorphicCallValueHook aMonoCall) noexcept {
  gJsDispatchSampleHook.store(aJsSample, std::memory_order_release);
  gSelfReflectionProbeHook.store(aSelfReflect, std::memory_order_release);
  gDynamicCodeEvaluatedHook.store(aDynCode, std::memory_order_release);
  gMonomorphicCallValueHook.store(aMonoCall, std::memory_order_release);
}

inline void RegisterSpiderMonkeyWp4RegistryHooks(
    MatchArmedJsSiteHook aMatchJsSite) noexcept {
  gMatchArmedJsSiteHook.store(aMatchJsSite, std::memory_order_release);
}

inline void NotifyJsRuntimeSite(EventCategory aCategory, EventType aType,
                                uint32_t aSiteId,
                                const char* aOpName) noexcept {
  if (auto hook = gJsRuntimeSiteHook.load(std::memory_order_acquire)) {
    hook(aCategory, aType, aSiteId, aOpName);
  }
}

inline void NotifyJsScriptCompiled(const char* aOriginKind, const char* aUrl,
                                   const uint8_t* aUtf8Bytes,
                                   size_t aLen) noexcept {
  if (auto hook = gJsScriptCompiledHook.load(std::memory_order_acquire)) {
    hook(aOriginKind, aUrl, aUtf8Bytes, aLen);
  }
}

inline void NotifyWasmModuleCompiled(const char* aUrl,
                                     const uint8_t* aWasmBytes,
                                     size_t aLen) noexcept {
  if (auto hook = gWasmModuleCompiledHook.load(std::memory_order_acquire)) {
    hook(aUrl, aWasmBytes, aLen);
  }
}

inline void NotifyWasmDispatch(uint8_t aKind, const char* aModuleSha256,
                               uint32_t aFuncIndex, uint32_t aBytecodeOffset,
                               int64_t aArmSelector, uint32_t aTableIndex,
                               uint32_t aSlotIndex,
                               uint32_t aCalleeFuncIndex) noexcept {
  if (auto hook = gWasmDispatchHook.load(std::memory_order_acquire)) {
    hook(aKind, aModuleSha256, aFuncIndex, aBytecodeOffset, aArmSelector,
         aTableIndex, aSlotIndex, aCalleeFuncIndex);
  }
}

inline void NotifyWasmTrap(const char* aModuleSha256, uint32_t aFuncIndex,
                           uint32_t aBytecodeOffset,
                           const char* aTrapName) noexcept {
  if (auto hook = gWasmTrapHook.load(std::memory_order_acquire)) {
    hook(aModuleSha256, aFuncIndex, aBytecodeOffset, aTrapName);
  }
}

inline void NotifyJsDispatch(uint32_t aSiteId, const char* aScriptSha256,
                             const char* aUrl, uint32_t aBytecodeOffset,
                             int32_t aDiscriminant) noexcept {
  if (auto hook = gJsDispatchHook.load(std::memory_order_acquire)) {
    hook(aSiteId, aScriptSha256, aUrl, aBytecodeOffset, aDiscriminant);
  }
}

inline void NotifyJsInvocation(uint8_t aKind, uint64_t aInvocationId,
                               uint64_t aRequestId,
                               const char* aLabel) noexcept {
  if (auto hook = gJsInvocationHook.load(std::memory_order_acquire)) {
    hook(aKind, aInvocationId, aRequestId, aLabel);
  }
}

inline void NotifyRecordingChunk(RecordingChunkKind aKind, uint32_t aSiteId,
                                 uint64_t aInvocationId,
                                 const uint8_t* aPayload,
                                 uint32_t aPayloadLen) noexcept {
  if (auto hook = gRecordingChunkHook.load(std::memory_order_acquire)) {
    hook(static_cast<uint16_t>(aKind), aSiteId, aInvocationId, aPayload,
         aPayloadLen);
  }
}

inline void NotifyDebuggerCheck(JSContext* aCx, const char* aScriptSha256,
                                const char* aUrl, uint32_t aLine,
                                uint32_t aColumn,
                                bool aIsDebuggerStmt = false) noexcept {
  if (auto hook = gDebuggerCheckHook.load(std::memory_order_acquire)) {
    hook(aCx, aScriptSha256, aUrl, aLine, aColumn, aIsDebuggerStmt);
  }
}

inline uint64_t NotifyRegisterWasmInstance(void* aInstance,
                                           const char* aModuleSha256,
                                           uint64_t aRealmTag,
                                           WasmMemoryReadFn aReader) noexcept {
  if (auto hook = gRegisterWasmInstanceHook.load(std::memory_order_acquire)) {
    return hook(aInstance, aModuleSha256, aRealmTag, aReader);
  }
  return 0;
}

inline void NotifyUnregisterWasmInstance(void* aInstance) noexcept {
  if (auto hook = gUnregisterWasmInstanceHook.load(std::memory_order_acquire)) {
    hook(aInstance);
  }
}

inline void RegisterWasmModuleHash(uint64_t aCodeMetaKey,
                                   const char* aSha256) noexcept {
  if (auto hook = gRegisterWasmHashHook.load(std::memory_order_acquire)) {
    hook(aCodeMetaKey, aSha256);
  }
}

inline bool LookupWasmModuleHash(uint64_t aCodeMetaKey,
                                 char aOutHex[65]) noexcept {
  if (auto hook = gLookupWasmHashHook.load(std::memory_order_acquire)) {
    return hook(aCodeMetaKey, aOutHex);
  }
  aOutHex[0] = '\0';
  return false;
}

inline void RegisterScriptSourceHash(uint32_t aSourceId,
                                     const char* aSha256) noexcept {
  if (auto hook = gRegisterScriptHashHook.load(std::memory_order_acquire)) {
    hook(static_cast<uint64_t>(aSourceId), aSha256);
  }
}

inline bool LookupScriptSourceHash(uint32_t aSourceId,
                                   char aOutHex[65]) noexcept {
  if (auto hook = gLookupScriptHashHook.load(std::memory_order_acquire)) {
    return hook(static_cast<uint64_t>(aSourceId), aOutHex);
  }
  aOutHex[0] = '\0';
  return false;
}

inline bool MatchArmedSite(ArmedSiteKind aKind, const char* aScriptSha256,
                           uint32_t aBytecodeOffset,
                           uint32_t* aOutSiteId) noexcept {
  if (auto hook = gMatchArmedSiteHook.load(std::memory_order_acquire)) {
    return hook(aKind, aScriptSha256, aBytecodeOffset, aOutSiteId);
  }
  return false;
}

inline bool ScriptHasActiveProbe(const char* aScriptSha256) noexcept {
  if (auto hook = gScriptHasActiveProbeHook.load(std::memory_order_acquire)) {
    return hook(aScriptSha256);
  }
  return false;
}

inline void BindPromiseInvocation(const void* aReactionPtr,
                                  uint64_t aInvocationId) noexcept {
  if (aInvocationId == 0 || !aReactionPtr) {
    return;
  }
  if (auto hook = gBindPromiseInvocationHook.load(std::memory_order_acquire)) {
    hook(reinterpret_cast<uintptr_t>(aReactionPtr), aInvocationId);
  }
}

inline uint64_t ConsumePromiseInvocation(const void* aReactionPtr) noexcept {
  if (!aReactionPtr) {
    return 0;
  }
  if (auto hook =
          gConsumePromiseInvocationHook.load(std::memory_order_acquire)) {
    return hook(reinterpret_cast<uintptr_t>(aReactionPtr));
  }
  return 0;
}

inline void NotifyJsDispatchSample(const char* aScriptSha256, const char* aUrl,
                                   const JsDispatchSample* aSample) noexcept {
  if (!aSample) {
    return;
  }
  if (auto hook = gJsDispatchSampleHook.load(std::memory_order_acquire)) {
    hook(aScriptSha256, aUrl, aSample);
  }
}

inline void NotifySelfReflectionProbe(
    uint8_t aProbeKind, const char* aTargetSha256, uint32_t aTargetStart,
    uint32_t aTargetEnd, const char* aCallerSha256, uint32_t aCallerOffset,
    bool aHasNewlines, const char* aTargetName,
    const char* aCallerUrl) noexcept {
  if (auto hook = gSelfReflectionProbeHook.load(std::memory_order_acquire)) {
    hook(aProbeKind, aTargetSha256, aTargetStart, aTargetEnd, aCallerSha256,
         aCallerOffset, aHasNewlines, aTargetName, aCallerUrl);
  }
}

inline void NotifyDynamicCodeEvaluated(
    const char* aChildSha256, const char* aParentSha256, uint32_t aParentOffset,
    bool aIsIndirectEval, const char* aIntroKind,
    const char* aParentUrl) noexcept {
  if (auto hook = gDynamicCodeEvaluatedHook.load(std::memory_order_acquire)) {
    hook(aChildSha256, aParentSha256, aParentOffset, aIsIndirectEval,
         aIntroKind, aParentUrl);
  }
}

inline void NotifyMonomorphicCallValue(const char* aScriptSha256,
                                       const char* aUrl,
                                       uint32_t aBytecodeOffset,
                                       const char* aUtf8Value,
                                       uint32_t aValueLen) noexcept {
  if (auto hook = gMonomorphicCallValueHook.load(std::memory_order_acquire)) {
    hook(aScriptSha256, aUrl, aBytecodeOffset, aUtf8Value, aValueLen);
  }
}

inline bool MatchArmedJsSite(const char* aScriptSha256,
                             uint32_t aBytecodeOffset,
                             ArmedJsSiteMatch* aOutMatch) noexcept {
  if (auto hook = gMatchArmedJsSiteHook.load(std::memory_order_acquire)) {
    return hook(aScriptSha256, aBytecodeOffset, aOutMatch);
  }
  return false;
}

[[nodiscard]] inline uint64_t CurrentInvocationId() noexcept {
  return tCurrentInvocationId;
}

inline uint64_t SetCurrentInvocationId(uint64_t aId) noexcept {
  const uint64_t prev = tCurrentInvocationId;
  tCurrentInvocationId = aId;
  return prev;
}

[[nodiscard]] inline uint64_t AllocateInvocationId() noexcept {
  return gNextInvocationId.fetch_add(1u, std::memory_order_relaxed);
}

class ScopedInvocationId {
 public:
  explicit ScopedInvocationId(uint64_t aId) noexcept
      : mPrev(SetCurrentInvocationId(aId)) {}
  ~ScopedInvocationId() noexcept { SetCurrentInvocationId(mPrev); }
  ScopedInvocationId(const ScopedInvocationId&) = delete;
  ScopedInvocationId& operator=(const ScopedInvocationId&) = delete;

 private:
  uint64_t mPrev = 0;
};

// Inactive fast path: single relaxed load (~1-2 ns, zero alloc, zero lock).
[[nodiscard]] inline bool IsCategoryActive(EventCategory aCategory) noexcept {
  const uint64_t mask = gActiveCategoryMask.load(std::memory_order_relaxed);
  return FOXTRACE_UNLIKELY((mask & CategoryBit(aCategory)) != 0);
}

[[nodiscard]] inline bool IsAnyCategoryActive() noexcept {
  return FOXTRACE_UNLIKELY(
      gActiveCategoryMask.load(std::memory_order_relaxed) != 0);
}

// High-frequency WebIDL / SpiderMonkey site gate:
//  - Inactive session: 1 relaxed atomic load (~1-2 ns).
//  - Active session, repeat calls: 2 relaxed loads (NO LOCK/RMW instruction),
//    preserving Camoucat stock getter timing parity under 50k-call anti-bot loops.
//  - Active session, first hit: claims the site bit via relaxed fetch_or once.
template <EventCategory Category, uint32_t SiteId>
[[nodiscard]] inline bool ShouldRecordSite() noexcept {
  const uint64_t mask = gActiveCategoryMask.load(std::memory_order_relaxed);
  if (FOXTRACE_LIKELY((mask & CategoryBit(Category)) == 0)) {
    return false;
  }
  if constexpr (SiteId < kMaxFirstHitSites) {
    constexpr size_t kWord = static_cast<size_t>(SiteId / 64u);
    constexpr uint64_t kBit = uint64_t{1} << (SiteId % 64u);
    if (FOXTRACE_LIKELY(
            (gFirstHitSites[kWord].load(std::memory_order_relaxed) & kBit) !=
            0)) {
      return false;
    }
    const uint64_t prev =
        gFirstHitSites[kWord].fetch_or(kBit, std::memory_order_relaxed);
    if ((prev & kBit) != 0) {
      return false;
    }
  }
  return true;
}

// Runtime-siteId equivalent of ShouldRecordSite for non-template call sites.
[[nodiscard]] inline bool ShouldRecordDynamicSite(EventCategory aCategory,
                                                  uint32_t aSiteId) noexcept {
  const uint64_t mask = gActiveCategoryMask.load(std::memory_order_relaxed);
  if (FOXTRACE_LIKELY((mask & CategoryBit(aCategory)) == 0)) {
    return false;
  }
  if (aSiteId < kMaxFirstHitSites) {
    const size_t word = static_cast<size_t>(aSiteId / 64u);
    const uint64_t bit = uint64_t{1} << (aSiteId % 64u);
    if (FOXTRACE_LIKELY(
            (gFirstHitSites[word].load(std::memory_order_relaxed) & bit) !=
            0)) {
      return false;
    }
    const uint64_t prev =
        gFirstHitSites[word].fetch_or(bit, std::memory_order_relaxed);
    if ((prev & bit) != 0) {
      return false;
    }
  }
  return true;
}

// Quiet Mode: suppresses JSOp::Debugger pauses unless opt-in PausingDebugger
// (M4) is explicitly enabled. Single relaxed load on hot JS interpreter path.
[[nodiscard]] inline bool IsQuietModeActive() noexcept {
  const uint32_t flags = gPolicyFlags.load(std::memory_order_relaxed);
  return FOXTRACE_UNLIKELY((flags & PolicyFlags::kQuietMode) != 0 &&
                           (flags & PolicyFlags::kPausingDebugger) == 0);
}

[[nodiscard]] inline bool IsMetadataOnly() noexcept {
  return (gPolicyFlags.load(std::memory_order_relaxed) &
          PolicyFlags::kMetadataOnly) != 0;
}

[[nodiscard]] inline bool ShouldCaptureCanvasImages() noexcept {
  const uint32_t flags = gPolicyFlags.load(std::memory_order_relaxed);
  return (flags & PolicyFlags::kCaptureCanvasImages) != 0 &&
         (flags & PolicyFlags::kMetadataOnly) == 0;
}

[[nodiscard]] inline bool IsWasmDispatchEnabled() noexcept {
  return FOXTRACE_UNLIKELY((gPolicyFlags.load(std::memory_order_relaxed) &
                            PolicyFlags::kWasmDispatch) != 0);
}

[[nodiscard]] inline bool IsJsDispatchEnabled() noexcept {
  return FOXTRACE_UNLIKELY((gPolicyFlags.load(std::memory_order_relaxed) &
                            PolicyFlags::kJsDispatch) != 0);
}

[[nodiscard]] inline bool IsPausingDebuggerEnabled() noexcept {
  return FOXTRACE_UNLIKELY((gPolicyFlags.load(std::memory_order_relaxed) &
                            PolicyFlags::kPausingDebugger) != 0);
}

[[nodiscard]] inline RecordingMode ActiveRecordingMode() noexcept {
  return static_cast<RecordingMode>(
      gRecordingMode.load(std::memory_order_relaxed));
}

[[nodiscard]] inline bool IsRecordingActive() noexcept {
  return FOXTRACE_UNLIKELY(gRecordingMode.load(std::memory_order_relaxed) != 0);
}

inline void SetRecordingMode(RecordingMode aMode) noexcept {
  if (aMode != RecordingMode::Complete) {
    gMonomorphicCallChunkCount.store(0u, std::memory_order_relaxed);
  }
  gRecordingMode.store(static_cast<uint16_t>(aMode), std::memory_order_release);
}

[[nodiscard]] inline bool HasArmedSites() noexcept {
  return FOXTRACE_UNLIKELY(gArmedSiteCount.load(std::memory_order_relaxed) !=
                           0);
}

[[nodiscard]] inline bool HasArmedJsSites() noexcept {
  return FOXTRACE_UNLIKELY(gHasArmedJsSites.load(std::memory_order_relaxed));
}

[[nodiscard]] inline bool CanEmitMonomorphicCallChunk() noexcept {
  return FOXTRACE_UNLIKELY(
      gMonomorphicCallChunkCount.load(std::memory_order_relaxed) <
      kMaxMonomorphicCallChunks);
}

[[nodiscard]] inline bool HasDocumentStartScripts() noexcept {
  return FOXTRACE_UNLIKELY(
      gDocumentStartCount.load(std::memory_order_relaxed) != 0);
}

[[nodiscard]] inline bool HasActiveBreakpoints() noexcept {
  return IsPausingDebuggerEnabled() &&
         FOXTRACE_UNLIKELY(
             gActiveBreakpointCount.load(std::memory_order_relaxed) != 0 ||
             gDebugSteppingActive.load(std::memory_order_relaxed));
}

[[nodiscard]] inline bool IsSiteArmed(uint32_t aSiteId) noexcept {
  if (aSiteId >= kMaxArmedSites) {
    return false;
  }
  const size_t word = static_cast<size_t>(aSiteId / 64u);
  const uint64_t bit = uint64_t{1} << (aSiteId % 64u);
  return FOXTRACE_UNLIKELY(
      (gArmedSites[word].load(std::memory_order_relaxed) & bit) != 0);
}

inline void ResetFirstHitSites() noexcept {
  for (size_t i = 0; i < kFirstHitWords; ++i) {
    gFirstHitSites[i].store(0, std::memory_order_relaxed);
  }
}

inline void ClearArmedSites() noexcept {
  for (size_t i = 0; i < kArmedSiteWords; ++i) {
    gArmedSites[i].store(0, std::memory_order_relaxed);
  }
}

inline void SetArmedSites(const uint32_t* aSiteIds, size_t aCount) noexcept {
  uint64_t nextWords[kArmedSiteWords] = {};
  if (aSiteIds) {
    for (size_t i = 0; i < aCount; ++i) {
      const uint32_t id = aSiteIds[i];
      if (id < kMaxArmedSites) {
        nextWords[id / 64u] |= (uint64_t{1} << (id % 64u));
      }
    }
  }
  for (size_t i = 0; i < kArmedSiteWords; ++i) {
    gArmedSites[i].store(nextWords[i], std::memory_order_release);
  }
}

// Immediately disables all probes (used on pipe disconnect, expiry, or stop).
inline void DisableCaptureImmediately() noexcept {
  gActiveCategoryMask.store(0, std::memory_order_release);
  gPolicyFlags.store(PolicyFlags::kNone, std::memory_order_release);
  gRecordingMode.store(static_cast<uint16_t>(RecordingMode::Off),
                       std::memory_order_release);
  gHasArmedJsSites.store(false, std::memory_order_release);
  gMonomorphicCallChunkCount.store(0u, std::memory_order_relaxed);
}

// Out-of-line registry helpers implemented in FoxTracePolicy.cpp (used by
// FoxTraceChild / xul.dll; js/src/ accesses them strictly via the inline atomic
// hook pointers above).
void InstallPolicyRegistryHooks() noexcept;
void UpdateArmedSiteTable(const ArmedSiteEntry* aEntries, size_t aCount,
                          bool aReplace) noexcept;
void ClearArmedSiteTable() noexcept;
int32_t ReadRegisteredWasmMemory(const char* aModuleSha256,
                                 uint64_t aInstanceId, uint32_t aMemoryIndex,
                                 uint64_t aOffset, uint32_t aLength,
                                 uint8_t* aOutBuf,
                                 uint64_t* aOutTotalBytes) noexcept;
void RegisterActiveBreakpointScript(const char* aScriptSha256) noexcept;
void RebuildActiveBreakpointScripts(const char* const* aSha256List,
                                    size_t aCount) noexcept;

// Publishes a new session policy. On enable, writes metadata BEFORE releasing
// gActiveCategoryMask; on disable, clears gActiveCategoryMask FIRST.
inline void ApplySessionPolicy(const SessionPolicy& aPolicy,
                               bool aResetFirstHit = true) noexcept {
  if (aPolicy.active_category_mask == 0 || aPolicy.session_id == 0) {
    DisableCaptureImmediately();
    gExpiryNs.store(0, std::memory_order_relaxed);
    gSessionId.store(aPolicy.session_id, std::memory_order_release);
    if (aResetFirstHit) {
      ResetFirstHitSites();
    }
    return;
  }

  const uint64_t prevSession = gSessionId.load(std::memory_order_relaxed);
  if (prevSession != aPolicy.session_id) {
    gActiveCategoryMask.store(0, std::memory_order_release);
  }
  gSessionId.store(aPolicy.session_id, std::memory_order_relaxed);
  gExpiryNs.store(aPolicy.expiry_ns, std::memory_order_relaxed);
  gPolicyFlags.store(aPolicy.flags, std::memory_order_relaxed);
  if (aResetFirstHit || prevSession != aPolicy.session_id) {
    ResetFirstHitSites();
    gMonomorphicCallChunkCount.store(0u, std::memory_order_relaxed);
  }
  gActiveCategoryMask.store(aPolicy.active_category_mask,
                            std::memory_order_release);
}

// Acquire snapshot used on the slow emission path only (never on inactive path).
[[nodiscard]] inline SessionPolicy LoadPolicyAcquire() noexcept {
  SessionPolicy snap{};
  snap.active_category_mask =
      gActiveCategoryMask.load(std::memory_order_acquire);
  snap.session_id = gSessionId.load(std::memory_order_relaxed);
  snap.expiry_ns = gExpiryNs.load(std::memory_order_relaxed);
  snap.flags = gPolicyFlags.load(std::memory_order_relaxed);
  return snap;
}

// Checks session expiry on the slow path; auto-disables capture if expired.
[[nodiscard]] inline bool CheckNotExpired(uint64_t aNowNs) noexcept {
  const uint64_t expiry = gExpiryNs.load(std::memory_order_relaxed);
  if (expiry != 0 && aNowNs > expiry) {
    DisableCaptureImmediately();
    return false;
  }
  return true;
}

}  // namespace mozilla::foxtrace

#endif  // FOXTRACE_COMMON_FOXTRACE_POLICY_H_
