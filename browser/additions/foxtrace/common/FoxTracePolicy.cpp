/* -*- Mode: C++; tab-width: 2; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "FoxTracePolicy.h"

#include <cstring>
#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#ifdef _WIN32
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  ifndef NOMINMAX
#    define NOMINMAX
#  endif
#  include <windows.h>
#else
#  include <chrono>
#  include <thread>
#  include <unistd.h>
#endif

namespace mozilla::foxtrace {

namespace {

constexpr size_t kMaxWasmHashEntries = 2048u;
constexpr size_t kMaxScriptHashEntries = 4096u;
constexpr size_t kMaxPromiseInvocationEntries = 4096u;
constexpr size_t kMaxWasmInstanceEntries = 1024u;
constexpr uint32_t kMaxWasmMemoryReadBytes = 1024u * 1024u;

#ifdef _WIN32
uint64_t QueryQpcFrequency() noexcept {
  LARGE_INTEGER freq{};
  if (!QueryPerformanceFrequency(&freq) || freq.QuadPart <= 0) {
    return 10000000ULL;
  }
  return static_cast<uint64_t>(freq.QuadPart);
}
#endif

struct LiveArmedSite {
  uint32_t site_id = 0;
  ArmedSiteKind kind = ArmedSiteKind::JsDispatch;
  char script_sha256[65] = {};
  uint32_t bytecode_offset = 0;
  uint32_t remaining_budget = 0;
  uint16_t watch_frame_slots[kMaxWatchFrameSlots] = {};
  uint8_t watch_frame_slot_count = 0;
  uint8_t capture_stack_top = 0;
};

struct RegisteredWasmInst {
  uint64_t instance_id = 0;
  void* instance = nullptr;
  char module_sha256[65] = {};
  uint64_t realm_tag = 0;
  uint32_t owner_thread_id = 0;
  WasmMemoryReadFn reader = nullptr;
};

struct PolicyRegistry {
  std::mutex mutex;
  std::vector<LiveArmedSite> armedSites;
  std::unordered_set<std::string> armedScriptHashes;
  std::unordered_set<std::string> breakpointScriptHashes;
  std::unordered_map<uint64_t, std::string> wasmHashes;
  std::unordered_map<uint64_t, std::string> scriptHashes;
  std::unordered_map<uint64_t, uint64_t> promiseInvocations;
  std::vector<RegisteredWasmInst> wasmInstances;
  uint64_t nextWasmInstanceId = 1u;
};

PolicyRegistry& Registry() noexcept {
  static PolicyRegistry* sReg = new PolicyRegistry();
  return *sReg;
}

void CopySha64(char aDst[65], const char* aSrc) noexcept {
  if (!aSrc) {
    aDst[0] = '\0';
    return;
  }
  size_t i = 0;
  while (i < 64u && aSrc[i] != '\0') {
    aDst[i] = aSrc[i];
    ++i;
  }
  aDst[i] = '\0';
}

uint64_t OnRegisterWasmInstance(void* aInstance, const char* aModuleSha256,
                                uint64_t aRealmTag,
                                WasmMemoryReadFn aReader) noexcept {
  if (!aInstance || !aReader) {
    return 0;
  }
  const uint32_t tid = CurrentThreadId();
  auto& reg = Registry();
  std::lock_guard<std::mutex> lock(reg.mutex);
  for (auto& entry : reg.wasmInstances) {
    if (entry.instance == aInstance) {
      CopySha64(entry.module_sha256, aModuleSha256);
      entry.realm_tag = aRealmTag;
      entry.owner_thread_id = tid;
      entry.reader = aReader;
      return entry.instance_id;
    }
  }
  if (reg.wasmInstances.size() >= kMaxWasmInstanceEntries) {
    reg.wasmInstances.erase(reg.wasmInstances.begin());
  }
  RegisteredWasmInst inst{};
  inst.instance_id = reg.nextWasmInstanceId++;
  inst.instance = aInstance;
  CopySha64(inst.module_sha256, aModuleSha256);
  inst.realm_tag = aRealmTag;
  inst.owner_thread_id = tid;
  inst.reader = aReader;
  reg.wasmInstances.push_back(inst);
  return inst.instance_id;
}

void OnUnregisterWasmInstance(void* aInstance) noexcept {
  if (!aInstance) {
    return;
  }
  auto& reg = Registry();
  std::lock_guard<std::mutex> lock(reg.mutex);
  for (size_t i = 0; i < reg.wasmInstances.size(); ++i) {
    if (reg.wasmInstances[i].instance == aInstance) {
      reg.wasmInstances[i] = reg.wasmInstances.back();
      reg.wasmInstances.pop_back();
      return;
    }
  }
}

void OnRegisterWasmHash(uint64_t aKey, const char* aSha256) noexcept {
  if (aKey == 0 || !aSha256 || aSha256[0] == '\0') {
    return;
  }
  auto& reg = Registry();
  std::lock_guard<std::mutex> lock(reg.mutex);
  if (reg.wasmHashes.size() >= kMaxWasmHashEntries) {
    reg.wasmHashes.erase(reg.wasmHashes.begin());
  }
  reg.wasmHashes[aKey] = std::string(aSha256, strnlen(aSha256, 64u));
}

bool OnLookupWasmHash(uint64_t aKey, char aOutHex[65]) noexcept {
  aOutHex[0] = '\0';
  if (aKey == 0) {
    return false;
  }
  auto& reg = Registry();
  std::lock_guard<std::mutex> lock(reg.mutex);
  auto it = reg.wasmHashes.find(aKey);
  if (it == reg.wasmHashes.end()) {
    return false;
  }
  CopySha64(aOutHex, it->second.c_str());
  return aOutHex[0] != '\0';
}

void OnRegisterScriptHash(uint64_t aKey, const char* aSha256) noexcept {
  if (aKey == 0 || !aSha256 || aSha256[0] == '\0') {
    return;
  }
  auto& reg = Registry();
  std::lock_guard<std::mutex> lock(reg.mutex);
  if (reg.scriptHashes.size() >= kMaxScriptHashEntries) {
    reg.scriptHashes.erase(reg.scriptHashes.begin());
  }
  reg.scriptHashes[aKey] = std::string(aSha256, strnlen(aSha256, 64u));
}

bool OnLookupScriptHash(uint64_t aKey, char aOutHex[65]) noexcept {
  aOutHex[0] = '\0';
  if (aKey == 0) {
    return false;
  }
  auto& reg = Registry();
  std::lock_guard<std::mutex> lock(reg.mutex);
  auto it = reg.scriptHashes.find(aKey);
  if (it == reg.scriptHashes.end()) {
    return false;
  }
  CopySha64(aOutHex, it->second.c_str());
  return aOutHex[0] != '\0';
}

void RebuildActiveArmedScriptHashesLocked(PolicyRegistry& aReg) {
  aReg.armedScriptHashes.clear();
  bool anyActiveJs = false;
  for (const auto& s : aReg.armedSites) {
    if (s.remaining_budget == 0u) {
      continue;
    }
    if (s.script_sha256[0] != '\0') {
      aReg.armedScriptHashes.insert(std::string(s.script_sha256));
    }
    if (s.kind == ArmedSiteKind::JsDispatch) {
      anyActiveJs = true;
    }
  }
  gHasArmedJsSites.store(anyActiveJs, std::memory_order_release);
}

bool OnMatchArmedSite(ArmedSiteKind aKind, const char* aScriptSha256,
                      uint32_t aBytecodeOffset, uint32_t* aOutSiteId) noexcept {
  if (!aScriptSha256 || aScriptSha256[0] == '\0') {
    return false;
  }
  auto& reg = Registry();
  std::lock_guard<std::mutex> lock(reg.mutex);
  for (auto& site : reg.armedSites) {
    if (site.kind != aKind) {
      continue;
    }
    if (site.bytecode_offset != aBytecodeOffset && site.bytecode_offset != 0u) {
      continue;
    }
    if (std::strncmp(site.script_sha256, aScriptSha256, 64u) != 0) {
      continue;
    }
    if (site.remaining_budget == 0u) {
      continue;
    }
    --site.remaining_budget;
    if (aOutSiteId) {
      *aOutSiteId = site.site_id;
    }
    if (site.remaining_budget == 0u) {
      RebuildActiveArmedScriptHashesLocked(reg);
    }
    return true;
  }
  return false;
}

bool OnMatchArmedJsSite(const char* aScriptSha256, uint32_t aBytecodeOffset,
                        ArmedJsSiteMatch* aOutMatch) noexcept {
  if (!aScriptSha256 || aScriptSha256[0] == '\0') {
    return false;
  }
  auto& reg = Registry();
  std::lock_guard<std::mutex> lock(reg.mutex);
  for (auto& site : reg.armedSites) {
    if (site.kind != ArmedSiteKind::JsDispatch) {
      continue;
    }
    if (site.bytecode_offset != aBytecodeOffset && site.bytecode_offset != 0u) {
      continue;
    }
    if (std::strncmp(site.script_sha256, aScriptSha256, 64u) != 0) {
      continue;
    }
    if (site.remaining_budget == 0u) {
      continue;
    }
    --site.remaining_budget;
    if (aOutMatch) {
      *aOutMatch = ArmedJsSiteMatch{};
      aOutMatch->site_id = site.site_id;
      const uint8_t nSlots = site.watch_frame_slot_count <= kMaxWatchFrameSlots
                                 ? site.watch_frame_slot_count
                                 : static_cast<uint8_t>(kMaxWatchFrameSlots);
      aOutMatch->watch_frame_slot_count = nSlots;
      for (uint8_t i = 0; i < nSlots; ++i) {
        aOutMatch->watch_frame_slots[i] = site.watch_frame_slots[i];
      }
      aOutMatch->capture_stack_top =
          site.capture_stack_top <= kMaxCaptureStackTop
              ? site.capture_stack_top
              : kMaxCaptureStackTop;
    }
    if (site.remaining_budget == 0u) {
      RebuildActiveArmedScriptHashesLocked(reg);
    }
    return true;
  }
  return false;
}

bool OnScriptHasActiveProbe(const char* aScriptSha256) noexcept {
  if (!aScriptSha256 || aScriptSha256[0] == '\0') {
    return false;
  }
  auto& reg = Registry();
  std::lock_guard<std::mutex> lock(reg.mutex);
  const std::string key(aScriptSha256, strnlen(aScriptSha256, 64u));
  if (reg.armedScriptHashes.find(key) != reg.armedScriptHashes.end()) {
    return true;
  }
  if (IsPausingDebuggerEnabled() &&
      reg.breakpointScriptHashes.find(key) !=
          reg.breakpointScriptHashes.end()) {
    return true;
  }
  return false;
}

void OnBindPromiseInvocation(uint64_t aReactionKey,
                             uint64_t aInvocationId) noexcept {
  if (aReactionKey == 0 || aInvocationId == 0) {
    return;
  }
  auto& reg = Registry();
  std::lock_guard<std::mutex> lock(reg.mutex);
  if (reg.promiseInvocations.size() >= kMaxPromiseInvocationEntries) {
    reg.promiseInvocations.erase(reg.promiseInvocations.begin());
  }
  reg.promiseInvocations[aReactionKey] = aInvocationId;
}

uint64_t OnConsumePromiseInvocation(uint64_t aReactionKey) noexcept {
  if (aReactionKey == 0) {
    return 0;
  }
  auto& reg = Registry();
  std::lock_guard<std::mutex> lock(reg.mutex);
  auto it = reg.promiseInvocations.find(aReactionKey);
  if (it == reg.promiseInvocations.end()) {
    return 0;
  }
  const uint64_t id = it->second;
  reg.promiseInvocations.erase(it);
  return id;
}

}  // namespace

uint64_t MonotonicTimeNs() noexcept {
#ifdef _WIN32
  // QueryPerformanceFrequency is constant for the lifetime of the Windows boot.
  static const uint64_t sFreq = QueryQpcFrequency();
  LARGE_INTEGER counter{};
  if (!QueryPerformanceCounter(&counter) || counter.QuadPart <= 0) {
    return 0;
  }
  const uint64_t ticks = static_cast<uint64_t>(counter.QuadPart);
  const uint64_t wholeSec = ticks / sFreq;
  const uint64_t remTicks = ticks % sFreq;
  constexpr uint64_t kNsPerSec = 1000000000ULL;
  if (sFreq <= 18000000000ULL) {
    return wholeSec * kNsPerSec + (remTicks * kNsPerSec) / sFreq;
  }
  const double fracNs =
      (static_cast<double>(remTicks) * 1e9) / static_cast<double>(sFreq);
  return wholeSec * kNsPerSec + static_cast<uint64_t>(fracNs);
#else
  const auto now = std::chrono::steady_clock::now().time_since_epoch();
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::nanoseconds>(now).count());
#endif
}

uint32_t CurrentProcessId() noexcept {
#ifdef _WIN32
  return static_cast<uint32_t>(::GetCurrentProcessId());
#else
  return static_cast<uint32_t>(::getpid());
#endif
}

uint32_t CurrentThreadId() noexcept {
#ifdef _WIN32
  return static_cast<uint32_t>(::GetCurrentThreadId());
#else
  return static_cast<uint32_t>(
      std::hash<std::thread::id>{}(std::this_thread::get_id()));
#endif
}

void InstallPolicyRegistryHooks() noexcept {
  RegisterSpiderMonkeyRegistryHooks(
      &OnRegisterWasmInstance, &OnUnregisterWasmInstance, &OnRegisterWasmHash,
      &OnLookupWasmHash, &OnRegisterScriptHash, &OnLookupScriptHash,
      &OnMatchArmedSite, &OnScriptHasActiveProbe, &OnBindPromiseInvocation,
      &OnConsumePromiseInvocation);
  RegisterSpiderMonkeyWp4RegistryHooks(&OnMatchArmedJsSite);
}

void UpdateArmedSiteTable(const ArmedSiteEntry* aEntries, size_t aCount,
                          bool aReplace) noexcept {
  auto& reg = Registry();
  std::lock_guard<std::mutex> lock(reg.mutex);
  if (aReplace) {
    reg.armedSites.clear();
    reg.armedScriptHashes.clear();
  }
  if (aEntries) {
    for (size_t i = 0; i < aCount && reg.armedSites.size() < kMaxArmedSites;
         ++i) {
      const auto& in = aEntries[i];
      if (in.site_id >= kMaxArmedSites) {
        continue;
      }
      LiveArmedSite live{};
      live.site_id = in.site_id;
      live.kind = in.kind;
      CopySha64(live.script_sha256, in.script_sha256);
      live.bytecode_offset = in.bytecode_offset;
      live.remaining_budget = in.sample_budget > 0 ? in.sample_budget : 1024u;
      const uint8_t nSlots = in.watch_frame_slot_count <= kMaxWatchFrameSlots
                                 ? in.watch_frame_slot_count
                                 : static_cast<uint8_t>(kMaxWatchFrameSlots);
      live.watch_frame_slot_count = nSlots;
      for (uint8_t j = 0; j < nSlots; ++j) {
        live.watch_frame_slots[j] = in.watch_frame_slots[j];
      }
      live.capture_stack_top = in.capture_stack_top <= kMaxCaptureStackTop
                                   ? in.capture_stack_top
                                   : kMaxCaptureStackTop;

      bool updated = false;
      for (auto& existing : reg.armedSites) {
        if (existing.site_id == live.site_id) {
          existing = live;
          updated = true;
          break;
        }
      }
      if (!updated) {
        reg.armedSites.push_back(live);
      }
    }
  }

  std::vector<uint32_t> ids;
  ids.reserve(reg.armedSites.size());
  for (const auto& s : reg.armedSites) {
    ids.push_back(s.site_id);
  }
  SetArmedSites(ids.empty() ? nullptr : ids.data(), ids.size());
  gArmedSiteCount.store(static_cast<uint32_t>(reg.armedSites.size()),
                        std::memory_order_release);
  RebuildActiveArmedScriptHashesLocked(reg);
}

void ClearArmedSiteTable() noexcept {
  auto& reg = Registry();
  std::lock_guard<std::mutex> lock(reg.mutex);
  reg.armedSites.clear();
  reg.armedScriptHashes.clear();
  ClearArmedSites();
  gArmedSiteCount.store(0u, std::memory_order_release);
  gHasArmedJsSites.store(false, std::memory_order_release);
}

int32_t ReadRegisteredWasmMemory(const char* aModuleSha256,
                                 uint64_t aInstanceId, uint32_t aMemoryIndex,
                                 uint64_t aOffset, uint32_t aLength,
                                 uint8_t* aOutBuf,
                                 uint64_t* aOutTotalBytes) noexcept {
  if (!aOutBuf || !aOutTotalBytes || aLength == 0 ||
      aLength > kMaxWasmMemoryReadBytes ||
      aOffset > (UINT64_MAX - static_cast<uint64_t>(aLength))) {
    return 3;  // invalid_request
  }
  const uint32_t callerTid = CurrentThreadId();
  auto& reg = Registry();
  std::lock_guard<std::mutex> lock(reg.mutex);
  for (auto it = reg.wasmInstances.rbegin(); it != reg.wasmInstances.rend();
       ++it) {
    if (it->owner_thread_id != callerTid) {
      continue;
    }
    if (aInstanceId != 0 && it->instance_id != aInstanceId) {
      continue;
    }
    if (aModuleSha256 && aModuleSha256[0] != '\0' &&
        std::strncmp(it->module_sha256, aModuleSha256, 64u) != 0) {
      continue;
    }
    if (!it->reader || !it->instance) {
      continue;
    }
    uint64_t totalBytes = 0;
    const bool ok = it->reader(it->instance, aMemoryIndex, aOffset, aLength,
                               aOutBuf, &totalBytes);
    *aOutTotalBytes = totalBytes;
    return ok ? 0 : 2;  // 0=ok, 2=out_of_bounds
  }
  return 1;  // not_found
}

void RegisterActiveBreakpointScript(const char* aScriptSha256) noexcept {
  if (!aScriptSha256 || aScriptSha256[0] == '\0') {
    return;
  }
  auto& reg = Registry();
  std::lock_guard<std::mutex> lock(reg.mutex);
  reg.breakpointScriptHashes.insert(
      std::string(aScriptSha256, strnlen(aScriptSha256, 64u)));
}

void RebuildActiveBreakpointScripts(const char* const* aSha256List,
                                    size_t aCount) noexcept {
  auto& reg = Registry();
  std::lock_guard<std::mutex> lock(reg.mutex);
  reg.breakpointScriptHashes.clear();
  if (aSha256List) {
    for (size_t i = 0; i < aCount; ++i) {
      if (aSha256List[i] && aSha256List[i][0] != '\0') {
        reg.breakpointScriptHashes.insert(
            std::string(aSha256List[i], strnlen(aSha256List[i], 64u)));
      }
    }
  }
}

}  // namespace mozilla::foxtrace
