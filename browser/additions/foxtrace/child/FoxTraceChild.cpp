/* -*- Mode: C++; tab-width: 2; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "FoxTraceChild.h"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

#include "js/CharacterEncoding.h"
#include "js/CompilationAndEvaluation.h"
#include "js/CompileOptions.h"
#include "js/Conversions.h"
#include "js/Exception.h"
#include "js/JSON.h"
#include "js/Realm.h"
#include "js/RootingAPI.h"
#include "js/SavedFrameAPI.h"
#include "js/SourceText.h"
#include "js/Stack.h"
#include "jsapi.h"
#include "jsfriendapi.h"
#include "mozilla/dom/BrowsingContext.h"
#include "mozilla/dom/Document.h"
#include "mozilla/dom/ScriptSettings.h"
#include "mozilla/ipc/SharedMemoryHandle.h"
#include "nsContentUtils.h"
#include "nsIPrincipal.h"
#include "nsPIDOMWindow.h"
#include "nsThreadUtils.h"

namespace mozilla::foxtrace {

namespace {

std::mutex gSingletonMutex;
FoxTraceChild* gSingletonRaw = nullptr;
std::atomic<uint32_t> gArtifactLocalSeq{1};

constexpr char kHiddenDebuggerEvalIntro[] = "hidden debugger eval";

std::string EscapeJsonString(std::string_view aInput, size_t aMaxLen) {
  std::string out;
  const size_t limit = aInput.size() < aMaxLen ? aInput.size() : aMaxLen;
  out.reserve(limit + 8u);
  for (size_t i = 0; i < limit; ++i) {
    const unsigned char ch = static_cast<unsigned char>(aInput[i]);
    switch (ch) {
      case '"':
        out += "\\\"";
        break;
      case '\\':
        out += "\\\\";
        break;
      case '\b':
        out += "\\b";
        break;
      case '\f':
        out += "\\f";
        break;
      case '\n':
        out += "\\n";
        break;
      case '\r':
        out += "\\r";
        break;
      case '\t':
        out += "\\t";
        break;
      default:
        if (ch < 0x20u) {
          char esc[8];
          std::snprintf(esc, sizeof(esc), "\\u%04x", static_cast<unsigned>(ch));
          out += esc;
        } else {
          out.push_back(static_cast<char>(ch));
        }
        break;
    }
  }
  return out;
}

std::string_view TruncateUtf8View(std::string_view aInput,
                                  size_t aMaxBytes) noexcept {
  if (aInput.size() <= aMaxBytes) {
    return aInput;
  }
  size_t len = aMaxBytes;
  while (len > 0 &&
         (static_cast<unsigned char>(aInput[len]) & 0xC0u) == 0x80u) {
    --len;
  }
  return aInput.substr(0, len);
}

size_t Utf8CharLen(std::string_view aInput, size_t aPos) noexcept {
  if (aPos >= aInput.size()) {
    return 0u;
  }
  const unsigned char c = static_cast<unsigned char>(aInput[aPos]);
  if (c < 0x80u) {
    return 1u;
  }
  size_t expected = 0u;
  if ((c & 0xE0u) == 0xC0u) {
    expected = 2u;
  } else if ((c & 0xF0u) == 0xE0u) {
    expected = 3u;
  } else if ((c & 0xF8u) == 0xF0u) {
    expected = 4u;
  } else {
    return 0u;
  }
  if (aPos + expected > aInput.size()) {
    return 0u;
  }
  for (size_t k = 1u; k < expected; ++k) {
    if ((static_cast<unsigned char>(aInput[aPos + k]) & 0xC0u) != 0x80u) {
      return 0u;
    }
  }
  return expected;
}

std::string EscapeJsonToFit(std::string_view aInput, size_t aMaxEscapedBytes,
                            bool* aOutTruncated = nullptr) {
  if (aOutTruncated) {
    *aOutTruncated = false;
  }
  std::string out;
  out.reserve(aInput.size() < aMaxEscapedBytes ? aInput.size()
                                               : aMaxEscapedBytes);
  size_t i = 0;
  while (i < aInput.size()) {
    const unsigned char ch = static_cast<unsigned char>(aInput[i]);
    if (ch >= 0x80u) {
      const size_t seqLen = Utf8CharLen(aInput, i);
      if (seqLen == 0u) {
        if (out.size() + 1u > aMaxEscapedBytes) {
          if (aOutTruncated) {
            *aOutTruncated = true;
          }
          break;
        }
        out.push_back('?');
        ++i;
        continue;
      }
      if (out.size() + seqLen > aMaxEscapedBytes) {
        if (aOutTruncated) {
          *aOutTruncated = true;
        }
        break;
      }
      out.append(aInput.data() + i, seqLen);
      i += seqLen;
      continue;
    }
    char esc[8];
    const char* chunk = nullptr;
    size_t chunkLen = 0;
    switch (ch) {
      case '"':
        chunk = "\\\"";
        chunkLen = 2u;
        break;
      case '\\':
        chunk = "\\\\";
        chunkLen = 2u;
        break;
      case '\b':
        chunk = "\\b";
        chunkLen = 2u;
        break;
      case '\f':
        chunk = "\\f";
        chunkLen = 2u;
        break;
      case '\n':
        chunk = "\\n";
        chunkLen = 2u;
        break;
      case '\r':
        chunk = "\\r";
        chunkLen = 2u;
        break;
      case '\t':
        chunk = "\\t";
        chunkLen = 2u;
        break;
      default:
        if (ch < 0x20u) {
          const int n = std::snprintf(esc, sizeof(esc), "\\u%04x",
                                      static_cast<unsigned>(ch));
          chunk = esc;
          chunkLen = n > 0 ? static_cast<size_t>(n) : 0u;
        } else {
          esc[0] = static_cast<char>(ch);
          chunk = esc;
          chunkLen = 1u;
        }
        break;
    }
    if (out.size() + chunkLen > aMaxEscapedBytes) {
      if (aOutTruncated) {
        *aOutTruncated = true;
      }
      break;
    }
    out.append(chunk, chunkLen);
    ++i;
  }
  return out;
}

bool AsciiStartsWithIgnoreCase(std::string_view aText,
                               std::string_view aPrefix) noexcept {
  if (aText.size() < aPrefix.size()) {
    return false;
  }
  for (size_t i = 0; i < aPrefix.size(); ++i) {
    unsigned char a = static_cast<unsigned char>(aText[i]);
    unsigned char b = static_cast<unsigned char>(aPrefix[i]);
    if (a >= 'A' && a <= 'Z') {
      a = static_cast<unsigned char>(a - 'A' + 'a');
    }
    if (b >= 'A' && b <= 'Z') {
      b = static_cast<unsigned char>(b - 'A' + 'a');
    }
    if (a != b) {
      return false;
    }
  }
  return true;
}

bool IsBrowserInternalUrl(std::string_view aUrl) noexcept {
  while (!aUrl.empty() &&
         (aUrl.front() == ' ' || aUrl.front() == '\t' ||
          aUrl.front() == '\r' || aUrl.front() == '\n')) {
    aUrl.remove_prefix(1u);
  }
  while (!aUrl.empty() &&
         (aUrl.back() == ' ' || aUrl.back() == '\t' ||
          aUrl.back() == '\r' || aUrl.back() == '\n')) {
    aUrl.remove_suffix(1u);
  }
  if (aUrl.empty()) {
    return false;
  }
  if (AsciiStartsWithIgnoreCase(aUrl, "resource://") ||
      AsciiStartsWithIgnoreCase(aUrl, "chrome://") ||
      AsciiStartsWithIgnoreCase(aUrl, "moz-src://") ||
      AsciiStartsWithIgnoreCase(aUrl, "moz-extension://") ||
      AsciiStartsWithIgnoreCase(aUrl, "about:") ||
      AsciiStartsWithIgnoreCase(aUrl, "self-hosted")) {
    return true;
  }
  if (AsciiStartsWithIgnoreCase(aUrl, "file://")) {
    std::string normalized;
    normalized.reserve(aUrl.size());
    for (char ch : aUrl) {
      const unsigned char c = static_cast<unsigned char>(ch);
      if (c == '\\') {
        normalized.push_back('/');
      } else if (c >= 'A' && c <= 'Z') {
        normalized.push_back(static_cast<char>(c - 'A' + 'a'));
      } else {
        normalized.push_back(ch);
      }
    }
    if (normalized.find("/builtin-addons/") != std::string::npos ||
        normalized.find("/browser/chrome/") != std::string::npos) {
      return true;
    }
  }
  return false;
}

// Captures the topmost scripted JS caller URL on the cold first-hit / armed
// path using JS::DescribeScriptedCaller. Never throws or clobbers an existing
// pending JS exception.
std::string CaptureTopCallerScriptUrl(JSContext* aCx) noexcept {
  JSContext* cx = aCx;
  if (!cx && nsContentUtils::IsInitialized()) {
    cx = nsContentUtils::GetCurrentJSContext();
  }
  if (!cx || JS_IsExceptionPending(cx)) {
    return {};
  }
  JS::Realm* realm = JS::GetCurrentRealmOrNull(cx);
  if (!realm || !JS::GetRealmPrincipals(realm)) {
    return {};
  }
  JS::AutoFilename filename;
  std::string out;
  if (JS::DescribeScriptedCaller(&filename, cx)) {
    const char* raw = filename.get();
    if (raw && raw[0] != '\0') {
      const size_t rawLen =
          strnlen(raw, FoxTraceChild::kMaxInternedUrlBytes + 4u);
      const std::string_view clipped = TruncateUtf8View(
          std::string_view(raw, rawLen), FoxTraceChild::kMaxInternedUrlBytes);
      out.assign(clipped.data(), clipped.size());
    }
  }
  if (JS_IsExceptionPending(cx)) {
    JS_ClearPendingException(cx);
  }
  return out;
}

void FormatOpAndScriptPayload(FoxTraceChild& aChild, EventRecord& aRecord,
                              std::string_view aOpName,
                              std::string_view aScriptUrl,
                              bool aAllowUrlIntern) noexcept {
  if (aOpName.empty()) {
    return;
  }
  if (aScriptUrl.empty()) {
    constexpr size_t kOpOnlyOverhead = 9u;  // {"op":""}
    std::string payload = "{\"op\":\"";
    payload += EscapeJsonToFit(aOpName, kInlinePayloadSize - kOpOnlyOverhead);
    payload += "\"}";
    SetInlineUtf8(aRecord, payload);
    return;
  }
  // Overhead of {"op":"","script":""} is 21 bytes; keep valid JSON <= 128B.
  constexpr size_t kOpScriptOverhead = 21u;
  constexpr size_t kMaxOpEscaped = 80u;
  const std::string escOp = EscapeJsonToFit(aOpName, kMaxOpEscaped);
  const size_t scriptBudget =
      kInlinePayloadSize - kOpScriptOverhead - escOp.size();
  bool scriptTruncated = false;
  const std::string escScript =
      EscapeJsonToFit(aScriptUrl, scriptBudget, &scriptTruncated);
  if (scriptTruncated && aAllowUrlIntern && aRecord.header.artifact_id == 0u) {
    aRecord.header.artifact_id = aChild.InternScriptUrlArtifact(aScriptUrl);
  }
  std::string payload;
  payload.reserve(kOpScriptOverhead + escOp.size() + escScript.size());
  payload += "{\"op\":\"";
  payload += escOp;
  payload += "\",\"script\":\"";
  payload += escScript;
  payload += "\"}";
  SetInlineUtf8(aRecord, payload);
}

std::string BytesToLowerHex(const uint8_t* aData, size_t aLen) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.resize(aLen * 2u);
  for (size_t i = 0; i < aLen; ++i) {
    out[i * 2u] = kHex[(aData[i] >> 4u) & 0x0Fu];
    out[i * 2u + 1u] = kHex[aData[i] & 0x0Fu];
  }
  return out;
}

std::string EncodeJsStringUtf8(JSContext* aCx, JS::Handle<JSString*> aStr,
                               size_t aMaxBytes) {
  if (!aCx || !aStr) {
    return {};
  }
  JS::UniqueChars chars = JS_EncodeStringToUTF8(aCx, aStr);
  if (!chars) {
    JS_ClearPendingException(aCx);
    return {};
  }
  const size_t len = strnlen(chars.get(), aMaxBytes);
  return std::string(chars.get(), len);
}

struct BoundedJsonSink {
  std::string out;
  bool truncated = false;
};

bool JsonWriteUtf16ToUtf8Callback(const char16_t* aBuf, uint32_t aLen,
                                  void* aData) {
  auto* sink = static_cast<BoundedJsonSink*>(aData);
  if (!sink || !aBuf || aLen == 0) {
    return true;
  }
  constexpr size_t kMaxSerialized = 256u * 1024u;
  for (uint32_t i = 0; i < aLen; ++i) {
    uint32_t cp = static_cast<uint32_t>(aBuf[i]);
    if (cp >= 0xD800u && cp <= 0xDBFFu && (i + 1u) < aLen) {
      const uint32_t lo = static_cast<uint32_t>(aBuf[i + 1u]);
      if (lo >= 0xDC00u && lo <= 0xDFFFu) {
        cp = 0x10000u + (((cp - 0xD800u) << 10u) | (lo - 0xDC00u));
        ++i;
      }
    }
    const size_t need =
        (cp < 0x80u) ? 1u : (cp < 0x800u ? 2u : (cp < 0x10000u ? 3u : 4u));
    if (sink->out.size() + need > kMaxSerialized) {
      sink->truncated = true;
      return false;
    }
    if (cp < 0x80u) {
      sink->out.push_back(static_cast<char>(cp));
    } else if (cp < 0x800u) {
      sink->out.push_back(static_cast<char>(0xC0u | (cp >> 6u)));
      sink->out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else if (cp < 0x10000u) {
      sink->out.push_back(static_cast<char>(0xE0u | (cp >> 12u)));
      sink->out.push_back(static_cast<char>(0x80u | ((cp >> 6u) & 0x3Fu)));
      sink->out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else {
      sink->out.push_back(static_cast<char>(0xF0u | (cp >> 18u)));
      sink->out.push_back(static_cast<char>(0x80u | ((cp >> 12u) & 0x3Fu)));
      sink->out.push_back(static_cast<char>(0x80u | ((cp >> 6u) & 0x3Fu)));
      sink->out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    }
  }
  return true;
}

std::string CaptureLiveFramesJson(JSContext* aCx, uint32_t aMaxFrames) {
  if (!aCx) {
    return "[]";
  }
  JS::Realm* realm = JS::GetCurrentRealmOrNull(aCx);
  JSPrincipals* principals = realm ? JS::GetRealmPrincipals(realm) : nullptr;
  if (!principals) {
    return "[]";
  }
  const uint32_t cap = aMaxFrames == 0 ? 32u : (aMaxFrames > 128u ? 128u : aMaxFrames);
  JS::Rooted<JSObject*> stack(aCx);
  if (!JS::CaptureCurrentStack(aCx, &stack, JS::StackCapture(JS::MaxFrames(cap))) ||
      !stack) {
    JS_ClearPendingException(aCx);
    return "[]";
  }
  std::string out = "[";
  JS::Rooted<JSObject*> cur(aCx, stack);
  bool first = true;
  uint32_t count = 0;
  while (cur && count < cap) {
    JS::Rooted<JSString*> source(aCx);
    JS::Rooted<JSString*> funcName(aCx);
    uint32_t line = 0;
    JS::TaggedColumnNumberOneOrigin col;
    (void)JS::GetSavedFrameSource(aCx, principals, cur, &source);
    (void)JS::GetSavedFrameFunctionDisplayName(aCx, principals, cur, &funcName);
    (void)JS::GetSavedFrameLine(aCx, principals, cur, &line);
    (void)JS::GetSavedFrameColumn(aCx, principals, cur, &col);

    const std::string fnStr =
        funcName ? EncodeJsStringUtf8(aCx, funcName, 128u) : "<anonymous>";
    const std::string srcStr =
        source ? EncodeJsStringUtf8(aCx, source, 256u) : "<unknown>";
    if (!first) {
      out.push_back(',');
    }
    first = false;
    out += "{\"function_name\":\"";
    out += EscapeJsonString(fnStr, 128u);
    out += "\",\"url\":\"";
    out += EscapeJsonString(srcStr, 256u);
    out += "\",\"line\":";
    out += std::to_string(line);
    out += ",\"column\":";
    out += std::to_string(col.oneOriginValue());
    out += ",\"locals_preview\":{}}";

    JS::Rooted<JSObject*> parent(aCx);
    if (JS::GetSavedFrameParent(aCx, principals, cur, &parent) !=
        JS::SavedFrameResult::Ok) {
      break;
    }
    cur = parent;
    ++count;
  }
  JS_ClearPendingException(aCx);
  out.push_back(']');
  return out;
}

void OnSpiderMonkeyRuntimeSite(EventCategory aCategory, EventType aType,
                               uint32_t aSiteId, const char* aOpName) noexcept {
  RefPtr<FoxTraceChild> child = FoxTraceChild::GetSingleton();
  if (!child) {
    return;
  }
  EventRecord rec{};
  rec.header.category = static_cast<uint16_t>(aCategory);
  rec.header.event_type = static_cast<uint16_t>(aType);
  rec.header.site_id = aSiteId;
  rec.header.invocation_id = CurrentInvocationId();
  if (aOpName && aOpName[0] != '\0') {
    const std::string scriptUrl = CaptureTopCallerScriptUrl(nullptr);
    FormatOpAndScriptPayload(*child, rec, std::string_view(aOpName), scriptUrl,
                             /*aAllowUrlIntern=*/true);
  }
  child->EmitEvent(rec);
}

void OnSpiderMonkeyScriptCompiled(const char* aOriginKind, const char* aUrl,
                                  const uint8_t* aUtf8Bytes,
                                  size_t aLen) noexcept {
  RefPtr<FoxTraceChild> child = FoxTraceChild::GetSingleton();
  if (!child) {
    return;
  }
  const std::string_view origin =
      (aOriginKind && aOriginKind[0] != '\0') ? aOriginKind : "script";
  const std::string_view url = (aUrl && aUrl[0] != '\0') ? aUrl : "<inline>";
  const ArtifactKind kind = (origin == "worker")
                                ? ArtifactKind::WorkerJavaScript
                                : ArtifactKind::JavaScript;
  EventRecord rec{};
  rec.header.category = static_cast<uint16_t>(EventCategory::Runtime);
  rec.header.event_type = static_cast<uint16_t>(EventType::ScriptCompiled);
  rec.header.invocation_id = CurrentInvocationId();
  rec.header.decoded_body_length = static_cast<int64_t>(aLen);
  const uint64_t artId = (aUtf8Bytes && aLen > 0)
                             ? child->SubmitRuntimeSource(
                                   kind, 0, origin, url, aUtf8Bytes, aLen)
                             : 0u;
  rec.header.artifact_id = artId;
  std::string summary = "{\"origin\":\"";
  summary += EscapeJsonString(origin, 24u);
  summary += "\",\"url\":\"";
  summary += EscapeJsonString(url, 80u);
  summary += "\"}";
  SetInlineUtf8(rec, summary);
  child->EmitEvent(rec);
}

void OnSpiderMonkeyWasmCompiled(const char* aUrl, const uint8_t* aWasmBytes,
                                size_t aLen) noexcept {
  RefPtr<FoxTraceChild> child = FoxTraceChild::GetSingleton();
  if (!child) {
    return;
  }
  const std::string_view url = (aUrl && aUrl[0] != '\0') ? aUrl : "<wasm>";
  EventRecord rec{};
  rec.header.category = static_cast<uint16_t>(EventCategory::Wasm);
  rec.header.event_type = static_cast<uint16_t>(EventType::WasmModuleCompiled);
  rec.header.invocation_id = CurrentInvocationId();
  rec.header.decoded_body_length = static_cast<int64_t>(aLen);
  const uint64_t artId =
      (aWasmBytes && aLen > 0)
          ? child->SubmitRuntimeSource(ArtifactKind::Wasm, 0, "wasm", url,
                                       aWasmBytes, aLen)
          : 0u;
  rec.header.artifact_id = artId;
  SetInlineUtf8(rec, url);
  child->EmitEvent(rec);
}

// M3: Wasm Baseline br_table (aKind==0) / call_indirect (aKind==1) observation.
// Inline JSON is strictly kept <= 128 bytes so foxtrace-backend parses valid
// JSON with zero truncation.
void OnSpiderMonkeyWasmDispatch(uint8_t aKind, const char* aModuleSha256,
                                uint32_t aFuncIndex, uint32_t aBytecodeOffset,
                                int64_t aArmSelector, uint32_t aTableIndex,
                                uint32_t aSlotIndex,
                                uint32_t aCalleeFuncIndex) noexcept {
  RefPtr<FoxTraceChild> child = FoxTraceChild::GetSingleton();
  if (!child) {
    return;
  }
  EventRecord rec{};
  rec.header.category = static_cast<uint16_t>(EventCategory::Vm);
  rec.header.event_type =
      static_cast<uint16_t>(EventType::WasmDispatchObservation);
  rec.header.site_id = aBytecodeOffset;
  rec.header.invocation_id = CurrentInvocationId();

  char buf[160];
  int n = 0;
  const char* hash =
      (aModuleSha256 && aModuleSha256[0] != '\0') ? aModuleSha256 : "";
  if (aKind == 0u) {
    if (hash[0] != '\0') {
      n = std::snprintf(
          buf, sizeof(buf),
          "{\"module_hash\":\"%.64s\",\"func_index\":%u,\"arm_selector\":%lld}",
          hash, static_cast<unsigned>(aFuncIndex),
          static_cast<long long>(aArmSelector));
    }
    if (n <= 0 || static_cast<size_t>(n) > kInlinePayloadSize) {
      n = std::snprintf(
          buf, sizeof(buf),
          "{\"dispatch_kind\":\"br_table\",\"func_index\":%u,"
          "\"bytecode_offset\":%u,\"arm_selector\":%lld}",
          static_cast<unsigned>(aFuncIndex),
          static_cast<unsigned>(aBytecodeOffset),
          static_cast<long long>(aArmSelector));
    }
  } else {
    if (hash[0] != '\0') {
      if (aCalleeFuncIndex != UINT32_MAX) {
        n = std::snprintf(
            buf, sizeof(buf),
            "{\"module_hash\":\"%.64s\",\"slot_index\":%u,"
            "\"callee_func_index\":%u}",
            hash, static_cast<unsigned>(aSlotIndex),
            static_cast<unsigned>(aCalleeFuncIndex));
      } else {
        n = std::snprintf(
            buf, sizeof(buf),
            "{\"module_hash\":\"%.64s\",\"table_index\":%u,\"slot_index\":%u}",
            hash, static_cast<unsigned>(aTableIndex),
            static_cast<unsigned>(aSlotIndex));
      }
    }
    if (n <= 0 || static_cast<size_t>(n) > kInlinePayloadSize) {
      if (aCalleeFuncIndex != UINT32_MAX) {
        n = std::snprintf(
            buf, sizeof(buf),
            "{\"dispatch_kind\":\"call_indirect\",\"table_index\":%u,"
            "\"slot_index\":%u,\"callee_func_index\":%u}",
            static_cast<unsigned>(aTableIndex),
            static_cast<unsigned>(aSlotIndex),
            static_cast<unsigned>(aCalleeFuncIndex));
      } else {
        n = std::snprintf(
            buf, sizeof(buf),
            "{\"dispatch_kind\":\"call_indirect\",\"func_index\":%u,"
            "\"table_index\":%u,\"slot_index\":%u}",
            static_cast<unsigned>(aFuncIndex),
            static_cast<unsigned>(aTableIndex),
            static_cast<unsigned>(aSlotIndex));
      }
    }
  }
  if (n > 0 && static_cast<size_t>(n) <= kInlinePayloadSize) {
    SetInlineUtf8(rec, std::string_view(buf, static_cast<size_t>(n)));
  }
  child->EmitEvent(rec);
}

void OnSpiderMonkeyWasmTrap(const char* aModuleSha256, uint32_t aFuncIndex,
                            uint32_t aBytecodeOffset,
                            const char* aTrapName) noexcept {
  RefPtr<FoxTraceChild> child = FoxTraceChild::GetSingleton();
  if (!child) {
    return;
  }
  EventRecord rec{};
  rec.header.category = static_cast<uint16_t>(EventCategory::Vm);
  rec.header.event_type =
      static_cast<uint16_t>(EventType::WasmExecutionOutcome);
  rec.header.site_id = aBytecodeOffset;
  rec.header.invocation_id = CurrentInvocationId();
  const char* trap = (aTrapName && aTrapName[0] != '\0') ? aTrapName : "trap";
  char buf[160];
  int n = 0;
  if (aModuleSha256 && aModuleSha256[0] != '\0') {
    n = std::snprintf(
        buf, sizeof(buf),
        "{\"module_hash\":\"%.64s\",\"func_index\":%u,\"trap\":\"%.16s\"}",
        aModuleSha256, static_cast<unsigned>(aFuncIndex), trap);
  }
  if (n <= 0 || static_cast<size_t>(n) > kInlinePayloadSize) {
    n = std::snprintf(
        buf, sizeof(buf),
        "{\"func_index\":%u,\"bytecode_offset\":%u,\"trap\":\"%.24s\"}",
        static_cast<unsigned>(aFuncIndex),
        static_cast<unsigned>(aBytecodeOffset), trap);
  }
  if (n > 0 && static_cast<size_t>(n) <= kInlinePayloadSize) {
    SetInlineUtf8(rec, std::string_view(buf, static_cast<size_t>(n)));
  }
  child->EmitEvent(rec);
}

void OnSpiderMonkeyJsDispatch(uint32_t aSiteId, const char* aScriptSha256,
                              const char* aUrl, uint32_t aBytecodeOffset,
                              int32_t aDiscriminant) noexcept {
  RefPtr<FoxTraceChild> child = FoxTraceChild::GetSingleton();
  if (!child) {
    return;
  }
  EventRecord rec{};
  rec.header.category = static_cast<uint16_t>(EventCategory::Vm);
  rec.header.event_type =
      static_cast<uint16_t>(EventType::JsDispatchObservation);
  rec.header.site_id = aSiteId;
  rec.header.invocation_id = CurrentInvocationId();
  char buf[160];
  int n = 0;
  if (aScriptSha256 && aScriptSha256[0] != '\0') {
    n = std::snprintf(
        buf, sizeof(buf),
        "{\"module_hash\":\"%.64s\",\"bytecode_offset\":%u,"
        "\"arm_selector\":%d}",
        aScriptSha256, static_cast<unsigned>(aBytecodeOffset),
        static_cast<int>(aDiscriminant));
  } else {
    const std::string escUrl =
        EscapeJsonString(aUrl ? std::string_view(aUrl) : "<js>", 40u);
    n = std::snprintf(
        buf, sizeof(buf),
        "{\"script_url\":\"%s\",\"bytecode_offset\":%u,\"arm_selector\":%d}",
        escUrl.c_str(), static_cast<unsigned>(aBytecodeOffset),
        static_cast<int>(aDiscriminant));
  }
  if (n <= 0 || static_cast<size_t>(n) > kInlinePayloadSize) {
    n = std::snprintf(
        buf, sizeof(buf), "{\"bytecode_offset\":%u,\"arm_selector\":%d}",
        static_cast<unsigned>(aBytecodeOffset),
        static_cast<int>(aDiscriminant));
  }
  if (n > 0 && static_cast<size_t>(n) <= kInlinePayloadSize) {
    SetInlineUtf8(rec, std::string_view(buf, static_cast<size_t>(n)));
  }
  child->EmitEvent(rec);
}

void OnSpiderMonkeyJsInvocation(uint8_t aKind, uint64_t aInvocationId,
                                uint64_t aRequestId,
                                const char* aLabel) noexcept {
  if ((aKind == 0u || aKind == 1u) && aLabel &&
      IsBrowserInternalUrl(std::string_view(aLabel))) {
    return;
  }
  RefPtr<FoxTraceChild> child = FoxTraceChild::GetSingleton();
  if (!child || aInvocationId == 0) {
    return;
  }
  EventRecord rec{};
  rec.header.category = static_cast<uint16_t>(EventCategory::Vm);
  if (aKind == 0u) {
    rec.header.event_type = static_cast<uint16_t>(EventType::JsInvocationStart);
  } else if (aKind == 1u) {
    rec.header.event_type =
        static_cast<uint16_t>(EventType::JsInvocationSettle);
  } else {
    rec.header.event_type =
        static_cast<uint16_t>(EventType::JsInvocationRequest);
  }
  rec.header.invocation_id = aInvocationId;
  rec.header.request_id = aRequestId;
  if (aLabel && aLabel[0] != '\0') {
    const std::string_view label(aLabel);
    constexpr size_t kUrlJsonOverhead = 17u;  // {"script_url":""}
    constexpr size_t kMaxInlineRaw = 96u;
    const std::string_view prefix = TruncateUtf8View(label, kMaxInlineRaw);
    bool escTruncated = false;
    const std::string esc = EscapeJsonToFit(
        prefix, kInlinePayloadSize - kUrlJsonOverhead, &escTruncated);
    if (label.size() > kMaxInlineRaw || escTruncated) {
      rec.header.artifact_id = child->InternScriptUrlArtifact(label);
    }
    std::string payload = "{\"script_url\":\"";
    payload += esc;
    payload += "\"}";
    SetInlineUtf8(rec, payload);
  }
  child->EmitEvent(rec);
}

void OnSpiderMonkeyRecordingChunk(uint16_t aChunkKind, uint32_t aSiteId,
                                  uint64_t aInvocationId,
                                  const uint8_t* aPayload,
                                  uint32_t aPayloadLen) noexcept {
  RefPtr<FoxTraceChild> child = FoxTraceChild::GetSingleton();
  if (!child) {
    return;
  }
  child->SubmitRecordingChunk(static_cast<RecordingChunkKind>(aChunkKind),
                              aSiteId, aInvocationId, aPayload, aPayloadLen);
}

void OnSpiderMonkeyDebuggerCheck(JSContext* aCx, const char* aScriptSha256,
                                 const char* aUrl, uint32_t aLine,
                                 uint32_t aColumn,
                                 bool aIsDebuggerStmt) noexcept {
  RefPtr<FoxTraceChild> child = FoxTraceChild::GetSingleton();
  if (!child) {
    return;
  }
  child->CheckAndPauseIfNeeded(aCx, aScriptSha256, aUrl, aLine, aColumn,
                               aIsDebuggerStmt);
}

void OnSpiderMonkeyJsDispatchSample(const char* aScriptSha256, const char* aUrl,
                                    const JsDispatchSample* aSample) noexcept {
  if (!aSample) {
    return;
  }
  RefPtr<FoxTraceChild> child = FoxTraceChild::GetSingleton();
  if (!child) {
    return;
  }
  child->EmitJsDispatchSample(aScriptSha256, aUrl, *aSample);
}

void OnSpiderMonkeySelfReflectionProbe(
    uint8_t aProbeKind, const char* aTargetSha256, uint32_t aTargetStart,
    uint32_t aTargetEnd, const char* aCallerSha256, uint32_t aCallerOffset,
    bool aHasNewlines, const char* aTargetName,
    const char* aCallerUrl) noexcept {
  if (aCallerUrl && IsBrowserInternalUrl(std::string_view(aCallerUrl))) {
    return;
  }
  RefPtr<FoxTraceChild> child = FoxTraceChild::GetSingleton();
  if (!child) {
    return;
  }
  child->EmitSelfReflectionProbe(aProbeKind, aTargetSha256, aTargetStart,
                                 aTargetEnd, aCallerSha256, aCallerOffset,
                                 aHasNewlines, aTargetName, aCallerUrl);
}

void OnSpiderMonkeyDynamicCodeEvaluated(
    const char* aChildSha256, const char* aParentSha256, uint32_t aParentOffset,
    bool aIsIndirectEval, const char* aIntroKind,
    const char* aParentUrl) noexcept {
  if (aParentUrl && IsBrowserInternalUrl(std::string_view(aParentUrl))) {
    return;
  }
  RefPtr<FoxTraceChild> child = FoxTraceChild::GetSingleton();
  if (!child) {
    return;
  }
  child->EmitDynamicCodeEvaluated(aChildSha256, aParentSha256, aParentOffset,
                                  aIsIndirectEval, aIntroKind, aParentUrl);
}

void OnSpiderMonkeyMonomorphicCallValue(const char* aScriptSha256,
                                        const char* aUrl,
                                        uint32_t aBytecodeOffset,
                                        const char* aUtf8Value,
                                        uint32_t aValueLen) noexcept {
  if (aUrl && IsBrowserInternalUrl(std::string_view(aUrl))) {
    return;
  }
  RefPtr<FoxTraceChild> child = FoxTraceChild::GetSingleton();
  if (!child) {
    return;
  }
  child->RecordMonomorphicCallValue(aScriptSha256, aUrl, aBytecodeOffset,
                                    aUtf8Value, aValueLen);
}

void AppendObservedValueJson(std::string& aOut,
                             const JsObservedValue& aVal) {
  switch (aVal.tag) {
    case JsValueTag::Int32:
      aOut += std::to_string(aVal.int_val);
      return;
    case JsValueTag::Double: {
      if (!std::isfinite(aVal.double_val)) {
        if (std::isnan(aVal.double_val)) {
          aOut += "\"NaN\"";
        } else {
          aOut += aVal.double_val > 0 ? "\"Infinity\"" : "\"-Infinity\"";
        }
        return;
      }
      char numBuf[48];
      const int n = std::snprintf(numBuf, sizeof(numBuf), "%.17g",
                                  aVal.double_val);
      if (n > 0 && static_cast<size_t>(n) < sizeof(numBuf)) {
        aOut.append(numBuf, static_cast<size_t>(n));
      } else {
        aOut += "0";
      }
      return;
    }
    case JsValueTag::Boolean:
      aOut += (aVal.int_val != 0) ? "true" : "false";
      return;
    case JsValueTag::Null:
      aOut += "null";
      return;
    case JsValueTag::Undefined:
      aOut += "\"<undefined>\"";
      return;
    case JsValueTag::String: {
      const size_t len = aVal.str_len <= sizeof(aVal.str_preview)
                             ? static_cast<size_t>(aVal.str_len)
                             : sizeof(aVal.str_preview);
      aOut.push_back('"');
      aOut += EscapeJsonString(std::string_view(aVal.str_preview, len),
                               sizeof(aVal.str_preview));
      aOut.push_back('"');
      return;
    }
    case JsValueTag::Object:
      aOut += "\"<object>\"";
      return;
    case JsValueTag::BigInt:
      aOut += "\"<bigint>\"";
      return;
    case JsValueTag::Symbol:
      aOut += "\"<symbol>\"";
      return;
    case JsValueTag::Magic:
      aOut += "\"<tdz>\"";
      return;
    case JsValueTag::Missing:
    default:
      aOut += "\"<oob>\"";
      return;
  }
}

}  // namespace

FoxTraceChild::FoxTraceChild() : mProcessId(CurrentProcessId()) {}

FoxTraceChild::~FoxTraceChild() {
  std::lock_guard<std::mutex> lock(gSingletonMutex);
  if (gSingletonRaw == this) {
    gSingletonRaw = nullptr;
  }
}

/* static */
RefPtr<FoxTraceChild> FoxTraceChild::GetSingleton() {
  std::lock_guard<std::mutex> lock(gSingletonMutex);
  if (!gSingletonRaw || !gSingletonRaw->mActorAlive.load(std::memory_order_acquire)) {
    return nullptr;
  }
  return RefPtr<FoxTraceChild>(gSingletonRaw);
}

/* static */
uint64_t FoxTraceChild::AllocateArtifactId() noexcept {
  const uint64_t pidPart = static_cast<uint64_t>(CurrentProcessId()) << 32u;
  const uint64_t localPart = static_cast<uint64_t>(
      gArtifactLocalSeq.fetch_add(1, std::memory_order_relaxed));
  return pidPart | (localPart == 0 ? 1u : localPart);
}

void FoxTraceChild::InitializeOnMainThread() {
  mMainThread = GetCurrentSerialEventTarget();
  mProcessId = CurrentProcessId();

  auto handle = mozilla::ipc::shared_memory::Create(sizeof(SharedRingBuffer));
  if (!handle) {
    return;
  }

  auto parentHandle = handle.Clone();
  if (!parentHandle) {
    return;
  }

  auto mapping = handle.Map();
  if (!mapping || mapping.Size() < sizeof(SharedRingBuffer)) {
    return;
  }

  SharedRingBuffer* ring = SharedRingBuffer::InitializeInPlace(
      mapping.Address(), mapping.Size(),
      gSessionId.load(std::memory_order_relaxed), mProcessId, mStreamId);
  if (!ring) {
    return;
  }

  mRingMapping = std::move(mapping);
  mRing.store(ring, std::memory_order_release);
  mActorAlive.store(true, std::memory_order_release);

  {
    std::lock_guard<std::mutex> lock(gSingletonMutex);
    gSingletonRaw = this;
  }

  InstallPolicyRegistryHooks();
  RegisterSpiderMonkeyHooks(&OnSpiderMonkeyRuntimeSite,
                            &OnSpiderMonkeyScriptCompiled,
                            &OnSpiderMonkeyWasmCompiled);
  RegisterSpiderMonkeyM3M4Hooks(
      &OnSpiderMonkeyWasmDispatch, &OnSpiderMonkeyWasmTrap,
      &OnSpiderMonkeyJsDispatch, &OnSpiderMonkeyJsInvocation,
      &OnSpiderMonkeyRecordingChunk, &OnSpiderMonkeyDebuggerCheck);
  RegisterSpiderMonkeyWp4Hooks(
      &OnSpiderMonkeyJsDispatchSample, &OnSpiderMonkeySelfReflectionProbe,
      &OnSpiderMonkeyDynamicCodeEvaluated,
      &OnSpiderMonkeyMonomorphicCallValue);

  (void)SendAttachRingBuffer(mStreamId, std::move(parentHandle),
                             static_cast<uint64_t>(sizeof(SharedRingBuffer)));
}

void FoxTraceChild::FlushAndEndStream() {
  // Always auto-resume any paused M4 debugger loop on flush/shutdown.
  mDebugResumeRequested.store(true, std::memory_order_release);
  if (mStreamEndSent.exchange(true, std::memory_order_acq_rel)) {
    return;
  }

  SharedRingBuffer* ring = mRing.load(std::memory_order_acquire);
  if (!ring || !mActorAlive.load(std::memory_order_acquire)) {
    return;
  }

  const SessionPolicy snap = LoadPolicyAcquire();
  uint64_t firstSeq = 0;
  uint64_t lastSeq = 0;
  uint64_t dropped = 0;
  ring->SnapshotLedger(firstSeq, lastSeq, dropped);

  FoxTraceStreamLedger ledger{};
  ledger.processId() = mProcessId;
  ledger.streamId() = mStreamId;
  ledger.sessionId() = snap.session_id;
  ledger.firstSeq() = firstSeq;
  ledger.lastSeq() = lastSeq;
  ledger.droppedCount() = dropped;
  ledger.refusedCount() = 0;

  if (NS_IsMainThread()) {
    (void)SendWakeDrain(mStreamId);
    (void)SendStreamEnded(ledger);
  } else if (mMainThread) {
    RefPtr<FoxTraceChild> self = this;
    mMainThread->Dispatch(NS_NewRunnableFunction(
        "FoxTraceChild::FlushAndEndStream", [self, ledger]() {
          if (self->mActorAlive.load(std::memory_order_acquire)) {
            (void)self->SendWakeDrain(self->mStreamId);
            (void)self->SendStreamEnded(ledger);
          }
        }));
  }
}

bool FoxTraceChild::EmitEvent(EventRecord& aRecord) noexcept {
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

  SharedRingBuffer* ring = mRing.load(std::memory_order_acquire);
  if (!ring) {
    return false;
  }

  aRecord.header.protocol_version = kProtocolVersion;
  aRecord.header.header_size = static_cast<uint16_t>(kEventHeaderSize);
  aRecord.header.session_id = policy.session_id;
  aRecord.header.process_id = mProcessId;
  aRecord.header.thread_id = CurrentThreadId();
  aRecord.header.stream_id = mStreamId;
  aRecord.header.monotonic_time_ns = nowNs;

  bool shouldWake = false;
  if (ring->TryPush(aRecord, &shouldWake) != PushResult::Ok) {
    return false;
  }
  if (shouldWake) {
    DispatchWakeDrain();
  }
  return true;
}

void FoxTraceChild::DispatchWakeDrain() {
  if (!mActorAlive.load(std::memory_order_acquire)) {
    return;
  }
  if (NS_IsMainThread()) {
    (void)SendWakeDrain(mStreamId);
    return;
  }
  if (mMainThread) {
    RefPtr<FoxTraceChild> self = this;
    mMainThread->Dispatch(
        NS_NewRunnableFunction("FoxTraceChild::WakeDrain", [self]() {
          if (self->mActorAlive.load(std::memory_order_acquire)) {
            (void)self->SendWakeDrain(self->mStreamId);
          }
        }));
  }
}

bool FoxTraceChild::TryReserveArtifactCredits(size_t aBytes) noexcept {
  if (aBytes > kMaxInFlightArtifactBytes) {
    return false;
  }
  size_t current = mInFlightArtifactBytes.load(std::memory_order_relaxed);
  for (;;) {
    if (aBytes > kMaxInFlightArtifactBytes - current) {
      return false;
    }
    if (mInFlightArtifactBytes.compare_exchange_weak(
            current, current + aBytes, std::memory_order_acq_rel,
            std::memory_order_relaxed)) {
      return true;
    }
  }
}

void FoxTraceChild::ReleaseArtifactCredits(size_t aBytes) noexcept {
  mInFlightArtifactBytes.fetch_sub(aBytes, std::memory_order_release);
}

bool FoxTraceChild::SubmitArtifact(ArtifactKind aKind, uint64_t aArtifactId,
                                   uint64_t aCreatorEventId,
                                   uint64_t aRequestId,
                                   std::string_view aMetaJson,
                                   const uint8_t* aData, size_t aLen) noexcept {
  if (!mActorAlive.load(std::memory_order_acquire) ||
      !IsAnyCategoryActive()) {
    return false;
  }
  if (aLen > kMaxArtifactBytes || aMetaJson.size() > kMaxArtifactMetaBytes) {
    return false;
  }
  if (IsMetadataOnly() && (aKind == ArtifactKind::HttpRequestBody ||
                           aKind == ArtifactKind::HttpResponseBody ||
                           aKind == ArtifactKind::CanvasDataUrl ||
                           aKind == ArtifactKind::WebSocketPayload)) {
    return false;
  }
  if (aLen > 0 && !aData) {
    return false;
  }

  const size_t creditBytes = aLen + aMetaJson.size();
  if (!TryReserveArtifactCredits(creditBytes)) {
    return false;
  }

  std::vector<uint8_t> ownedBody;
  if (aLen > 0) {
    ownedBody.assign(aData, aData + aLen);
  }
  std::string ownedMeta(aMetaJson.data(), aMetaJson.size());

  auto sendChunks = [self = RefPtr<FoxTraceChild>(this), aKind, aArtifactId,
                     aCreatorEventId, aRequestId, ownedMeta = std::move(ownedMeta),
                     ownedBody = std::move(ownedBody), creditBytes]() mutable {
    if (self->mActorAlive.load(std::memory_order_acquire)) {
      const size_t total = ownedBody.size();
      size_t offset = 0;
      bool first = true;
      do {
        const size_t remaining = total - offset;
        const size_t slice = remaining < kArtifactChunkBytes
                                 ? remaining
                                 : kArtifactChunkBytes;
        const bool isFinal = (offset + slice) >= total;

        FoxTraceArtifactChunk chunk{};
        chunk.artifactId() = aArtifactId;
        chunk.creatorEventId() = aCreatorEventId;
        chunk.requestId() = aRequestId;
        chunk.kind() = static_cast<uint16_t>(aKind);
        chunk.flags() = 0;
        chunk.declaredLen() = static_cast<uint64_t>(total);
        chunk.chunkOffset() = static_cast<uint64_t>(offset);
        chunk.isFinal() = isFinal;
        if (first) {
          chunk.metaJson().Assign(ownedMeta.data(), ownedMeta.size());
          first = false;
        }
        if (slice > 0) {
          chunk.data().AppendElements(ownedBody.data() + offset, slice);
        }
        (void)self->SendSubmitArtifactChunk(chunk);
        offset += slice;
      } while (offset < total);
    }
    self->ReleaseArtifactCredits(creditBytes);
  };

  if (NS_IsMainThread()) {
    sendChunks();
  } else if (mMainThread) {
    mMainThread->Dispatch(NS_NewRunnableFunction(
        "FoxTraceChild::SubmitArtifact", std::move(sendChunks)));
  } else {
    ReleaseArtifactCredits(creditBytes);
    return false;
  }
  return true;
}

void FoxTraceChild::SubmitRecordingChunk(RecordingChunkKind aKind,
                                         uint32_t aSiteId,
                                         uint64_t aInvocationId,
                                         const uint8_t* aPayload,
                                         uint32_t aPayloadLen) noexcept {
  if (!IsRecordingActive() || !mActorAlive.load(std::memory_order_acquire) ||
      aPayloadLen > kMaxRecordingChunkBytes) {
    return;
  }
  const uint64_t nowNs = MonotonicTimeNs();
  nsTArray<uint8_t> bytes;
  if (aPayload && aPayloadLen > 0) {
    bytes.AppendElements(aPayload, aPayloadLen);
  }
  const uint16_t rawKind = static_cast<uint16_t>(aKind);
  if (NS_IsMainThread()) {
    (void)SendSubmitRecordingChunk(rawKind, aSiteId, aInvocationId, nowNs,
                                   bytes);
  } else if (mMainThread) {
    RefPtr<FoxTraceChild> self = this;
    mMainThread->Dispatch(NS_NewRunnableFunction(
        "FoxTraceChild::SubmitRecordingChunk",
        [self, rawKind, aSiteId, aInvocationId, nowNs,
         bytes = std::move(bytes)]() {
          if (self->mActorAlive.load(std::memory_order_acquire)) {
            (void)self->SendSubmitRecordingChunk(rawKind, aSiteId,
                                                 aInvocationId, nowNs, bytes);
          }
        }));
  }
}

uint64_t FoxTraceChild::SubmitRuntimeSource(ArtifactKind aKind,
                                            uint64_t aCreatorEventId,
                                            std::string_view aOriginKind,
                                            std::string_view aUrl,
                                            const uint8_t* aBytes,
                                            size_t aLen) noexcept {
  if (!aBytes || aLen == 0) {
    return 0;
  }
  const uint64_t artifactId = AllocateArtifactId();
  std::string meta = "{\"origin\":\"";
  meta += EscapeJsonString(aOriginKind, 64u);
  meta += "\",\"url\":\"";
  meta += EscapeJsonString(aUrl, 2048u);
  meta += "\"}";
  if (!SubmitArtifact(aKind, artifactId, aCreatorEventId, 0, meta, aBytes,
                      aLen)) {
    return 0;
  }
  return artifactId;
}

uint64_t FoxTraceChild::SubmitCanvasDataUrl(
    uint64_t aArtifactId, uint64_t aCreatorEventId, uint32_t aWidth,
    uint32_t aHeight, std::string_view aDataBytes, bool aIsPng,
    std::string_view aScriptUrl) noexcept {
  if (!ShouldCaptureCanvasImages() || aDataBytes.empty()) {
    return 0u;
  }
  const uint64_t artifactId =
      aArtifactId != 0u ? aArtifactId : AllocateArtifactId();
  std::string meta = "{\"content_type\":\"";
  meta += aIsPng ? "image/png" : "application/octet-stream";
  meta += "\",\"width\":";
  meta += std::to_string(aWidth);
  meta += ",\"height\":";
  meta += std::to_string(aHeight);
  if (!aScriptUrl.empty()) {
    meta += ",\"script_url\":\"";
    meta += EscapeJsonString(aScriptUrl, kMaxInternedUrlBytes);
    meta += "\"";
  }
  meta += "}";
  if (!SubmitArtifact(ArtifactKind::CanvasDataUrl, artifactId, aCreatorEventId,
                      0u, meta,
                      reinterpret_cast<const uint8_t*>(aDataBytes.data()),
                      aDataBytes.size())) {
    return 0u;
  }
  return artifactId;
}

uint64_t FoxTraceChild::InternScriptUrlArtifact(
    std::string_view aUrl) noexcept {
  if (aUrl.empty() || !mActorAlive.load(std::memory_order_acquire) ||
      !IsAnyCategoryActive()) {
    return 0u;
  }
  const std::string_view clipped = TruncateUtf8View(aUrl, kMaxInternedUrlBytes);
  if (clipped.empty()) {
    return 0u;
  }
  std::string key(clipped.data(), clipped.size());
  {
    std::lock_guard<std::mutex> lock(mInternedUrlMutex);
    const auto it = mInternedUrlArtifacts.find(key);
    if (it != mInternedUrlArtifacts.end()) {
      return it->second;
    }
    if (mInternedUrlArtifacts.size() >= kMaxInternedUrlArtifacts) {
      return 0u;
    }
  }

  std::string body = "{\"kind\":\"script_url\",\"url\":\"";
  body += EscapeJsonString(clipped, kMaxInternedUrlBytes);
  body += "\"}";

  uint64_t artifactId = 0u;
  {
    std::lock_guard<std::mutex> lock(mInternedUrlMutex);
    const auto it = mInternedUrlArtifacts.find(key);
    if (it != mInternedUrlArtifacts.end()) {
      return it->second;
    }
    if (mInternedUrlArtifacts.size() >= kMaxInternedUrlArtifacts) {
      return 0u;
    }
    artifactId = AllocateArtifactId();
    mInternedUrlArtifacts.emplace(key, artifactId);
  }

  if (!SubmitArtifact(ArtifactKind::Unknown, artifactId, 0u, 0u,
                      "{\"kind\":\"script_url\"}",
                      reinterpret_cast<const uint8_t*>(body.data()),
                      body.size())) {
    std::lock_guard<std::mutex> lock(mInternedUrlMutex);
    const auto it = mInternedUrlArtifacts.find(key);
    if (it != mInternedUrlArtifacts.end() && it->second == artifactId) {
      mInternedUrlArtifacts.erase(it);
    }
    return 0u;
  }
  return artifactId;
}

void FoxTraceChild::EmitCanvasDataUrlCapture(uint32_t aWidth, uint32_t aHeight,
                                             std::string_view aDataBytes,
                                             bool aIsPng,
                                             JSContext* aCx) noexcept {
  if (!IsCategoryActive(EventCategory::Canvas)) {
    return;
  }
  const bool wantArtifact = ShouldCaptureCanvasImages() && !aDataBytes.empty();
  if (!wantArtifact && !ShouldRecordSite<EventCategory::Canvas, 1500u>()) {
    return;
  }

  const uint64_t artId = wantArtifact ? AllocateArtifactId() : 0u;
  const std::string scriptUrl = CaptureTopCallerScriptUrl(aCx);

  EventRecord rec{};
  rec.header.category = static_cast<uint16_t>(EventCategory::Canvas);
  rec.header.event_type = static_cast<uint16_t>(EventType::ApiCall);
  rec.header.site_id = 1500u;
  rec.header.invocation_id = CurrentInvocationId();
  rec.header.artifact_id = artId;
  FormatOpAndScriptPayload(*this, rec, "HTMLCanvasElement.toDataURL", scriptUrl,
                           /*aAllowUrlIntern=*/(artId == 0u));
  (void)EmitEvent(rec);

  if (artId != 0u) {
    (void)SubmitCanvasDataUrl(artId, rec.header.sequence_number, aWidth,
                              aHeight, aDataBytes, aIsPng, scriptUrl);
  }
}

void FoxTraceChild::EmitRequestInitiatorStack(
    uint64_t aRequestId, uint64_t aFrameId, uint32_t aTabId,
    std::string_view aStackSummary, uint64_t aArtifactId,
    uint64_t aInvocationId) noexcept {
  if (!IsCategoryActive(EventCategory::Network)) {
    return;
  }
  const uint64_t invId =
      aInvocationId != 0 ? aInvocationId : CurrentInvocationId();
  EventRecord rec{};
  rec.header.category = static_cast<uint16_t>(EventCategory::Network);
  rec.header.event_type =
      static_cast<uint16_t>(EventType::RequestInitiatorStack);
  rec.header.request_id = aRequestId;
  rec.header.frame_id = aFrameId;
  rec.header.tab_id = aTabId;
  rec.header.invocation_id = invId;
  rec.header.artifact_id = aArtifactId;
  if (!aStackSummary.empty()) {
    SetInlineUtf8(rec, aStackSummary);
  }
  EmitEvent(rec);

  if (invId != 0 && aRequestId != 0 && IsWasmDispatchEnabled()) {
    EventRecord link{};
    link.header.category = static_cast<uint16_t>(EventCategory::Vm);
    link.header.event_type =
        static_cast<uint16_t>(EventType::JsInvocationRequest);
    link.header.request_id = aRequestId;
    link.header.frame_id = aFrameId;
    link.header.tab_id = aTabId;
    link.header.invocation_id = invId;
    EmitEvent(link);
  }
}

/* static */
bool FoxTraceChild::CaptureJsStackSnapshot(
    JSContext* aCx, std::string& aOutSummary, std::string& aOutFramesJson,
    uint64_t& aOutInvocationId) noexcept {
  aOutSummary.clear();
  aOutFramesJson.clear();
  aOutInvocationId = 0;

  if (!aCx || !IsCategoryActive(EventCategory::Network)) {
    return false;
  }
  JS::Realm* realm = JS::GetCurrentRealmOrNull(aCx);
  JSPrincipals* principals = realm ? JS::GetRealmPrincipals(realm) : nullptr;
  if (!principals) {
    return false;
  }

  constexpr uint32_t kMaxStackFrames = 32u;
  constexpr size_t kMaxStackJsonBytes = 32u * 1024u;
  JS::Rooted<JSObject*> stack(aCx);
  if (!JS::CaptureCurrentStack(
          aCx, &stack, JS::StackCapture(JS::MaxFrames(kMaxStackFrames))) ||
      !stack) {
    JS_ClearPendingException(aCx);
    return false;
  }

  aOutInvocationId = CurrentInvocationId();
  aOutSummary.reserve(256u);
  aOutFramesJson = "{\"frames\":[";
  aOutFramesJson.reserve(512u);
  bool firstJsonFrame = true;

  JS::Rooted<JSObject*> cur(aCx, stack);
  uint32_t frameCount = 0;
  while (cur && frameCount < kMaxStackFrames) {
    JS::Rooted<JSString*> source(aCx);
    JS::Rooted<JSString*> funcName(aCx);
    uint32_t line = 0;
    JS::TaggedColumnNumberOneOrigin col;
    (void)JS::GetSavedFrameSource(aCx, principals, cur, &source);
    (void)JS::GetSavedFrameFunctionDisplayName(aCx, principals, cur, &funcName);
    (void)JS::GetSavedFrameLine(aCx, principals, cur, &line);
    (void)JS::GetSavedFrameColumn(aCx, principals, cur, &col);

    const std::string fnStr =
        funcName ? EncodeJsStringUtf8(aCx, funcName, 128u) : std::string();
    const std::string srcStr =
        source ? EncodeJsStringUtf8(aCx, source, 1024u) : std::string();
    const uint32_t colOne = col.oneOriginValue();

    if (aOutSummary.size() < 1024u) {
      if (!aOutSummary.empty()) {
        aOutSummary.push_back('\n');
      }
      if (!fnStr.empty()) {
        aOutSummary.append(fnStr.data(), fnStr.size() < 96u ? fnStr.size() : 96u);
      }
      aOutSummary.push_back('@');
      if (!srcStr.empty()) {
        aOutSummary.append(srcStr.data(),
                           srcStr.size() < 192u ? srcStr.size() : 192u);
      }
      char loc[32];
      const int n = std::snprintf(loc, sizeof(loc), ":%u:%u", line, colOne);
      if (n > 0) {
        aOutSummary.append(loc, static_cast<size_t>(n));
      }
    }

    std::string entry;
    entry.reserve(fnStr.size() + srcStr.size() + 96u);
    if (!firstJsonFrame) {
      entry.push_back(',');
    }
    entry += "{\"function_name\":\"";
    entry += EscapeJsonString(
        fnStr.empty() ? std::string_view("<anonymous>") : std::string_view(fnStr),
        128u);
    entry += "\",\"url\":\"";
    entry += EscapeJsonString(srcStr, 1024u);
    entry += "\",\"line\":";
    entry += std::to_string(line);
    entry += ",\"column\":";
    entry += std::to_string(colOne);
    entry += "}";
    if (aOutFramesJson.size() + entry.size() + 2u <= kMaxStackJsonBytes) {
      aOutFramesJson += entry;
      firstJsonFrame = false;
    }

    JS::Rooted<JSObject*> parent(aCx);
    if (JS::GetSavedFrameParent(aCx, principals, cur, &parent) !=
        JS::SavedFrameResult::Ok) {
      break;
    }
    cur = parent;
    ++frameCount;
  }
  JS_ClearPendingException(aCx);

  if (firstJsonFrame) {
    aOutFramesJson.clear();
  } else {
    aOutFramesJson += "]}";
  }
  return !aOutSummary.empty();
}

/* static */
void FoxTraceChild::EmitCapturedRequestInitiatorStack(
    uint64_t aRequestId, uint64_t aFrameId, uint32_t aTabId,
    uint64_t aInvocationId, std::string_view aStackSummary,
    std::string_view aFramesJson) noexcept {
  if (aStackSummary.empty() || !IsCategoryActive(EventCategory::Network)) {
    return;
  }
  RefPtr<FoxTraceChild> child = GetSingleton();
  if (!child) {
    return;
  }
  uint64_t stackArtId = 0;
  if (aStackSummary.size() > kInlinePayloadSize && !aFramesJson.empty()) {
    const uint64_t candidateId = AllocateArtifactId();
    if (child->SubmitArtifact(
            ArtifactKind::Unknown, candidateId, 0, aRequestId,
            "{\"kind\":\"request_initiator_stack\"}",
            reinterpret_cast<const uint8_t*>(aFramesJson.data()),
            aFramesJson.size())) {
      stackArtId = candidateId;
    }
  }
  child->EmitRequestInitiatorStack(aRequestId, aFrameId, aTabId, aStackSummary,
                                   stackArtId, aInvocationId);
}

/* static */
void FoxTraceChild::CaptureRequestInitiatorStack(JSContext* aCx,
                                                 uint64_t aRequestId,
                                                 uint64_t aFrameId,
                                                 uint32_t aTabId) noexcept {
  std::string summary;
  std::string framesJson;
  uint64_t invocationId = 0;
  if (!CaptureJsStackSnapshot(aCx, summary, framesJson, invocationId)) {
    return;
  }
  EmitCapturedRequestInitiatorStack(aRequestId, aFrameId, aTabId, invocationId,
                                    summary, framesJson);
}

/* static */
void FoxTraceChild::RunDocumentStartScripts(nsPIDOMWindowInner* aInnerWindow,
                                            dom::Document* aDocument) noexcept {
  if (!HasDocumentStartScripts() || !aInnerWindow || !aDocument) {
    return;
  }
  RefPtr<FoxTraceChild> child = GetSingleton();
  if (!child) {
    return;
  }
  nsIPrincipal* principal = aDocument->NodePrincipal();
  if (!principal) {
    return;
  }
  nsAutoCString origin;
  if (NS_FAILED(principal->GetOriginNoSuffix(origin)) || origin.IsEmpty()) {
    return;
  }
  const std::string originStr(origin.BeginReading(), origin.Length());

  std::vector<std::string> sourcesToRun;
  {
    std::lock_guard<std::mutex> lock(child->mDocStartMutex);
    for (const auto& entry : child->mDocStartScripts) {
      if (entry.enabled && !entry.source.empty() && entry.origin == originStr) {
        sourcesToRun.push_back(entry.source);
      }
    }
  }
  if (sourcesToRun.empty()) {
    return;
  }

  mozilla::dom::AutoJSAPI jsapi;
  if (!jsapi.Init(aInnerWindow->AsGlobal())) {
    return;
  }
  JSContext* cx = jsapi.cx();
  for (const auto& src : sourcesToRun) {
    JS::CompileOptions opts(cx);
    opts.setFileAndLine("foxtrace-document-start", 1);
    opts.setIntroductionType(kHiddenDebuggerEvalIntro);
    JS::SourceText<mozilla::Utf8Unit> srcBuf;
    if (!srcBuf.init(cx, src.data(), src.size(),
                     JS::SourceOwnership::Borrowed)) {
      JS_ClearPendingException(cx);
      continue;
    }
    JS::Rooted<JS::Value> rval(cx);
    if (!JS::Evaluate(cx, opts, srcBuf, &rval)) {
      JS_ClearPendingException(cx);
    }
  }
}

void FoxTraceChild::SendControlResult(uint64_t aRequestId, bool aHandled,
                                      bool aOk, std::string_view aErrorCode,
                                      std::string_view aErrorMessage,
                                      std::string_view aPayloadJson) noexcept {
  if (!mActorAlive.load(std::memory_order_acquire)) {
    return;
  }
  nsCString errCode(aErrorCode.data(), aErrorCode.size());
  nsCString errMsg(aErrorMessage.data(), aErrorMessage.size());
  nsCString payload(aPayloadJson.data(), aPayloadJson.size());
  (void)SendControlCommandResult(aRequestId, aHandled, aOk, errCode, errMsg,
                                 payload);
}

std::string FoxTraceChild::BuildDebuggerStateJson(uint32_t aMaxFrames) const {
  (void)aMaxFrames;
  std::lock_guard<std::mutex> lock(mDebugMutex);
  const bool paused = mDebugPaused.load(std::memory_order_acquire);
  std::string out = "{\"state\":\"";
  out += paused ? "paused" : "running";
  out += "\"";
  if (paused) {
    out += ",\"paused_location\":{\"url\":\"";
    out += EscapeJsonString(mPausedUrl, 256u);
    out += "\",\"line\":";
    out += std::to_string(mPausedLine);
    out += ",\"column\":";
    out += std::to_string(mPausedColumn);
    out += ",\"reason\":\"";
    out += EscapeJsonString(mPausedReason.empty() ? "breakpoint" : mPausedReason,
                            32u);
    out += "\"},\"call_frames\":";
    out += mPausedFramesJson.empty() ? "[]" : mPausedFramesJson;
  } else {
    out += ",\"call_frames\":[]";
  }
  out += "}";
  return out;
}

void FoxTraceChild::CheckAndPauseIfNeeded(JSContext* aCx,
                                          const char* aScriptSha256,
                                          const char* aUrl, uint32_t aLine,
                                          uint32_t aColumn,
                                          bool aIsDebuggerStmt) noexcept {
  if (!IsPausingDebuggerEnabled() || !NS_IsMainThread() ||
      mDebugPaused.load(std::memory_order_acquire)) {
    return;
  }

  const std::string curUrl =
      (aUrl && aUrl[0] != '\0') ? std::string(aUrl) : std::string("<inline>");
  const uint8_t stepMode = mDebugStepMode.load(std::memory_order_acquire);
  bool shouldPause = false;
  std::string reason = "breakpoint";

  if (aIsDebuggerStmt) {
    shouldPause = true;
    reason = "debugger_statement";
  } else if (stepMode != static_cast<uint8_t>(DebugStepMode::None)) {
    std::lock_guard<std::mutex> lock(mDebugMutex);
    if (aLine != mLastStepLine || curUrl != mLastStepUrl) {
      shouldPause = true;
      reason = "step";
    }
  }

  if (!shouldPause) {
    std::lock_guard<std::mutex> lock(mDebugMutex);
    for (const auto& bp : mBreakpoints) {
      if (bp.line == aLine && (bp.column == 0 || bp.column == aColumn) &&
          ((aScriptSha256 && aScriptSha256[0] != '\0' &&
            bp.scriptSha256 == aScriptSha256) ||
           bp.scriptSha256 == curUrl)) {
        shouldPause = true;
        reason = "breakpoint";
        break;
      }
    }
  }
  if (!shouldPause) {
    return;
  }

  const std::string framesJson = CaptureLiveFramesJson(aCx, 64u);
  {
    std::lock_guard<std::mutex> lock(mDebugMutex);
    mPausedUrl = curUrl;
    mPausedLine = aLine;
    mPausedColumn = aColumn;
    mLastStepUrl = curUrl;
    mLastStepLine = aLine;
    mPausedReason = reason;
    mPausedFramesJson = framesJson;
  }
  mDebugStepMode.store(static_cast<uint8_t>(DebugStepMode::None),
                       std::memory_order_release);
  gDebugSteppingActive.store(false, std::memory_order_release);
  mDebugResumeRequested.store(false, std::memory_order_release);
  mDebugPaused.store(true, std::memory_order_release);

  // Spin the main-thread XPCOM event loop while paused so IPDL control
  // commands (Status / InspectStack / Resume / Step* / StopAndFlush) execute
  // cleanly without deadlocking the browser.
  while (!mDebugResumeRequested.load(std::memory_order_acquire) &&
         mActorAlive.load(std::memory_order_acquire) &&
         IsPausingDebuggerEnabled()) {
    (void)NS_ProcessNextEvent(nullptr, true);
  }
  mDebugPaused.store(false, std::memory_order_release);
}

void FoxTraceChild::EmitJsDispatchSample(
    const char* aScriptSha256, const char* aUrl,
    const JsDispatchSample& aSample) noexcept {
  if (!IsCategoryActive(EventCategory::Vm)) {
    return;
  }
  EventRecord rec{};
  rec.header.category = static_cast<uint16_t>(EventCategory::Vm);
  rec.header.event_type =
      static_cast<uint16_t>(EventType::JsDispatchObservation);
  rec.header.site_id = aSample.site_id;
  rec.header.invocation_id = CurrentInvocationId();

  const bool hasSha = (aScriptSha256 && aScriptSha256[0] != '\0');
  std::string full;
  full.reserve(256u);
  full.push_back('{');
  if (hasSha) {
    full += "\"module_hash\":\"";
    full.append(aScriptSha256, strnlen(aScriptSha256, 64u));
    full += "\",";
  } else if (aUrl && aUrl[0] != '\0') {
    full += "\"script_url\":\"";
    full += EscapeJsonString(std::string_view(aUrl), 512u);
    full += "\",";
  }
  full += "\"bytecode_offset\":";
  full += std::to_string(aSample.bytecode_offset);
  if (aSample.has_discriminant) {
    full += ",\"arm_selector\":";
    full += std::to_string(aSample.discriminant);
  }
  const uint8_t nLocals = aSample.local_count <= kMaxWatchFrameSlots
                              ? aSample.local_count
                              : static_cast<uint8_t>(kMaxWatchFrameSlots);
  if (nLocals > 0) {
    full += ",\"locals\":{";
    for (uint8_t i = 0; i < nLocals; ++i) {
      if (i > 0) {
        full.push_back(',');
      }
      full.push_back('"');
      full += std::to_string(aSample.locals[i].slot_index);
      full += "\":";
      AppendObservedValueJson(full, aSample.locals[i]);
    }
    full.push_back('}');
  }
  const uint8_t nStack = aSample.stack_count <= kMaxCaptureStackTop
                             ? aSample.stack_count
                             : kMaxCaptureStackTop;
  if (nStack > 0) {
    full += ",\"stack\":[";
    for (uint8_t i = 0; i < nStack; ++i) {
      if (i > 0) {
        full.push_back(',');
      }
      AppendObservedValueJson(full, aSample.stack[i]);
    }
    full.push_back(']');
  }
  full.push_back('}');

  if (full.size() <= kInlinePayloadSize) {
    SetInlineUtf8(rec, full);
  } else {
    const uint64_t artId = AllocateArtifactId();
    if (SubmitArtifact(ArtifactKind::Unknown, artId, 0u, 0u,
                       "{\"kind\":\"js_dispatch_sample\"}",
                       reinterpret_cast<const uint8_t*>(full.data()),
                       full.size())) {
      rec.header.artifact_id = artId;
    }
    char buf[160];
    int n = 0;
    if (hasSha && aSample.has_discriminant) {
      n = std::snprintf(
          buf, sizeof(buf),
          "{\"module_hash\":\"%.64s\",\"bytecode_offset\":%u,"
          "\"arm_selector\":%d}",
          aScriptSha256, static_cast<unsigned>(aSample.bytecode_offset),
          static_cast<int>(aSample.discriminant));
    }
    if ((n <= 0 || static_cast<size_t>(n) > kInlinePayloadSize) && hasSha) {
      n = std::snprintf(
          buf, sizeof(buf),
          "{\"module_hash\":\"%.64s\",\"bytecode_offset\":%u}",
          aScriptSha256, static_cast<unsigned>(aSample.bytecode_offset));
    }
    if (n <= 0 || static_cast<size_t>(n) > kInlinePayloadSize) {
      if (aSample.has_discriminant) {
        n = std::snprintf(
            buf, sizeof(buf),
            "{\"bytecode_offset\":%u,\"arm_selector\":%d}",
            static_cast<unsigned>(aSample.bytecode_offset),
            static_cast<int>(aSample.discriminant));
      } else {
        n = std::snprintf(buf, sizeof(buf), "{\"bytecode_offset\":%u}",
                          static_cast<unsigned>(aSample.bytecode_offset));
      }
    }
    if (n > 0 && static_cast<size_t>(n) <= kInlinePayloadSize) {
      SetInlineUtf8(rec, std::string_view(buf, static_cast<size_t>(n)));
    }
  }
  (void)EmitEvent(rec);
}

void FoxTraceChild::EmitSelfReflectionProbe(
    uint8_t aProbeKind, const char* aTargetSha256, uint32_t aTargetStart,
    uint32_t aTargetEnd, const char* aCallerSha256, uint32_t aCallerOffset,
    bool aHasNewlines, const char* aTargetName,
    const char* aCallerUrl) noexcept {
  if (!IsCategoryActive(EventCategory::Runtime)) {
    return;
  }
  if (aCallerUrl && IsBrowserInternalUrl(std::string_view(aCallerUrl))) {
    return;
  }

  const std::string_view targetSha(
      aTargetSha256 ? aTargetSha256 : "",
      aTargetSha256 ? strnlen(aTargetSha256, 64u) : 0u);
  const std::string_view callerSha(
      aCallerSha256 ? aCallerSha256 : "",
      aCallerSha256 ? strnlen(aCallerSha256, 64u) : 0u);
  const std::string_view targetName(
      aTargetName ? aTargetName : "",
      aTargetName ? strnlen(aTargetName, 64u) : 0u);

  // Bounded dedup prevents tight anti-bot toString()/Error.stack loops from
  // flooding the SHM ring while preserving every unique (target, caller) edge.
  {
    std::string dedupKey;
    dedupKey.reserve(160u);
    dedupKey.push_back(static_cast<char>('0' + (aProbeKind % 10u)));
    dedupKey.push_back('|');
    dedupKey.append(targetSha.data(), targetSha.size());
    dedupKey.push_back('|');
    dedupKey += std::to_string(aTargetStart);
    dedupKey.push_back(':');
    dedupKey += std::to_string(aTargetEnd);
    dedupKey.push_back('|');
    dedupKey.append(callerSha.data(), callerSha.size());
    dedupKey.push_back('|');
    dedupKey += std::to_string(aCallerOffset);
    if (targetSha.empty() && !targetName.empty()) {
      dedupKey.push_back('|');
      dedupKey.append(targetName.data(), targetName.size());
    }
    std::lock_guard<std::mutex> lock(mWp4ProbeMutex);
    if (mSeenSelfReflectionKeys.find(dedupKey) !=
        mSeenSelfReflectionKeys.end()) {
      return;
    }
    if (mSeenSelfReflectionKeys.size() >= kMaxWp4DedupEntries) {
      return;
    }
    mSeenSelfReflectionKeys.insert(std::move(dedupKey));
  }

  const char* probeName = (aProbeKind == 0u)
                              ? "fn_to_string"
                              : (aProbeKind == 1u ? "host_fn_to_string"
                                                  : "error_stack");
  std::string full;
  full.reserve(320u);
  full += "{\"probe\":\"";
  full += probeName;
  full += "\"";
  if (aProbeKind != 2u) {
    if (!targetSha.empty()) {
      full += ",\"target_script_sha256\":\"";
      full.append(targetSha.data(), targetSha.size());
      full += "\"";
    }
    full += ",\"target_start\":";
    full += std::to_string(aTargetStart);
    full += ",\"target_end\":";
    full += std::to_string(aTargetEnd);
    full += ",\"has_newlines\":";
    full += aHasNewlines ? "true" : "false";
    if (!targetName.empty()) {
      full += ",\"target_name\":\"";
      full += EscapeJsonString(targetName, 64u);
      full += "\"";
    }
  }
  if (!callerSha.empty()) {
    full += ",\"caller_script_sha256\":\"";
    full.append(callerSha.data(), callerSha.size());
    full += "\"";
  }
  full += ",\"caller_offset\":";
  full += std::to_string(aCallerOffset);
  full.push_back('}');

  EventRecord rec{};
  rec.header.category = static_cast<uint16_t>(EventCategory::Runtime);
  rec.header.event_type =
      static_cast<uint16_t>(EventType::SelfReflectionProbe);
  rec.header.site_id = aCallerOffset;
  rec.header.invocation_id = CurrentInvocationId();

  if (full.size() <= kInlinePayloadSize) {
    SetInlineUtf8(rec, full);
  } else {
    const uint64_t artId = AllocateArtifactId();
    if (SubmitArtifact(ArtifactKind::Unknown, artId, 0u, 0u,
                       "{\"kind\":\"self_reflection_probe\"}",
                       reinterpret_cast<const uint8_t*>(full.data()),
                       full.size())) {
      rec.header.artifact_id = artId;
    }
    char buf[160];
    int n = 0;
    if (!targetSha.empty()) {
      n = std::snprintf(
          buf, sizeof(buf),
          "{\"target_script_sha256\":\"%.*s\",\"start\":%u,\"end\":%u}",
          static_cast<int>(targetSha.size()), targetSha.data(),
          static_cast<unsigned>(aTargetStart),
          static_cast<unsigned>(aTargetEnd));
    } else if (!callerSha.empty()) {
      n = std::snprintf(
          buf, sizeof(buf),
          "{\"probe\":\"%.18s\",\"caller_script_sha256\":\"%.*s\"}",
          probeName, static_cast<int>(callerSha.size()), callerSha.data());
    } else {
      n = std::snprintf(
          buf, sizeof(buf),
          "{\"probe\":\"%.24s\",\"caller_offset\":%u}",
          probeName, static_cast<unsigned>(aCallerOffset));
    }
    if (n > 0 && static_cast<size_t>(n) <= kInlinePayloadSize) {
      SetInlineUtf8(rec, std::string_view(buf, static_cast<size_t>(n)));
    }
  }
  (void)EmitEvent(rec);
}

void FoxTraceChild::EmitDynamicCodeEvaluated(
    const char* aChildSha256, const char* aParentSha256, uint32_t aParentOffset,
    bool aIsIndirectEval, const char* aIntroKind,
    const char* aParentUrl) noexcept {
  if (!IsCategoryActive(EventCategory::Vm)) {
    return;
  }
  if (aParentUrl && IsBrowserInternalUrl(std::string_view(aParentUrl))) {
    return;
  }

  const std::string_view childSha(
      aChildSha256 ? aChildSha256 : "",
      aChildSha256 ? strnlen(aChildSha256, 64u) : 0u);
  const std::string_view parentSha(
      aParentSha256 ? aParentSha256 : "",
      aParentSha256 ? strnlen(aParentSha256, 64u) : 0u);
  if (childSha.empty() && parentSha.empty()) {
    return;
  }
  const std::string_view kind(
      (aIntroKind && aIntroKind[0] != '\0') ? aIntroKind : "eval");

  {
    std::string dedupKey;
    dedupKey.reserve(160u);
    dedupKey.append(childSha.data(), childSha.size());
    dedupKey.push_back('|');
    dedupKey.append(parentSha.data(), parentSha.size());
    dedupKey.push_back('|');
    dedupKey += std::to_string(aParentOffset);
    dedupKey.push_back(aIsIndirectEval ? '1' : '0');
    std::lock_guard<std::mutex> lock(mWp4ProbeMutex);
    if (mSeenDynamicCodeKeys.find(dedupKey) != mSeenDynamicCodeKeys.end()) {
      return;
    }
    if (mSeenDynamicCodeKeys.size() >= kMaxWp4DedupEntries) {
      return;
    }
    mSeenDynamicCodeKeys.insert(std::move(dedupKey));
  }

  std::string full;
  full.reserve(320u);
  full += "{\"child_script_sha256\":\"";
  full.append(childSha.data(), childSha.size());
  full += "\",\"parent_script_sha256\":\"";
  full.append(parentSha.data(), parentSha.size());
  full += "\",\"parent_bytecode_offset\":";
  full += std::to_string(aParentOffset);
  full += ",\"is_indirect_eval\":";
  full += aIsIndirectEval ? "true" : "false";
  full += ",\"kind\":\"";
  full += EscapeJsonString(kind, 32u);
  full += "\"}";

  EventRecord rec{};
  rec.header.category = static_cast<uint16_t>(EventCategory::Vm);
  rec.header.event_type =
      static_cast<uint16_t>(EventType::DynamicCodeEvaluated);
  rec.header.site_id = aParentOffset;
  rec.header.invocation_id = CurrentInvocationId();

  if (full.size() <= kInlinePayloadSize) {
    SetInlineUtf8(rec, full);
  } else {
    const uint64_t artId = AllocateArtifactId();
    if (SubmitArtifact(ArtifactKind::Unknown, artId, 0u, 0u,
                       "{\"kind\":\"dynamic_code_evaluated\"}",
                       reinterpret_cast<const uint8_t*>(full.data()),
                       full.size())) {
      rec.header.artifact_id = artId;
    }
    char buf[160];
    int n = 0;
    if (!childSha.empty()) {
      n = std::snprintf(
          buf, sizeof(buf),
          "{\"child_script_sha256\":\"%.*s\",\"is_indirect_eval\":%s}",
          static_cast<int>(childSha.size()), childSha.data(),
          aIsIndirectEval ? "true" : "false");
    } else {
      n = std::snprintf(
          buf, sizeof(buf),
          "{\"parent_script_sha256\":\"%.*s\",\"is_indirect_eval\":%s}",
          static_cast<int>(parentSha.size()), parentSha.data(),
          aIsIndirectEval ? "true" : "false");
    }
    if (n > 0 && static_cast<size_t>(n) <= kInlinePayloadSize) {
      SetInlineUtf8(rec, std::string_view(buf, static_cast<size_t>(n)));
    }
  }
  (void)EmitEvent(rec);
}

void FoxTraceChild::RecordMonomorphicCallValue(
    const char* aScriptSha256, const char* aUrl, uint32_t aBytecodeOffset,
    const char* aUtf8Value, uint32_t aValueLen) noexcept {
  if (ActiveRecordingMode() != RecordingMode::Complete ||
      !CanEmitMonomorphicCallChunk() || !aScriptSha256 ||
      aScriptSha256[0] == '\0' || !aUtf8Value || aValueLen == 0u ||
      aValueLen > 256u) {
    return;
  }
  if (aUrl && IsBrowserInternalUrl(std::string_view(aUrl))) {
    return;
  }

  const std::string_view sha(aScriptSha256, strnlen(aScriptSha256, 64u));
  if (sha.size() != 64u) {
    return;
  }
  const std::string_view val(aUtf8Value, aValueLen);

  bool emitChunk = false;
  bool markPolymorphic = false;
  {
    std::string siteKey;
    siteKey.reserve(80u);
    siteKey.append(sha.data(), sha.size());
    siteKey.push_back(':');
    siteKey += std::to_string(aBytecodeOffset);

    std::lock_guard<std::mutex> lock(mWp4ProbeMutex);
    auto it = mMonomorphicCallSites.find(siteKey);
    if (it == mMonomorphicCallSites.end()) {
      if (mMonomorphicCallSites.size() >= kMaxMonomorphicSites) {
        return;
      }
      MonomorphicSiteState st{};
      st.firstValue.assign(val.data(), val.size());
      st.polymorphic = false;
      mMonomorphicCallSites.emplace(std::move(siteKey), std::move(st));
      emitChunk = true;
    } else if (!it->second.polymorphic && it->second.firstValue != val) {
      it->second.polymorphic = true;
      emitChunk = true;
      markPolymorphic = true;
    }
  }
  if (!emitChunk) {
    return;
  }

  const uint32_t prevCount =
      gMonomorphicCallChunkCount.fetch_add(1u, std::memory_order_relaxed);
  if (prevCount >= kMaxMonomorphicCallChunks) {
    return;
  }

  std::string payload;
  payload.reserve(128u + val.size() * 2u);
  payload += "{\"script_sha256\":\"";
  payload.append(sha.data(), sha.size());
  payload += "\",\"bytecode_offset\":";
  payload += std::to_string(aBytecodeOffset);
  payload += ",\"value\":\"";
  payload += EscapeJsonString(val, 256u);
  payload += "\"";
  if (markPolymorphic) {
    payload += ",\"polymorphic\":true";
  }
  payload.push_back('}');

  SubmitRecordingChunk(RecordingChunkKind::CallSiteMonomorphicValue,
                       aBytecodeOffset, CurrentInvocationId(),
                       reinterpret_cast<const uint8_t*>(payload.data()),
                       static_cast<uint32_t>(payload.size()));
}

mozilla::ipc::IPCResult FoxTraceChild::RecvUpdateSessionPolicy(
    const FoxTracePolicyUpdate& aPolicy) {
  const uint64_t prevSession = gSessionId.load(std::memory_order_relaxed);
  if (aPolicy.sessionId() == 0u || aPolicy.sessionId() != prevSession) {
    {
      std::lock_guard<std::mutex> lock(mInternedUrlMutex);
      mInternedUrlArtifacts.clear();
    }
    {
      std::lock_guard<std::mutex> lock(mWp4ProbeMutex);
      mSeenSelfReflectionKeys.clear();
      mSeenDynamicCodeKeys.clear();
      mMonomorphicCallSites.clear();
    }
  }
  SessionPolicy policy{};
  policy.session_id = aPolicy.sessionId();
  policy.active_category_mask = aPolicy.activeCategoryMask();
  policy.expiry_ns = aPolicy.expiryNs();
  policy.flags = aPolicy.flags();
  ApplySessionPolicy(policy, aPolicy.resetFirstHit());
  return IPC_OK();
}

mozilla::ipc::IPCResult FoxTraceChild::RecvUpdateArmedSites(
    nsTArray<uint32_t>&& aSiteIds) {
  SetArmedSites(aSiteIds.IsEmpty() ? nullptr : aSiteIds.Elements(),
                aSiteIds.Length());
  gArmedSiteCount.store(static_cast<uint32_t>(aSiteIds.Length()),
                        std::memory_order_release);
  return IPC_OK();
}

mozilla::ipc::IPCResult FoxTraceChild::RecvUpdateArmedSitesSpec(
    nsTArray<FoxTraceArmedSite>&& aSites, bool aReplace) {
  std::vector<ArmedSiteEntry> entries;
  entries.reserve(aSites.Length());
  for (const auto& wire : aSites) {
    ArmedSiteEntry e{};
    e.site_id = wire.siteId();
    e.kind = static_cast<ArmedSiteKind>(wire.kind());
    const size_t n = wire.scriptSha256().Length() < 64u
                         ? wire.scriptSha256().Length()
                         : 64u;
    if (n > 0) {
      std::memcpy(e.script_sha256, wire.scriptSha256().BeginReading(), n);
    }
    e.script_sha256[n] = '\0';
    e.bytecode_offset = wire.bytecodeOffset();
    e.sample_budget = wire.sampleBudget();
    const size_t nSlots = wire.watchFrameSlots().Length() < kMaxWatchFrameSlots
                              ? wire.watchFrameSlots().Length()
                              : kMaxWatchFrameSlots;
    e.watch_frame_slot_count = static_cast<uint8_t>(nSlots);
    for (size_t sIdx = 0; sIdx < nSlots; ++sIdx) {
      e.watch_frame_slots[sIdx] = wire.watchFrameSlots()[sIdx];
    }
    e.capture_stack_top = wire.captureStackTop() <= kMaxCaptureStackTop
                              ? wire.captureStackTop()
                              : kMaxCaptureStackTop;
    entries.push_back(e);
  }
  UpdateArmedSiteTable(entries.empty() ? nullptr : entries.data(),
                       entries.size(), aReplace);
  return IPC_OK();
}

mozilla::ipc::IPCResult FoxTraceChild::RecvUpdateRecordingMode(
    uint16_t aMode) {
  if (aMode <= static_cast<uint16_t>(RecordingMode::Complete)) {
    SetRecordingMode(static_cast<RecordingMode>(aMode));
  }
  return IPC_OK();
}

mozilla::ipc::IPCResult FoxTraceChild::RecvArmDocumentStart(
    const nsCString& aOrigin, const nsCString& aScriptId,
    const nsCString& aSource, bool aEnabled) {
  if (aSource.Length() > kMaxDocumentStartSourceBytes) {
    return IPC_OK();
  }
  const std::string origin(aOrigin.BeginReading(), aOrigin.Length());
  const std::string scriptId(aScriptId.BeginReading(), aScriptId.Length());
  const std::string source(aSource.BeginReading(), aSource.Length());

  std::lock_guard<std::mutex> lock(mDocStartMutex);
  bool found = false;
  for (auto& e : mDocStartScripts) {
    if (e.scriptId == scriptId) {
      e.origin = origin;
      e.source = source;
      e.enabled = aEnabled;
      found = true;
      break;
    }
  }
  if (!found && aEnabled && mDocStartScripts.size() < kMaxDocumentStartScripts) {
    DocumentStartEntry entry{};
    entry.origin = origin;
    entry.scriptId = scriptId;
    entry.source = source;
    entry.enabled = aEnabled;
    mDocStartScripts.push_back(std::move(entry));
  } else if (found && !aEnabled && source.empty()) {
    mDocStartScripts.erase(
        std::remove_if(mDocStartScripts.begin(), mDocStartScripts.end(),
                       [&](const DocumentStartEntry& s) {
                         return s.scriptId == scriptId;
                       }),
        mDocStartScripts.end());
  }

  uint32_t enabledCount = 0;
  for (const auto& e : mDocStartScripts) {
    if (e.enabled && !e.source.empty()) {
      ++enabledCount;
    }
  }
  gDocumentStartCount.store(enabledCount, std::memory_order_release);
  return IPC_OK();
}

mozilla::ipc::IPCResult FoxTraceChild::RecvEvalConsole(
    uint64_t aRequestId, uint64_t aBrowsingContextId, uint64_t aFrameId,
    const nsCString& aExpression, bool aEphemeralContext, uint32_t aTimeoutMs) {
  (void)aEphemeralContext;
  (void)aTimeoutMs;

  const uint64_t targetBcId =
      aFrameId != 0 ? aFrameId : aBrowsingContextId;
  RefPtr<mozilla::dom::BrowsingContext> bc =
      targetBcId != 0 ? mozilla::dom::BrowsingContext::Get(targetBcId)
                      : nullptr;
  nsPIDOMWindowOuter* outer = bc ? bc->GetDOMWindow() : nullptr;
  nsPIDOMWindowInner* inner = outer ? outer->GetCurrentInnerWindow() : nullptr;
  if (!inner) {
    SendControlResult(aRequestId, /*aHandled=*/false, false, "not_found",
                      "browsing context not in this process", "");
    return IPC_OK();
  }

  mozilla::dom::AutoJSAPI jsapi;
  if (!jsapi.Init(inner->AsGlobal())) {
    SendControlResult(aRequestId, /*aHandled=*/true, false, "internal_error",
                      "failed to enter window realm", "");
    return IPC_OK();
  }
  JSContext* cx = jsapi.cx();
  JS::CompileOptions opts(cx);
  opts.setFileAndLine("foxtrace-console", 1);
  opts.setIntroductionType(kHiddenDebuggerEvalIntro);

  JS::SourceText<mozilla::Utf8Unit> srcBuf;
  if (!srcBuf.init(cx, aExpression.BeginReading(), aExpression.Length(),
                   JS::SourceOwnership::Borrowed)) {
    JS_ClearPendingException(cx);
    SendControlResult(aRequestId, /*aHandled=*/true, false, "invalid_request",
                      "invalid UTF-8 console expression", "");
    return IPC_OK();
  }

  JS::Rooted<JS::Value> rval(cx);
  if (!JS::Evaluate(cx, opts, srcBuf, &rval)) {
    std::string errText = "exception thrown during evaluation";
    JS::Rooted<JS::Value> exn(cx);
    if (JS_GetPendingException(cx, &exn)) {
      JS_ClearPendingException(cx);
      JS::Rooted<JSString*> exnStr(cx, JS::ToString(cx, exn));
      if (exnStr) {
        const std::string encoded = EncodeJsStringUtf8(cx, exnStr, 2048u);
        if (!encoded.empty()) {
          errText = encoded;
        }
      }
    }
    JS_ClearPendingException(cx);
    std::string payload = "{\"ok\":false,\"result_type\":\"error\","
                          "\"result_preview\":\"\",\"error\":\"";
    payload += EscapeJsonString(errText, 2048u);
    payload += "\"}";
    SendControlResult(aRequestId, /*aHandled=*/true, true, "", "", payload);
    return IPC_OK();
  }

  std::string resultType = "object";
  if (rval.isUndefined()) {
    resultType = "undefined";
  } else if (rval.isNull()) {
    resultType = "null";
  } else if (rval.isBoolean()) {
    resultType = "boolean";
  } else if (rval.isNumber()) {
    resultType = "number";
  } else if (rval.isString()) {
    resultType = "string";
  } else if (rval.isBigInt()) {
    resultType = "bigint";
  } else if (rval.isSymbol()) {
    resultType = "symbol";
  }

  std::string preview;
  if (rval.isUndefined()) {
    preview = "undefined";
  } else if (rval.isNull()) {
    preview = "null";
  } else {
    JS::Rooted<JSString*> str(cx, JS::ToString(cx, rval));
    if (str) {
      preview = EncodeJsStringUtf8(cx, str, 8192u);
    }
    JS_ClearPendingException(cx);
  }

  BoundedJsonSink jsonSink{};
  bool hasJsonVal = false;
  if (!rval.isUndefined()) {
    JS::Rooted<JS::Value> stringifyVal(cx, rval);
    JS::Rooted<JSObject*> noReplacer(cx, nullptr);
    JS::Rooted<JS::Value> noSpace(cx, JS::UndefinedValue());
    if (JS_Stringify(cx, &stringifyVal, noReplacer, noSpace,
                     &JsonWriteUtf16ToUtf8Callback, &jsonSink) &&
        !jsonSink.truncated && !jsonSink.out.empty()) {
      hasJsonVal = true;
    } else {
      JS_ClearPendingException(cx);
    }
  }

  std::string payload = "{\"ok\":true,\"result_type\":\"";
  payload += resultType;
  payload += "\",\"result_preview\":\"";
  payload += EscapeJsonString(preview, 8192u);
  payload += "\"";
  if (hasJsonVal) {
    payload += ",\"result_json\":";
    payload += jsonSink.out;
  }
  payload += "}";

  SendControlResult(aRequestId, /*aHandled=*/true, true, "", "", payload);
  return IPC_OK();
}

mozilla::ipc::IPCResult FoxTraceChild::RecvReadWasmMemory(
    uint64_t aRequestId, uint64_t aBrowsingContextId, uint64_t aFrameId,
    const nsCString& aModuleSha256, uint64_t aInstanceId, uint32_t aMemoryIndex,
    uint64_t aOffset, uint32_t aLength) {
  (void)aBrowsingContextId;
  (void)aFrameId;
  if (!IsWasmDispatchEnabled()) {
    SendControlResult(aRequestId, /*aHandled=*/true, false,
                      "capability_disabled",
                      "wasm_dispatch is not enabled for this session", "");
    return IPC_OK();
  }
  if (aLength == 0 || aLength > 1024u * 1024u ||
      aOffset > (UINT64_MAX - static_cast<uint64_t>(aLength))) {
    SendControlResult(aRequestId, /*aHandled=*/true, false, "invalid_request",
                      "wasm memory read length out of bounds", "");
    return IPC_OK();
  }

  std::vector<uint8_t> buf(aLength, 0);
  uint64_t totalBytes = 0;
  const int32_t rc = ReadRegisteredWasmMemory(
      aModuleSha256.get(), aInstanceId, aMemoryIndex, aOffset, aLength,
      buf.data(), &totalBytes);
  if (rc == 1) {
    SendControlResult(aRequestId, /*aHandled=*/false, false, "not_found",
                      "wasm instance not in this process", "");
    return IPC_OK();
  }
  if (rc == 2) {
    SendControlResult(aRequestId, /*aHandled=*/true, false, "out_of_bounds",
                      "requested offset+length exceeds live wasm memory", "");
    return IPC_OK();
  }
  if (rc != 0) {
    SendControlResult(aRequestId, /*aHandled=*/true, false, "invalid_request",
                      "invalid wasm memory read parameters", "");
    return IPC_OK();
  }

  const std::string hexData = BytesToLowerHex(buf.data(), buf.size());
  std::string payload = "{\"data_hex\":\"";
  payload += hexData;
  payload += "\",\"total_memory_bytes\":";
  payload += std::to_string(totalBytes);
  payload += "}";
  SendControlResult(aRequestId, /*aHandled=*/true, true, "", "", payload);
  return IPC_OK();
}

mozilla::ipc::IPCResult FoxTraceChild::RecvDebuggerCommand(
    uint64_t aRequestId, uint64_t aBrowsingContextId, const nsCString& aAction,
    const nsCString& aScriptSha256, uint32_t aLine, uint32_t aColumn,
    const nsCString& aCondition, uint64_t aBreakpointId, uint32_t aMaxFrames) {
  if (!IsPausingDebuggerEnabled()) {
    SendControlResult(aRequestId, /*aHandled=*/true, false,
                      "capability_disabled",
                      "pausing_debugger is not enabled for this session", "");
    return IPC_OK();
  }

  if (aBrowsingContextId != 0) {
    RefPtr<mozilla::dom::BrowsingContext> bc =
        mozilla::dom::BrowsingContext::Get(aBrowsingContextId);
    if (!bc || !bc->GetDOMWindow()) {
      SendControlResult(aRequestId, /*aHandled=*/false, false, "not_found",
                        "tab not owned by this process", "");
      return IPC_OK();
    }
  }

  const std::string_view act(aAction.BeginReading(), aAction.Length());
  if (act == "status" || act == "inspect_stack") {
    SendControlResult(aRequestId, /*aHandled=*/true, true, "", "",
                      BuildDebuggerStateJson(aMaxFrames));
    return IPC_OK();
  }

  if (act == "set_breakpoint") {
    uint64_t assignedId = 0;
    std::vector<const char*> shaPtrs;
    std::vector<std::string> shaCopy;
    {
      std::lock_guard<std::mutex> lock(mDebugMutex);
      if (mBreakpoints.size() >= kMaxBreakpoints) {
        SendControlResult(aRequestId, /*aHandled=*/true, false,
                          "invalid_request", "maximum breakpoints reached", "");
        return IPC_OK();
      }
      BreakpointEntry bp{};
      bp.id = mNextBreakpointId++;
      bp.scriptSha256.assign(aScriptSha256.BeginReading(),
                             aScriptSha256.Length());
      bp.line = aLine;
      bp.column = aColumn;
      bp.condition.assign(aCondition.BeginReading(), aCondition.Length());
      assignedId = bp.id;
      mBreakpoints.push_back(std::move(bp));
      shaCopy.reserve(mBreakpoints.size());
      for (const auto& b : mBreakpoints) {
        shaCopy.push_back(b.scriptSha256);
      }
      gActiveBreakpointCount.store(static_cast<uint32_t>(mBreakpoints.size()),
                                   std::memory_order_release);
    }
    shaPtrs.reserve(shaCopy.size());
    for (const auto& s : shaCopy) {
      shaPtrs.push_back(s.c_str());
    }
    RebuildActiveBreakpointScripts(shaPtrs.empty() ? nullptr : shaPtrs.data(),
                                   shaPtrs.size());

    std::string payload = "{\"breakpoint_id\":";
    payload += std::to_string(assignedId);
    payload += "}";
    SendControlResult(aRequestId, /*aHandled=*/true, true, "", "", payload);
    return IPC_OK();
  }

  if (act == "remove_breakpoint") {
    std::vector<std::string> shaCopy;
    {
      std::lock_guard<std::mutex> lock(mDebugMutex);
      mBreakpoints.erase(
          std::remove_if(mBreakpoints.begin(), mBreakpoints.end(),
                         [aBreakpointId](const BreakpointEntry& b) {
                           return b.id == aBreakpointId;
                         }),
          mBreakpoints.end());
      shaCopy.reserve(mBreakpoints.size());
      for (const auto& b : mBreakpoints) {
        shaCopy.push_back(b.scriptSha256);
      }
      gActiveBreakpointCount.store(static_cast<uint32_t>(mBreakpoints.size()),
                                   std::memory_order_release);
    }
    std::vector<const char*> shaPtrs;
    shaPtrs.reserve(shaCopy.size());
    for (const auto& s : shaCopy) {
      shaPtrs.push_back(s.c_str());
    }
    RebuildActiveBreakpointScripts(shaPtrs.empty() ? nullptr : shaPtrs.data(),
                                   shaPtrs.size());
    SendControlResult(aRequestId, /*aHandled=*/true, true, "", "",
                      "{\"ok\":true}");
    return IPC_OK();
  }

  if (act == "resume") {
    mDebugStepMode.store(static_cast<uint8_t>(DebugStepMode::None),
                         std::memory_order_release);
    gDebugSteppingActive.store(false, std::memory_order_release);
    mDebugResumeRequested.store(true, std::memory_order_release);
    SendControlResult(aRequestId, /*aHandled=*/true, true, "", "",
                      "{\"state\":\"running\"}");
    return IPC_OK();
  }

  if (act == "step_over" || act == "step_into" || act == "step_out") {
    const DebugStepMode mode = (act == "step_over")
                                   ? DebugStepMode::Over
                                   : (act == "step_into" ? DebugStepMode::Into
                                                         : DebugStepMode::Out);
    mDebugStepMode.store(static_cast<uint8_t>(mode), std::memory_order_release);
    gDebugSteppingActive.store(true, std::memory_order_release);
    mDebugResumeRequested.store(true, std::memory_order_release);
    SendControlResult(aRequestId, /*aHandled=*/true, true, "", "",
                      BuildDebuggerStateJson(aMaxFrames));
    return IPC_OK();
  }

  SendControlResult(aRequestId, /*aHandled=*/true, false, "invalid_request",
                    "unknown debugger action", "");
  return IPC_OK();
}

mozilla::ipc::IPCResult FoxTraceChild::RecvStopAndFlush() {
  DisableCaptureImmediately();
  FlushAndEndStream();
  return IPC_OK();
}

void FoxTraceChild::ActorDestroy(ActorDestroyReason aReason) {
  (void)aReason;
  mActorAlive.store(false, std::memory_order_release);
  mDebugResumeRequested.store(true, std::memory_order_release);
  DisableCaptureImmediately();
  RegisterSpiderMonkeyHooks(nullptr, nullptr, nullptr);
  RegisterSpiderMonkeyM3M4Hooks(nullptr, nullptr, nullptr, nullptr, nullptr,
                                nullptr);
  RegisterSpiderMonkeyRegistryHooks(nullptr, nullptr, nullptr, nullptr, nullptr,
                                    nullptr, nullptr, nullptr, nullptr, nullptr);
  RegisterSpiderMonkeyWp4Hooks(nullptr, nullptr, nullptr, nullptr);
  RegisterSpiderMonkeyWp4RegistryHooks(nullptr);
  gDocumentStartCount.store(0u, std::memory_order_release);
  gActiveBreakpointCount.store(0u, std::memory_order_release);
  gDebugSteppingActive.store(false, std::memory_order_release);
  gArmedSiteCount.store(0u, std::memory_order_release);
  gHasArmedJsSites.store(false, std::memory_order_release);
  {
    std::lock_guard<std::mutex> lock(mInternedUrlMutex);
    mInternedUrlArtifacts.clear();
  }
  {
    std::lock_guard<std::mutex> lock(mWp4ProbeMutex);
    mSeenSelfReflectionKeys.clear();
    mSeenDynamicCodeKeys.clear();
    mMonomorphicCallSites.clear();
  }
  {
    std::lock_guard<std::mutex> lock(gSingletonMutex);
    if (gSingletonRaw == this) {
      gSingletonRaw = nullptr;
    }
  }
  SharedRingBuffer* ring = mRing.exchange(nullptr, std::memory_order_acq_rel);
  if (ring) {
    ring->MarkClosed();
  }
}

void RecordWebIdlSite(JSContext* aCx, EventCategory aCategory, EventType aType,
                      uint32_t aSiteId, const char* aOpName) noexcept {
  RefPtr<FoxTraceChild> child = FoxTraceChild::GetSingleton();
  if (!child) {
    return;
  }
  EventRecord rec{};
  rec.header.category = static_cast<uint16_t>(aCategory);
  rec.header.event_type = static_cast<uint16_t>(aType);
  rec.header.site_id = aSiteId;
  rec.header.invocation_id = CurrentInvocationId();
  if (aOpName && aOpName[0] != '\0') {
    const std::string scriptUrl = CaptureTopCallerScriptUrl(aCx);
    FormatOpAndScriptPayload(*child, rec, std::string_view(aOpName), scriptUrl,
                             /*aAllowUrlIntern=*/true);
  }
  child->EmitEvent(rec);
}

}  // namespace mozilla::foxtrace
