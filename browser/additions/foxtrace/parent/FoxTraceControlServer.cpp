/* -*- Mode: C++; tab-width: 2; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "FoxTraceControlServer.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <utility>

#ifdef _WIN32
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  ifndef NOMINMAX
#    define NOMINMAX
#  endif
#  include <windows.h>
#  include <sddl.h>
#endif

namespace mozilla::foxtrace {

namespace {

constexpr size_t kMaxWin32ChunkBytes = 1024u * 1024u;
constexpr uint32_t kHandshakeTimeoutMs = 5000u;
constexpr size_t kMaxJsonDepth = 32u;
constexpr std::string_view kControlSchemaV1 = "foxtrace.control.v1";

void WipeBytes(void* aPtr, size_t aLen) noexcept {
  if (!aPtr || aLen == 0) {
    return;
  }
#ifdef _WIN32
  ::SecureZeroMemory(aPtr, aLen);
#else
  volatile uint8_t* p = static_cast<volatile uint8_t*>(aPtr);
  for (size_t i = 0; i < aLen; ++i) {
    p[i] = 0;
  }
#endif
}

bool ConstantTimeEqual(const uint8_t* aA, const uint8_t* aB,
                       size_t aLen) noexcept {
  uint8_t diff = 0;
  for (size_t i = 0; i < aLen; ++i) {
    diff = static_cast<uint8_t>(diff | (aA[i] ^ aB[i]));
  }
  return diff == 0;
}

std::string EscapeJsonStr(std::string_view aInput) {
  std::string out;
  out.reserve(aInput.size() + 8u);
  for (size_t i = 0; i < aInput.size(); ++i) {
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
          char buf[8];
          std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(ch));
          out += buf;
        } else {
          out.push_back(static_cast<char>(ch));
        }
        break;
    }
  }
  return out;
}

// Minimal, zero-dependency, depth-bounded JSON DOM parser for ControlRequest.
struct JsonVal {
  enum class Type : uint8_t { Null, Bool, Uint, Int, String, Array, Object };
  Type type = Type::Null;
  bool boolVal = false;
  uint64_t uintVal = 0;
  int64_t intVal = 0;
  std::string strVal;
  std::vector<JsonVal> arrVal;
  std::map<std::string, JsonVal> objVal;

  const JsonVal* Get(const std::string& aKey) const {
    if (type != Type::Object) {
      return nullptr;
    }
    auto it = objVal.find(aKey);
    return it != objVal.end() ? &it->second : nullptr;
  }

  bool AsString(std::string& aOut) const {
    if (type != Type::String) {
      return false;
    }
    aOut = strVal;
    return true;
  }

  bool AsBool(bool& aOut) const {
    if (type != Type::Bool) {
      return false;
    }
    aOut = boolVal;
    return true;
  }

  bool AsUint64(uint64_t& aOut) const {
    if (type == Type::Uint) {
      aOut = uintVal;
      return true;
    }
    if (type == Type::Int && intVal >= 0) {
      aOut = static_cast<uint64_t>(intVal);
      return true;
    }
    return false;
  }

  bool AsUint32(uint32_t& aOut) const {
    uint64_t v = 0;
    if (!AsUint64(v) || v > UINT32_MAX) {
      return false;
    }
    aOut = static_cast<uint32_t>(v);
    return true;
  }
};

class JsonParser final {
 public:
  explicit JsonParser(std::string_view aSrc) : mSrc(aSrc) {}

  bool Parse(JsonVal& aOut) {
    SkipWs();
    if (!ParseValue(aOut, 0)) {
      return false;
    }
    SkipWs();
    return mPos == mSrc.size();
  }

 private:
  void SkipWs() {
    while (mPos < mSrc.size()) {
      const char c = mSrc[mPos];
      if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
        ++mPos;
      } else {
        break;
      }
    }
  }

  static void AppendUtf8(std::string& aOut, uint32_t aCp) {
    if (aCp < 0x80u) {
      aOut.push_back(static_cast<char>(aCp));
    } else if (aCp < 0x800u) {
      aOut.push_back(static_cast<char>(0xC0u | (aCp >> 6u)));
      aOut.push_back(static_cast<char>(0x80u | (aCp & 0x3Fu)));
    } else if (aCp < 0x10000u) {
      aOut.push_back(static_cast<char>(0xE0u | (aCp >> 12u)));
      aOut.push_back(static_cast<char>(0x80u | ((aCp >> 6u) & 0x3Fu)));
      aOut.push_back(static_cast<char>(0x80u | (aCp & 0x3Fu)));
    } else if (aCp <= 0x10FFFFu) {
      aOut.push_back(static_cast<char>(0xF0u | (aCp >> 18u)));
      aOut.push_back(static_cast<char>(0x80u | ((aCp >> 12u) & 0x3Fu)));
      aOut.push_back(static_cast<char>(0x80u | ((aCp >> 6u) & 0x3Fu)));
      aOut.push_back(static_cast<char>(0x80u | (aCp & 0x3Fu)));
    }
  }

  bool ParseHex4(uint32_t& aOut) {
    if (mPos + 4u > mSrc.size()) {
      return false;
    }
    uint32_t v = 0;
    for (size_t i = 0; i < 4u; ++i) {
      const char c = mSrc[mPos++];
      uint32_t d = 0;
      if (c >= '0' && c <= '9') {
        d = static_cast<uint32_t>(c - '0');
      } else if (c >= 'a' && c <= 'f') {
        d = 10u + static_cast<uint32_t>(c - 'a');
      } else if (c >= 'A' && c <= 'F') {
        d = 10u + static_cast<uint32_t>(c - 'A');
      } else {
        return false;
      }
      v = (v << 4u) | d;
    }
    aOut = v;
    return true;
  }

  bool ParseString(std::string& aOut) {
    if (mPos >= mSrc.size() || mSrc[mPos] != '"') {
      return false;
    }
    ++mPos;
    aOut.clear();
    while (mPos < mSrc.size()) {
      const char c = mSrc[mPos++];
      if (c == '"') {
        return true;
      }
      if (static_cast<unsigned char>(c) < 0x20u) {
        return false;
      }
      if (c == '\\') {
        if (mPos >= mSrc.size()) {
          return false;
        }
        const char esc = mSrc[mPos++];
        switch (esc) {
          case '"':
            aOut.push_back('"');
            break;
          case '\\':
            aOut.push_back('\\');
            break;
          case '/':
            aOut.push_back('/');
            break;
          case 'b':
            aOut.push_back('\b');
            break;
          case 'f':
            aOut.push_back('\f');
            break;
          case 'n':
            aOut.push_back('\n');
            break;
          case 'r':
            aOut.push_back('\r');
            break;
          case 't':
            aOut.push_back('\t');
            break;
          case 'u': {
            uint32_t cp = 0;
            if (!ParseHex4(cp)) {
              return false;
            }
            if (cp >= 0xD800u && cp <= 0xDBFFu && mPos + 2u <= mSrc.size() &&
                mSrc[mPos] == '\\' && mSrc[mPos + 1u] == 'u') {
              mPos += 2u;
              uint32_t lo = 0;
              if (!ParseHex4(lo) || lo < 0xDC00u || lo > 0xDFFFu) {
                return false;
              }
              cp = 0x10000u + (((cp - 0xD800u) << 10u) | (lo - 0xDC00u));
            }
            AppendUtf8(aOut, cp);
            break;
          }
          default:
            return false;
        }
      } else {
        aOut.push_back(c);
      }
    }
    return false;
  }

  bool ParseNumber(JsonVal& aOut) {
    const size_t start = mPos;
    bool neg = false;
    if (mPos < mSrc.size() && mSrc[mPos] == '-') {
      neg = true;
      ++mPos;
    }
    if (mPos >= mSrc.size() || mSrc[mPos] < '0' || mSrc[mPos] > '9') {
      return false;
    }
    uint64_t val = 0;
    while (mPos < mSrc.size() && mSrc[mPos] >= '0' && mSrc[mPos] <= '9') {
      const uint64_t digit = static_cast<uint64_t>(mSrc[mPos] - '0');
      if (val > (UINT64_MAX - digit) / 10u) {
        return false;
      }
      val = val * 10u + digit;
      ++mPos;
    }
    // Skip optional fractional/exponent suffix if present.
    if (mPos < mSrc.size() && mSrc[mPos] == '.') {
      ++mPos;
      if (mPos >= mSrc.size() || mSrc[mPos] < '0' || mSrc[mPos] > '9') {
        return false;
      }
      while (mPos < mSrc.size() && mSrc[mPos] >= '0' && mSrc[mPos] <= '9') {
        ++mPos;
      }
    }
    if (mPos < mSrc.size() && (mSrc[mPos] == 'e' || mSrc[mPos] == 'E')) {
      ++mPos;
      if (mPos < mSrc.size() && (mSrc[mPos] == '+' || mSrc[mPos] == '-')) {
        ++mPos;
      }
      if (mPos >= mSrc.size() || mSrc[mPos] < '0' || mSrc[mPos] > '9') {
        return false;
      }
      while (mPos < mSrc.size() && mSrc[mPos] >= '0' && mSrc[mPos] <= '9') {
        ++mPos;
      }
    }
    (void)start;
    if (neg) {
      aOut.type = JsonVal::Type::Int;
      aOut.intVal = -static_cast<int64_t>(val);
    } else {
      aOut.type = JsonVal::Type::Uint;
      aOut.uintVal = val;
    }
    return true;
  }

  bool ParseValue(JsonVal& aOut, size_t aDepth) {
    if (aDepth > kMaxJsonDepth || mPos >= mSrc.size()) {
      return false;
    }
    SkipWs();
    if (mPos >= mSrc.size()) {
      return false;
    }
    const char c = mSrc[mPos];
    if (c == '"') {
      aOut.type = JsonVal::Type::String;
      return ParseString(aOut.strVal);
    }
    if (c == '{') {
      ++mPos;
      aOut.type = JsonVal::Type::Object;
      SkipWs();
      if (mPos < mSrc.size() && mSrc[mPos] == '}') {
        ++mPos;
        return true;
      }
      for (;;) {
        SkipWs();
        std::string key;
        if (!ParseString(key)) {
          return false;
        }
        SkipWs();
        if (mPos >= mSrc.size() || mSrc[mPos] != ':') {
          return false;
        }
        ++mPos;
        JsonVal val;
        if (!ParseValue(val, aDepth + 1u)) {
          return false;
        }
        aOut.objVal[std::move(key)] = std::move(val);
        SkipWs();
        if (mPos >= mSrc.size()) {
          return false;
        }
        if (mSrc[mPos] == '}') {
          ++mPos;
          return true;
        }
        if (mSrc[mPos] != ',') {
          return false;
        }
        ++mPos;
      }
    }
    if (c == '[') {
      ++mPos;
      aOut.type = JsonVal::Type::Array;
      SkipWs();
      if (mPos < mSrc.size() && mSrc[mPos] == ']') {
        ++mPos;
        return true;
      }
      for (;;) {
        JsonVal elem;
        if (!ParseValue(elem, aDepth + 1u)) {
          return false;
        }
        aOut.arrVal.push_back(std::move(elem));
        SkipWs();
        if (mPos >= mSrc.size()) {
          return false;
        }
        if (mSrc[mPos] == ']') {
          ++mPos;
          return true;
        }
        if (mSrc[mPos] != ',') {
          return false;
        }
        ++mPos;
      }
    }
    if (mSrc.substr(mPos, 4u) == "true") {
      mPos += 4u;
      aOut.type = JsonVal::Type::Bool;
      aOut.boolVal = true;
      return true;
    }
    if (mSrc.substr(mPos, 5u) == "false") {
      mPos += 5u;
      aOut.type = JsonVal::Type::Bool;
      aOut.boolVal = false;
      return true;
    }
    if (mSrc.substr(mPos, 4u) == "null") {
      mPos += 4u;
      aOut.type = JsonVal::Type::Null;
      return true;
    }
    if (c == '-' || (c >= '0' && c <= '9')) {
      return ParseNumber(aOut);
    }
    return false;
  }

  std::string_view mSrc;
  size_t mPos = 0;
};

bool ParseControlRequestJson(std::string_view aJson, uint64_t aExpectedSession,
                             ControlRequestData& aOut, std::string& aErrCode,
                             std::string& aErrMsg) {
  JsonVal root;
  JsonParser parser(aJson);
  if (!parser.Parse(root) || root.type != JsonVal::Type::Object) {
    aErrCode = "invalid_request";
    aErrMsg = "malformed control JSON payload";
    return false;
  }
  const JsonVal* reqIdVal = root.Get("request_id");
  if (!reqIdVal || !reqIdVal->AsUint64(aOut.requestId)) {
    aErrCode = "invalid_request";
    aErrMsg = "missing request_id";
    return false;
  }
  std::string schema;
  const JsonVal* schemaVal = root.Get("schema");
  if (!schemaVal || !schemaVal->AsString(schema) ||
      schema != kControlSchemaV1) {
    aErrCode = "invalid_request";
    aErrMsg = "unsupported control schema";
    return false;
  }
  const JsonVal* sessVal = root.Get("session_id");
  if (!sessVal || !sessVal->AsUint64(aOut.sessionId) ||
      aOut.sessionId != aExpectedSession) {
    aErrCode = "unauthorized";
    aErrMsg = "session_id mismatch";
    return false;
  }
  const JsonVal* cmd = root.Get("command");
  if (!cmd || cmd->type != JsonVal::Type::Object) {
    aErrCode = "invalid_request";
    aErrMsg = "missing command object";
    return false;
  }
  std::string cmdType;
  const JsonVal* typeVal = cmd->Get("type");
  if (!typeVal || !typeVal->AsString(cmdType)) {
    aErrCode = "invalid_request";
    aErrMsg = "missing command.type";
    return false;
  }

  if (cmdType == "update_armed_sites") {
    aOut.kind = ControlCommandKind::UpdateArmedSites;
    if (const JsonVal* rep = cmd->Get("replace")) {
      (void)rep->AsBool(aOut.replaceArmedSites);
    }
    const JsonVal* sites = cmd->Get("sites");
    if (!sites || sites->type != JsonVal::Type::Array ||
        sites->arrVal.size() > kMaxArmedSites) {
      aErrCode = "invalid_request";
      aErrMsg = "invalid or oversized armed sites array";
      return false;
    }
    aOut.armedSites.reserve(sites->arrVal.size());
    for (const auto& elem : sites->arrVal) {
      if (elem.type != JsonVal::Type::Object) {
        aErrCode = "invalid_request";
        aErrMsg = "armed site entry must be object";
        return false;
      }
      ArmedSiteEntry entry{};
      const JsonVal* sid = elem.Get("site_id");
      const JsonVal* sha = elem.Get("script_sha256");
      const JsonVal* off = elem.Get("bytecode_offset");
      const JsonVal* knd = elem.Get("kind");
      std::string shaStr;
      std::string kindStr;
      if (!sid || !sid->AsUint32(entry.site_id) ||
          entry.site_id >= kMaxArmedSites || !sha || !sha->AsString(shaStr) ||
          !FoxTraceControlServer::IsValidSha256Hex(shaStr) || !off ||
          !off->AsUint32(entry.bytecode_offset) || !knd ||
          !knd->AsString(kindStr)) {
        aErrCode = "invalid_request";
        aErrMsg = "invalid armed site entry fields";
        return false;
      }
      std::memcpy(entry.script_sha256, shaStr.data(), 64u);
      entry.script_sha256[64] = '\0';
      if (kindStr == "js_dispatch") {
        entry.kind = ArmedSiteKind::JsDispatch;
      } else if (kindStr == "wasm_br_table") {
        entry.kind = ArmedSiteKind::WasmBrTable;
      } else if (kindStr == "wasm_call_indirect") {
        entry.kind = ArmedSiteKind::WasmCallIndirect;
      } else {
        aErrCode = "invalid_request";
        aErrMsg = "unknown armed site kind";
        return false;
      }
      if (const JsonVal* b = elem.Get("sample_budget")) {
        (void)b->AsUint32(entry.sample_budget);
      }
      if (const JsonVal* slotsVal = elem.Get("watch_frame_slots")) {
        if (slotsVal->type != JsonVal::Type::Array ||
            slotsVal->arrVal.size() > kMaxWatchFrameSlots) {
          aErrCode = "invalid_request";
          aErrMsg = "watch_frame_slots must be array of at most 8 uint16 values";
          return false;
        }
        uint8_t count = 0;
        for (const auto& slotElem : slotsVal->arrVal) {
          uint32_t rawSlot = 0;
          if (!slotElem.AsUint32(rawSlot) || rawSlot > 0xFFFFu) {
            aErrCode = "invalid_request";
            aErrMsg = "watch_frame_slots element out of uint16 range";
            return false;
          }
          entry.watch_frame_slots[count++] = static_cast<uint16_t>(rawSlot);
        }
        entry.watch_frame_slot_count = count;
      }
      if (const JsonVal* stackTopVal = elem.Get("capture_stack_top")) {
        uint32_t rawTop = 0;
        if (!stackTopVal->AsUint32(rawTop) || rawTop > kMaxCaptureStackTop) {
          aErrCode = "invalid_request";
          aErrMsg = "capture_stack_top must be in 0..=4";
          return false;
        }
        entry.capture_stack_top = static_cast<uint8_t>(rawTop);
      }
      aOut.armedSites.push_back(entry);
    }
    return true;
  }

  if (cmdType == "eval_console") {
    aOut.kind = ControlCommandKind::EvalConsole;
    const JsonVal* tab = cmd->Get("tab_id");
    const JsonVal* expr = cmd->Get("expression");
    if (!tab || !tab->AsUint32(aOut.tabId) || !expr ||
        !expr->AsString(aOut.expression) || aOut.expression.empty() ||
        aOut.expression.size() > kMaxConsoleExprBytes) {
      aErrCode = "invalid_request";
      aErrMsg = "invalid eval_console request";
      return false;
    }
    if (const JsonVal* f = cmd->Get("frame_id")) {
      (void)f->AsUint64(aOut.frameId);
    }
    if (const JsonVal* e = cmd->Get("ephemeral_context")) {
      (void)e->AsBool(aOut.ephemeralContext);
    }
    if (const JsonVal* t = cmd->Get("timeout_ms")) {
      (void)t->AsUint32(aOut.timeoutMs);
    }
    if (aOut.timeoutMs == 0 || aOut.timeoutMs > 60000u) {
      aErrCode = "invalid_request";
      aErrMsg = "eval timeout_ms out of bounds";
      return false;
    }
    return true;
  }

  if (cmdType == "arm_document_start") {
    aOut.kind = ControlCommandKind::ArmDocumentStart;
    const JsonVal* org = cmd->Get("origin");
    const JsonVal* sid = cmd->Get("script_id");
    const JsonVal* src = cmd->Get("source");
    if (!org || !org->AsString(aOut.origin) ||
        !FoxTraceControlServer::IsExactHttpOrigin(aOut.origin) || !sid ||
        !sid->AsString(aOut.scriptId) || aOut.scriptId.empty() ||
        aOut.scriptId.size() > 128u || !src || !src->AsString(aOut.source) ||
        aOut.source.size() > kMaxDocStartSourceBytes) {
      aErrCode = "invalid_request";
      aErrMsg = "invalid arm_document_start request";
      return false;
    }
    for (char rawCh : aOut.scriptId) {
      const unsigned char ch = static_cast<unsigned char>(rawCh);
      if (ch < 0x20u || ch == 0x7Fu) {
        aErrCode = "invalid_request";
        aErrMsg = "script_id contains control characters";
        return false;
      }
    }
    if (const JsonVal* en = cmd->Get("enabled")) {
      (void)en->AsBool(aOut.enabled);
    }
    if (aOut.enabled && aOut.source.empty()) {
      aErrCode = "invalid_request";
      aErrMsg = "enabled document-start script must have non-empty source";
      return false;
    }
    return true;
  }

  if (cmdType == "read_wasm_memory") {
    aOut.kind = ControlCommandKind::ReadWasmMemory;
    const JsonVal* tab = cmd->Get("tab_id");
    const JsonVal* mod = cmd->Get("module_sha256");
    const JsonVal* off = cmd->Get("offset");
    const JsonVal* len = cmd->Get("length");
    if (!tab || !tab->AsUint32(aOut.tabId) || !mod ||
        !mod->AsString(aOut.moduleSha256) ||
        !FoxTraceControlServer::IsValidSha256Hex(aOut.moduleSha256) || !off ||
        !off->AsUint64(aOut.memoryOffset) || !len ||
        !len->AsUint32(aOut.memoryLength) || aOut.memoryLength == 0 ||
        aOut.memoryLength > kMaxWasmMemoryReadBytes ||
        aOut.memoryOffset >
            (UINT64_MAX - static_cast<uint64_t>(aOut.memoryLength))) {
      aErrCode = "invalid_request";
      aErrMsg = "invalid read_wasm_memory request or length > 1 MiB";
      return false;
    }
    if (const JsonVal* f = cmd->Get("frame_id")) {
      (void)f->AsUint64(aOut.frameId);
    }
    if (const JsonVal* inst = cmd->Get("instance_id")) {
      (void)inst->AsUint64(aOut.instanceId);
    }
    if (const JsonVal* midx = cmd->Get("memory_index")) {
      (void)midx->AsUint32(aOut.memoryIndex);
    }
    return true;
  }

  if (cmdType == "debugger_command") {
    aOut.kind = ControlCommandKind::DebuggerCommand;
    const JsonVal* tab = cmd->Get("tab_id");
    const JsonVal* act = cmd->Get("action");
    if (!tab || !tab->AsUint32(aOut.tabId) || !act ||
        act->type != JsonVal::Type::Object) {
      aErrCode = "invalid_request";
      aErrMsg = "invalid debugger_command request";
      return false;
    }
    const JsonVal* actKind = act->Get("action");
    if (!actKind || !actKind->AsString(aOut.debuggerAction)) {
      aErrCode = "invalid_request";
      aErrMsg = "missing debugger action";
      return false;
    }
    if (aOut.debuggerAction == "set_breakpoint") {
      const JsonVal* sha = act->Get("script_sha256");
      const JsonVal* ln = act->Get("line");
      if (!sha || !sha->AsString(aOut.scriptSha256) ||
          !FoxTraceControlServer::IsValidSha256Hex(aOut.scriptSha256) || !ln ||
          !ln->AsUint32(aOut.line) || aOut.line == 0) {
        aErrCode = "invalid_request";
        aErrMsg = "invalid set_breakpoint fields";
        return false;
      }
      if (const JsonVal* c = act->Get("column")) {
        (void)c->AsUint32(aOut.column);
      }
      if (const JsonVal* cond = act->Get("condition")) {
        (void)cond->AsString(aOut.condition);
        if (aOut.condition.size() > 16384u) {
          aErrCode = "invalid_request";
          aErrMsg = "breakpoint condition exceeds 16 KiB";
          return false;
        }
      }
    } else if (aOut.debuggerAction == "remove_breakpoint") {
      const JsonVal* bpid = act->Get("breakpoint_id");
      if (!bpid || !bpid->AsUint64(aOut.breakpointId)) {
        aErrCode = "invalid_request";
        aErrMsg = "missing breakpoint_id";
        return false;
      }
    } else if (aOut.debuggerAction == "inspect_stack") {
      if (const JsonVal* mf = act->Get("max_frames")) {
        if (!mf->AsUint32(aOut.maxFrames) || aOut.maxFrames == 0 ||
            aOut.maxFrames > 128u) {
          aErrCode = "invalid_request";
          aErrMsg = "max_frames out of bounds";
          return false;
        }
      }
    } else if (aOut.debuggerAction != "status" &&
               aOut.debuggerAction != "resume" &&
               aOut.debuggerAction != "step_over" &&
               aOut.debuggerAction != "step_into" &&
               aOut.debuggerAction != "step_out") {
      aErrCode = "invalid_request";
      aErrMsg = "unknown debugger action";
      return false;
    }
    return true;
  }

  if (cmdType == "request_shutdown_flush") {
    aOut.kind = ControlCommandKind::RequestShutdownFlush;
    aOut.timeoutMs = 3000u;
    if (const JsonVal* t = cmd->Get("timeout_ms")) {
      (void)t->AsUint32(aOut.timeoutMs);
    }
    if (aOut.timeoutMs > 60000u) {
      aOut.timeoutMs = 60000u;
    }
    return true;
  }

  aErrCode = "invalid_request";
  aErrMsg = "unknown control command type";
  return false;
}

std::string SerializeControlResponse(uint64_t aRequestId,
                                     const ControlReplyData& aReply) {
  std::string out = "{\"schema\":\"foxtrace.control.v1\",\"request_id\":";
  out += std::to_string(aRequestId);
  out += ",\"ok\":";
  out += aReply.ok ? "true" : "false";
  if (!aReply.ok) {
    out += ",\"error_code\":\"";
    out += EscapeJsonStr(
        aReply.errorCode.empty() ? "internal_error" : aReply.errorCode);
    out += "\",\"error_message\":\"";
    out += EscapeJsonStr(aReply.errorMessage);
    out += "\"";
  } else if (!aReply.payloadJson.empty()) {
    out += ",\"payload\":";
    out += aReply.payloadJson;
  }
  out += "}";
  return out;
}

#ifdef _WIN32

HANDLE ToHandle(std::uintptr_t aRaw) noexcept {
  return reinterpret_cast<HANDLE>(aRaw);
}

std::uintptr_t FromHandle(HANDLE aHandle) noexcept {
  return reinterpret_cast<std::uintptr_t>(aHandle);
}

bool IsValidHandle(HANDLE aHandle) noexcept {
  return aHandle != nullptr && aHandle != INVALID_HANDLE_VALUE;
}

std::wstring Utf8ToWide(std::string_view aUtf8) {
  if (aUtf8.empty() || aUtf8.size() > 32768u) {
    return {};
  }
  const int needed = ::MultiByteToWideChar(
      CP_UTF8, MB_ERR_INVALID_CHARS, aUtf8.data(),
      static_cast<int>(aUtf8.size()), nullptr, 0);
  if (needed <= 0) {
    return {};
  }
  std::wstring out(static_cast<size_t>(needed), L'\0');
  const int written = ::MultiByteToWideChar(
      CP_UTF8, MB_ERR_INVALID_CHARS, aUtf8.data(),
      static_cast<int>(aUtf8.size()), out.data(), needed);
  if (written != needed) {
    return {};
  }
  return out;
}

bool BuildCurrentUserOnlySddl(std::wstring& aOutSddl) {
  aOutSddl.clear();
  HANDLE tokenHandle = nullptr;
  if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &tokenHandle)) {
    return false;
  }
  DWORD needed = 0;
  ::GetTokenInformation(tokenHandle, TokenUser, nullptr, 0, &needed);
  if (needed < sizeof(TOKEN_USER)) {
    ::CloseHandle(tokenHandle);
    return false;
  }
  std::vector<uint8_t> buf(needed, 0);
  const BOOL ok = ::GetTokenInformation(tokenHandle, TokenUser, buf.data(),
                                        needed, &needed);
  ::CloseHandle(tokenHandle);
  if (!ok || needed < sizeof(TOKEN_USER)) {
    return false;
  }
  const auto* tokenUser = reinterpret_cast<const TOKEN_USER*>(buf.data());
  if (!tokenUser->User.Sid) {
    return false;
  }
  LPWSTR sidStr = nullptr;
  if (!::ConvertSidToStringSidW(tokenUser->User.Sid, &sidStr) || !sidStr) {
    return false;
  }
  aOutSddl = L"D:P(A;;GA;;;";
  aOutSddl += sidStr;
  aOutSddl += L")";
  ::LocalFree(sidStr);
  return true;
}

HANDLE CreateRestrictedControlPipe(std::string_view aPipeName,
                                   bool aFirstInstance) {
  const std::wstring wideName = Utf8ToWide(aPipeName);
  std::wstring sddl;
  if (wideName.empty() || !BuildCurrentUserOnlySddl(sddl)) {
    return INVALID_HANDLE_VALUE;
  }
  PSECURITY_DESCRIPTOR sd = nullptr;
  if (!::ConvertStringSecurityDescriptorToSecurityDescriptorW(
          sddl.c_str(), SDDL_REVISION_1, &sd, nullptr) ||
      !sd) {
    return INVALID_HANDLE_VALUE;
  }
  SECURITY_ATTRIBUTES sa{};
  sa.nLength = sizeof(SECURITY_ATTRIBUTES);
  sa.lpSecurityDescriptor = sd;
  sa.bInheritHandle = FALSE;

  const DWORD openMode =
      PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED |
      (aFirstInstance ? FILE_FLAG_FIRST_PIPE_INSTANCE : 0u);
  const DWORD pipeMode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT |
                         PIPE_REJECT_REMOTE_CLIENTS;
  HANDLE h = ::CreateNamedPipeW(wideName.c_str(), openMode, pipeMode,
                                PIPE_UNLIMITED_INSTANCES, 65536u, 262144u,
                                5000u, &sa);
  ::LocalFree(sd);
  return h;
}

bool WaitOverlapped(HANDLE aPipe, OVERLAPPED& aOv, HANDLE aStopEvent,
                    uint32_t aTimeoutMs, DWORD& aOutTransferred) noexcept {
  aOutTransferred = 0;
  HANDLE handles[2] = {aOv.hEvent, aStopEvent};
  const DWORD count = IsValidHandle(aStopEvent) ? 2u : 1u;
  const DWORD waitRes =
      ::WaitForMultipleObjects(count, handles, FALSE, aTimeoutMs);
  if (waitRes == WAIT_OBJECT_0) {
    return ::GetOverlappedResult(aPipe, &aOv, &aOutTransferred, FALSE) != 0;
  }
  ::CancelIoEx(aPipe, &aOv);
  DWORD ignored = 0;
  ::GetOverlappedResult(aPipe, &aOv, &ignored, TRUE);
  return false;
}

bool ReadExactServer(HANDLE aPipe, HANDLE aIoEvent, HANDLE aStopEvent,
                     uint8_t* aOut, size_t aLen, uint32_t aTimeoutMs) noexcept {
  size_t off = 0;
  while (off < aLen) {
    const size_t rem = aLen - off;
    const DWORD chunk = static_cast<DWORD>(
        rem < kMaxWin32ChunkBytes ? rem : kMaxWin32ChunkBytes);
    ::ResetEvent(aIoEvent);
    OVERLAPPED ov{};
    ov.hEvent = aIoEvent;
    DWORD got = 0;
    if (!::ReadFile(aPipe, aOut + off, chunk, &got, &ov)) {
      if (::GetLastError() != ERROR_IO_PENDING) {
        return false;
      }
      if (!WaitOverlapped(aPipe, ov, aStopEvent, aTimeoutMs, got)) {
        return false;
      }
    }
    if (got == 0) {
      return false;
    }
    off += static_cast<size_t>(got);
  }
  return true;
}

bool WriteAllServer(HANDLE aPipe, HANDLE aIoEvent, HANDLE aStopEvent,
                    const uint8_t* aData, size_t aLen,
                    uint32_t aTimeoutMs) noexcept {
  size_t off = 0;
  while (off < aLen) {
    const size_t rem = aLen - off;
    const DWORD chunk = static_cast<DWORD>(
        rem < kMaxWin32ChunkBytes ? rem : kMaxWin32ChunkBytes);
    ::ResetEvent(aIoEvent);
    OVERLAPPED ov{};
    ov.hEvent = aIoEvent;
    DWORD written = 0;
    if (!::WriteFile(aPipe, aData + off, chunk, &written, &ov)) {
      if (::GetLastError() != ERROR_IO_PENDING) {
        return false;
      }
      if (!WaitOverlapped(aPipe, ov, aStopEvent, aTimeoutMs, written)) {
        return false;
      }
    }
    if (written == 0) {
      return false;
    }
    off += static_cast<size_t>(written);
  }
  return true;
}

#endif  // _WIN32

}  // namespace

FoxTraceControlServer::~FoxTraceControlServer() { Stop(); }

bool FoxTraceControlServer::IsValidControlPipeName(
    std::string_view aPipeName) noexcept {
  constexpr std::string_view kPrefix = "\\\\.\\pipe\\foxtrace-ctl-";
  if (aPipeName.size() <= kPrefix.size() || aPipeName.size() > 256u) {
    return false;
  }
  if (aPipeName.substr(0, kPrefix.size()) != kPrefix) {
    return false;
  }
  const std::string_view suffix = aPipeName.substr(kPrefix.size());
  for (char c : suffix) {
    const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                    (c >= '0' && c <= '9') || c == '-' || c == '_';
    if (!ok) {
      return false;
    }
  }
  return true;
}

bool FoxTraceControlServer::IsValidSha256Hex(std::string_view aHex) noexcept {
  if (aHex.size() != 64u) {
    return false;
  }
  for (char c : aHex) {
    if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
      return false;
    }
  }
  return true;
}

bool FoxTraceControlServer::IsExactHttpOrigin(
    std::string_view aOrigin) noexcept {
  std::string_view authority;
  if (aOrigin.size() > 8u && aOrigin.substr(0, 8u) == "https://") {
    authority = aOrigin.substr(8u);
  } else if (aOrigin.size() > 7u && aOrigin.substr(0, 7u) == "http://") {
    authority = aOrigin.substr(7u);
  } else {
    return false;
  }
  if (authority.empty() || authority.size() > 255u) {
    return false;
  }
  for (char c : authority) {
    if (c == '/' || c == '\\' || c == '?' || c == '#' || c == '*' ||
        c == '@' || static_cast<unsigned char>(c) <= 0x20u ||
        static_cast<unsigned char>(c) == 0x7Fu) {
      return false;
    }
  }
  if (authority.front() == '[') {
    const size_t close = authority.find(']');
    if (close == std::string_view::npos || close <= 1u) {
      return false;
    }
    const std::string_view tail = authority.substr(close + 1u);
    if (tail.empty()) {
      return true;
    }
    if (tail.size() < 2u || tail[0] != ':') {
      return false;
    }
    uint32_t port = 0;
    for (size_t i = 1u; i < tail.size(); ++i) {
      if (tail[i] < '0' || tail[i] > '9') {
        return false;
      }
      port = port * 10u + static_cast<uint32_t>(tail[i] - '0');
      if (port > 65535u) {
        return false;
      }
    }
    return port > 0u;
  }
  if (authority.find('[') != std::string_view::npos ||
      authority.find(']') != std::string_view::npos) {
    return false;
  }
  const size_t colon = authority.rfind(':');
  if (colon != std::string_view::npos) {
    if (colon == 0u || colon + 1u >= authority.size() ||
        authority.find(':') != colon) {
      return false;
    }
    uint32_t port = 0;
    for (size_t i = colon + 1u; i < authority.size(); ++i) {
      if (authority[i] < '0' || authority[i] > '9') {
        return false;
      }
      port = port * 10u + static_cast<uint32_t>(authority[i] - '0');
      if (port > 65535u) {
        return false;
      }
    }
    return port > 0u;
  }
  return true;
}

bool FoxTraceControlServer::Start(const ControlServerConfig& aConfig,
                                  RequestHandler aHandler) {
  if (mRunning.exchange(true, std::memory_order_acq_rel)) {
    return false;
  }
  if (aConfig.sessionId == 0 || !aHandler ||
      !IsValidControlPipeName(aConfig.pipeName)) {
    mRunning.store(false, std::memory_order_release);
    return false;
  }

  mPipeName = aConfig.pipeName;
  mSessionId = aConfig.sessionId;
  mToken = aConfig.token;
  mIoTimeoutMs = aConfig.ioTimeoutMs > 0 ? aConfig.ioTimeoutMs : 10000u;
  mHandler = std::move(aHandler);
  mStopping.store(false, std::memory_order_release);

#ifdef _WIN32
  HANDLE stopEvent = ::CreateEventW(nullptr, TRUE, FALSE, nullptr);
  if (!IsValidHandle(stopEvent)) {
    WipeBytes(mToken.data(), mToken.size());
    mRunning.store(false, std::memory_order_release);
    return false;
  }
  HANDLE firstPipe = CreateRestrictedControlPipe(mPipeName, true);
  if (!IsValidHandle(firstPipe)) {
    ::CloseHandle(stopEvent);
    WipeBytes(mToken.data(), mToken.size());
    mRunning.store(false, std::memory_order_release);
    return false;
  }
  mStopEvent = FromHandle(stopEvent);
  mInitialPipe = FromHandle(firstPipe);
  mThread = std::thread(&FoxTraceControlServer::ServerLoop, this);
  return true;
#else
  WipeBytes(mToken.data(), mToken.size());
  mRunning.store(false, std::memory_order_release);
  return false;
#endif
}

void FoxTraceControlServer::Stop() {
  if (!mRunning.exchange(false, std::memory_order_acq_rel)) {
    return;
  }
  mStopping.store(true, std::memory_order_release);
#ifdef _WIN32
  if (IsValidHandle(ToHandle(mStopEvent))) {
    ::SetEvent(ToHandle(mStopEvent));
  }
#endif
  if (mThread.joinable()) {
    mThread.join();
  }
#ifdef _WIN32
  if (IsValidHandle(ToHandle(mInitialPipe))) {
    ::CloseHandle(ToHandle(mInitialPipe));
    mInitialPipe = 0;
  }
  if (IsValidHandle(ToHandle(mStopEvent))) {
    ::CloseHandle(ToHandle(mStopEvent));
    mStopEvent = 0;
  }
#endif
  WipeBytes(mToken.data(), mToken.size());
}

void FoxTraceControlServer::ServerLoop() {
#ifdef _WIN32
  HANDLE ioEvent = ::CreateEventW(nullptr, TRUE, FALSE, nullptr);
  if (!IsValidHandle(ioEvent)) {
    return;
  }
  HANDLE currentPipe = ToHandle(mInitialPipe);
  mInitialPipe = 0;

  while (!mStopping.load(std::memory_order_acquire)) {
    if (!IsValidHandle(currentPipe)) {
      currentPipe = CreateRestrictedControlPipe(mPipeName, false);
      if (!IsValidHandle(currentPipe)) {
        ::Sleep(25);
        continue;
      }
    }

    ::ResetEvent(ioEvent);
    OVERLAPPED ov{};
    ov.hEvent = ioEvent;
    bool connected = false;
    if (::ConnectNamedPipe(currentPipe, &ov)) {
      connected = true;
    } else {
      const DWORD err = ::GetLastError();
      if (err == ERROR_PIPE_CONNECTED) {
        connected = true;
      } else if (err == ERROR_IO_PENDING) {
        DWORD ignored = 0;
        connected = WaitOverlapped(currentPipe, ov, ToHandle(mStopEvent),
                                   INFINITE, ignored);
      }
    }

    if (!connected || mStopping.load(std::memory_order_acquire)) {
      ::CloseHandle(currentPipe);
      currentPipe = INVALID_HANDLE_VALUE;
      continue;
    }

    HandleClientHandle(FromHandle(currentPipe));
    ::FlushFileBuffers(currentPipe);
    ::DisconnectNamedPipe(currentPipe);
    ::CloseHandle(currentPipe);
    currentPipe = INVALID_HANDLE_VALUE;
  }

  if (IsValidHandle(currentPipe)) {
    ::CloseHandle(currentPipe);
  }
  ::CloseHandle(ioEvent);
#endif
}

void FoxTraceControlServer::HandleClientHandle(std::uintptr_t aPipeRaw) {
#ifdef _WIN32
  HANDLE pipe = ToHandle(aPipeRaw);
  HANDLE ioEvent = ::CreateEventW(nullptr, TRUE, FALSE, nullptr);
  if (!IsValidHandle(ioEvent)) {
    return;
  }

  // 1. Authenticate 64-byte LocalIpcHello fail-closed before reading frames.
  LocalIpcHello hello{};
  const bool gotHello = ReadExactServer(
      pipe, ioEvent, ToHandle(mStopEvent), reinterpret_cast<uint8_t*>(&hello),
      sizeof(hello), kHandshakeTimeoutMs);
  const bool authOk =
      gotHello && hello.magic == kLocalIpcMagic &&
      hello.version == kLocalIpcVersion &&
      hello.size == static_cast<uint16_t>(kLocalIpcHelloSize) &&
      hello.session_id == mSessionId &&
      ConstantTimeEqual(hello.token.data(), mToken.data(), kLocalIpcTokenSize);
  WipeBytes(&hello, sizeof(hello));
  if (!authOk) {
    ::CloseHandle(ioEvent);
    return;
  }

  // 2. Serve bounded `[u32 LE len][UTF-8 JSON]` request/response frames.
  while (!mStopping.load(std::memory_order_acquire)) {
    uint8_t lenBuf[4] = {};
    if (!ReadExactServer(pipe, ioEvent, ToHandle(mStopEvent), lenBuf,
                         sizeof(lenBuf), mIoTimeoutMs)) {
      break;
    }
    const uint32_t frameLen =
        static_cast<uint32_t>(lenBuf[0]) |
        (static_cast<uint32_t>(lenBuf[1]) << 8u) |
        (static_cast<uint32_t>(lenBuf[2]) << 16u) |
        (static_cast<uint32_t>(lenBuf[3]) << 24u);
    if (frameLen == 0u || frameLen > kMaxControlFrameBytes) {
      break;
    }

    std::string reqJson(frameLen, '\0');
    if (!ReadExactServer(pipe, ioEvent, ToHandle(mStopEvent),
                         reinterpret_cast<uint8_t*>(reqJson.data()), frameLen,
                         mIoTimeoutMs)) {
      break;
    }

    ControlRequestData req{};
    std::string errCode;
    std::string errMsg;
    ControlReplyData reply;
    if (!ParseControlRequestJson(reqJson, mSessionId, req, errCode, errMsg)) {
      reply = ControlReplyData::Err(std::move(errCode), std::move(errMsg));
    } else if (mHandler) {
      reply = mHandler(req);
    } else {
      reply = ControlReplyData::Err("internal_error",
                                    "control handler unavailable");
    }

    const std::string respJson = SerializeControlResponse(req.requestId, reply);
    if (respJson.empty() || respJson.size() > kMaxControlFrameBytes) {
      break;
    }
    const uint32_t respLen = static_cast<uint32_t>(respJson.size());
    uint8_t respLenBuf[4] = {
        static_cast<uint8_t>(respLen & 0xFFu),
        static_cast<uint8_t>((respLen >> 8u) & 0xFFu),
        static_cast<uint8_t>((respLen >> 16u) & 0xFFu),
        static_cast<uint8_t>((respLen >> 24u) & 0xFFu),
    };
    if (!WriteAllServer(pipe, ioEvent, ToHandle(mStopEvent), respLenBuf,
                        sizeof(respLenBuf), mIoTimeoutMs) ||
        !WriteAllServer(pipe, ioEvent, ToHandle(mStopEvent),
                        reinterpret_cast<const uint8_t*>(respJson.data()),
                        respJson.size(), mIoTimeoutMs)) {
      break;
    }
  }

  ::CloseHandle(ioEvent);
#else
  (void)aPipeRaw;
#endif
}

}  // namespace mozilla::foxtrace
