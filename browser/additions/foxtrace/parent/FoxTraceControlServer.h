/* -*- Mode: C++; tab-width: 2; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#ifndef FOXTRACE_PARENT_FOXTRACE_CONTROL_SERVER_H_
#define FOXTRACE_PARENT_FOXTRACE_CONTROL_SERVER_H_

// Parent-process-only authenticated Windows Named Pipe Control Server
// (`\\.\pipe\foxtrace-ctl-<session_hex>-<pid>`, schema `foxtrace.control.v1`).
// Keeps <windows.h> and <sddl.h> strictly isolated in FoxTraceControlServer.cpp.

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "FoxTraceEvent.h"
#include "FoxTracePolicy.h"

namespace mozilla::foxtrace {

inline constexpr uint32_t kMaxControlFrameBytes = 16u * 1024u * 1024u;
inline constexpr uint32_t kMaxWasmMemoryReadBytes = 1024u * 1024u;
inline constexpr size_t kMaxConsoleExprBytes = 1024u * 1024u;
inline constexpr size_t kMaxDocStartSourceBytes = 2u * 1024u * 1024u;

enum class ControlCommandKind : uint8_t {
  Unknown = 0,
  UpdateArmedSites = 1,
  EvalConsole = 2,
  ArmDocumentStart = 3,
  ReadWasmMemory = 4,
  DebuggerCommand = 5,
  RequestShutdownFlush = 6,
};

struct ControlRequestData {
  uint64_t requestId = 0;
  uint64_t sessionId = 0;
  ControlCommandKind kind = ControlCommandKind::Unknown;

  // UpdateArmedSites
  std::vector<ArmedSiteEntry> armedSites;
  bool replaceArmedSites = false;

  // EvalConsole / ReadWasmMemory / DebuggerCommand
  uint32_t tabId = 0;
  uint64_t frameId = 0;
  std::string expression;
  bool ephemeralContext = false;
  uint32_t timeoutMs = 5000u;

  // ArmDocumentStart
  std::string origin;
  std::string scriptId;
  std::string source;
  bool enabled = true;

  // ReadWasmMemory
  std::string moduleSha256;
  uint64_t instanceId = 0;
  uint32_t memoryIndex = 0;
  uint64_t memoryOffset = 0;
  uint32_t memoryLength = 0;

  // DebuggerCommand
  std::string debuggerAction;
  std::string scriptSha256;
  uint32_t line = 0;
  uint32_t column = 0;
  std::string condition;
  uint64_t breakpointId = 0;
  uint32_t maxFrames = 32u;
};

struct ControlReplyData {
  bool ok = false;
  std::string errorCode;
  std::string errorMessage;
  std::string payloadJson;  // Pre-serialized JSON value when ok==true.

  static ControlReplyData Ok(std::string aPayloadJson = "{}") {
    ControlReplyData r;
    r.ok = true;
    r.payloadJson = std::move(aPayloadJson);
    return r;
  }

  static ControlReplyData Err(std::string aCode, std::string aMessage) {
    ControlReplyData r;
    r.ok = false;
    r.errorCode = std::move(aCode);
    r.errorMessage = std::move(aMessage);
    return r;
  }
};

struct ControlServerConfig {
  std::string pipeName;
  uint64_t sessionId = 0;
  std::array<uint8_t, kLocalIpcTokenSize> token{};
  uint32_t ioTimeoutMs = 10000u;
};

class FoxTraceControlServer final {
 public:
  using RequestHandler =
      std::function<ControlReplyData(const ControlRequestData&)>;

  FoxTraceControlServer() = default;
  ~FoxTraceControlServer();

  FoxTraceControlServer(const FoxTraceControlServer&) = delete;
  FoxTraceControlServer& operator=(const FoxTraceControlServer&) = delete;

  // Validates `\\.\pipe\foxtrace-ctl-...`, binds the first current-user-SID-only
  // Named Pipe server instance with PIPE_REJECT_REMOTE_CLIENTS, and starts the
  // background accept/dispatch loop. Fails closed on any DACL/bind error.
  bool Start(const ControlServerConfig& aConfig, RequestHandler aHandler);

  // Signals shutdown, cancels pending overlapped pipe I/O, joins thread, and
  // wipes the stored IPC token from memory.
  void Stop();

  [[nodiscard]] bool IsRunning() const noexcept {
    return mRunning.load(std::memory_order_acquire);
  }

  // Strict validators matching `crates/foxtrace-proto/src/control.rs`.
  [[nodiscard]] static bool IsValidControlPipeName(
      std::string_view aPipeName) noexcept;
  [[nodiscard]] static bool IsValidSha256Hex(std::string_view aHex) noexcept;
  [[nodiscard]] static bool IsExactHttpOrigin(
      std::string_view aOrigin) noexcept;

 private:
  void ServerLoop();
  void HandleClientHandle(std::uintptr_t aPipeRaw);

  std::string mPipeName;
  uint64_t mSessionId = 0;
  std::array<uint8_t, kLocalIpcTokenSize> mToken{};
  uint32_t mIoTimeoutMs = 10000u;
  RequestHandler mHandler;

  std::uintptr_t mInitialPipe = 0;
  std::uintptr_t mStopEvent = 0;
  std::atomic<bool> mRunning{false};
  std::atomic<bool> mStopping{false};
  std::thread mThread;
};

}  // namespace mozilla::foxtrace

#endif  // FOXTRACE_PARENT_FOXTRACE_CONTROL_SERVER_H_
