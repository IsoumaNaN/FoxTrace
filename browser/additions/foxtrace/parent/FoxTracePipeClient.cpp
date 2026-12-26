/* -*- Mode: C++; tab-width: 2; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "FoxTracePipeClient.h"

#include <chrono>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <utility>

#include "FoxTracePolicy.h"

#ifdef _WIN32
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  ifndef NOMINMAX
#    define NOMINMAX
#  endif
#  include <windows.h>
#endif

namespace mozilla::foxtrace {

namespace {

constexpr size_t kMaxWin32ChunkBytes = 1024u * 1024u;  // 1 MiB per I/O op
constexpr size_t kMaxTokenFileBytes = 256u;

bool IsControlEvent(EventType aType) noexcept {
  return aType == EventType::CaptureStreamEnd || aType == EventType::Gap ||
         aType == EventType::BrokerRefusal;
}

int HexNibble(char aCh) noexcept {
  if (aCh >= '0' && aCh <= '9') {
    return aCh - '0';
  }
  if (aCh >= 'a' && aCh <= 'f') {
    return 10 + (aCh - 'a');
  }
  if (aCh >= 'A' && aCh <= 'F') {
    return 10 + (aCh - 'A');
  }
  return -1;
}

std::string BytesToLowerHex(const uint8_t* aBytes, size_t aLen) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.resize(aLen * 2);
  for (size_t i = 0; i < aLen; ++i) {
    out[i * 2] = kHex[(aBytes[i] >> 4u) & 0x0Fu];
    out[i * 2 + 1] = kHex[aBytes[i] & 0x0Fu];
  }
  return out;
}

void WipeMemory(void* aPtr, size_t aLen) noexcept {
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

class ScopedWinHandle final {
 public:
  ScopedWinHandle() = default;
  explicit ScopedWinHandle(HANDLE aHandle) noexcept : mHandle(aHandle) {}
  ~ScopedWinHandle() { Reset(); }

  ScopedWinHandle(const ScopedWinHandle&) = delete;
  ScopedWinHandle& operator=(const ScopedWinHandle&) = delete;

  ScopedWinHandle(ScopedWinHandle&& aOther) noexcept
      : mHandle(aOther.Release()) {}
  ScopedWinHandle& operator=(ScopedWinHandle&& aOther) noexcept {
    if (this != &aOther) {
      Reset();
      mHandle = aOther.Release();
    }
    return *this;
  }

  [[nodiscard]] HANDLE Get() const noexcept { return mHandle; }
  [[nodiscard]] bool IsValid() const noexcept { return IsValidHandle(mHandle); }

  HANDLE Release() noexcept {
    HANDLE h = mHandle;
    mHandle = INVALID_HANDLE_VALUE;
    return h;
  }

  void Reset(HANDLE aNew = INVALID_HANDLE_VALUE) noexcept {
    if (IsValidHandle(mHandle)) {
      ::CloseHandle(mHandle);
    }
    mHandle = aNew;
  }

 private:
  HANDLE mHandle = INVALID_HANDLE_VALUE;
};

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

// Completes an overlapped read/write safely: on timeout or stop event, calls
// CancelIoEx and waits synchronously for GetOverlappedResult(..., TRUE) before
// returning so the kernel never writes into a destroyed stack OVERLAPPED.
bool WaitOverlappedResult(HANDLE aPipe, OVERLAPPED& aOv, HANDLE aStopEvent,
                          uint32_t aTimeoutMs, DWORD& aOutTransferred) noexcept {
  aOutTransferred = 0;
  HANDLE waitHandles[2] = {aOv.hEvent, aStopEvent};
  const DWORD count = IsValidHandle(aStopEvent) ? 2u : 1u;
  const DWORD waitRes =
      ::WaitForMultipleObjects(count, waitHandles, FALSE, aTimeoutMs);
  if (waitRes == WAIT_OBJECT_0) {
    return ::GetOverlappedResult(aPipe, &aOv, &aOutTransferred, FALSE) != 0;
  }
  ::CancelIoEx(aPipe, &aOv);
  DWORD ignored = 0;
  ::GetOverlappedResult(aPipe, &aOv, &ignored, TRUE);
  return false;
}

bool WriteAllOverlapped(HANDLE aPipe, HANDLE aIoEvent, HANDLE aStopEvent,
                        const uint8_t* aData, size_t aLen,
                        uint32_t aTimeoutMs) noexcept {
  if (!IsValidHandle(aPipe) || !IsValidHandle(aIoEvent)) {
    return false;
  }
  size_t offset = 0;
  while (offset < aLen) {
    const size_t remaining = aLen - offset;
    const DWORD chunk = static_cast<DWORD>(
        remaining < kMaxWin32ChunkBytes ? remaining : kMaxWin32ChunkBytes);
    ::ResetEvent(aIoEvent);
    OVERLAPPED ov{};
    ov.hEvent = aIoEvent;
    DWORD written = 0;
    const BOOL ok =
        ::WriteFile(aPipe, aData + offset, chunk, &written, &ov);
    if (!ok) {
      const DWORD err = ::GetLastError();
      if (err != ERROR_IO_PENDING) {
        return false;
      }
      if (!WaitOverlappedResult(aPipe, ov, aStopEvent, aTimeoutMs, written)) {
        return false;
      }
    }
    if (written == 0) {
      return false;
    }
    offset += static_cast<size_t>(written);
  }
  return true;
}

bool ReadExactOverlapped(HANDLE aPipe, HANDLE aIoEvent, HANDLE aStopEvent,
                         uint8_t* aOut, size_t aLen,
                         uint32_t aTimeoutMs) noexcept {
  if (!IsValidHandle(aPipe) || !IsValidHandle(aIoEvent)) {
    return false;
  }
  size_t offset = 0;
  while (offset < aLen) {
    const size_t remaining = aLen - offset;
    const DWORD chunk = static_cast<DWORD>(
        remaining < kMaxWin32ChunkBytes ? remaining : kMaxWin32ChunkBytes);
    ::ResetEvent(aIoEvent);
    OVERLAPPED ov{};
    ov.hEvent = aIoEvent;
    DWORD got = 0;
    const BOOL ok = ::ReadFile(aPipe, aOut + offset, chunk, &got, &ov);
    if (!ok) {
      const DWORD err = ::GetLastError();
      if (err != ERROR_IO_PENDING) {
        return false;
      }
      if (!WaitOverlappedResult(aPipe, ov, aStopEvent, aTimeoutMs, got)) {
        return false;
      }
    }
    if (got == 0) {
      return false;
    }
    offset += static_cast<size_t>(got);
  }
  return true;
}

ScopedWinHandle ConnectAndAuthenticatePipe(
    std::string_view aPipeName, uint64_t aSessionId,
    const std::array<uint8_t, kLocalIpcTokenSize>& aToken,
    uint32_t aConnectTimeoutMs, uint32_t aIoTimeoutMs) noexcept {
  if (!FoxTracePipeClient::IsValidLocalPipeName(aPipeName)) {
    return {};
  }
  const std::wstring widePath = Utf8ToWide(aPipeName);
  if (widePath.empty()) {
    return {};
  }

  const auto deadline =
      std::chrono::steady_clock::now() +
      std::chrono::milliseconds(aConnectTimeoutMs);

  ScopedWinHandle pipe;
  for (;;) {
    // SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS prevents the pipe server
    // from impersonating the browser process token.
    HANDLE h = ::CreateFileW(
        widePath.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
        OPEN_EXISTING,
        FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS,
        nullptr);
    if (IsValidHandle(h)) {
      pipe.Reset(h);
      break;
    }
    const DWORD err = ::GetLastError();
    if (err != ERROR_PIPE_BUSY && err != ERROR_FILE_NOT_FOUND) {
      return {};
    }
    const auto now = std::chrono::steady_clock::now();
    if (now >= deadline) {
      return {};
    }
    const auto remainMs =
        std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now)
            .count();
    const DWORD waitMs =
        remainMs > 200 ? 200u : static_cast<DWORD>(remainMs > 0 ? remainMs : 1);
    if (err == ERROR_PIPE_BUSY) {
      ::WaitNamedPipeW(widePath.c_str(), waitMs);
    } else {
      ::Sleep(waitMs < 25u ? waitMs : 25u);
    }
  }

  ScopedWinHandle ioEvent(::CreateEventW(nullptr, TRUE, FALSE, nullptr));
  if (!ioEvent.IsValid()) {
    return {};
  }

  LocalIpcHello hello{};
  hello.magic = kLocalIpcMagic;
  hello.version = kLocalIpcVersion;
  hello.size = static_cast<uint16_t>(kLocalIpcHelloSize);
  hello.session_id = aSessionId;
  hello.token = aToken;
  hello.reserved.fill(0);

  const bool sent = WriteAllOverlapped(
      pipe.Get(), ioEvent.Get(), INVALID_HANDLE_VALUE,
      reinterpret_cast<const uint8_t*>(&hello), sizeof(hello), aIoTimeoutMs);
  WipeMemory(&hello, sizeof(hello));
  if (!sent) {
    return {};
  }
  return pipe;
}

#endif  // _WIN32

}  // namespace

FoxTracePipeClient::~FoxTracePipeClient() { ShutdownAndDrain(1500); }

bool FoxTracePipeClient::IsValidLocalPipeName(
    std::string_view aPipeName) noexcept {
  constexpr std::string_view kPrefix = "\\\\.\\pipe\\foxtrace-";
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

bool FoxTracePipeClient::ReadEnvUtf8(std::string_view aName,
                                     std::string& aOut) {
  aOut.clear();
  if (aName.empty()) {
    return false;
  }
#ifdef _WIN32
  const std::wstring wName = Utf8ToWide(aName);
  if (wName.empty()) {
    return false;
  }
  const DWORD needed = ::GetEnvironmentVariableW(wName.c_str(), nullptr, 0);
  if (needed == 0 || needed > 32768u) {
    return false;
  }
  std::wstring wVal(static_cast<size_t>(needed), L'\0');
  const DWORD written =
      ::GetEnvironmentVariableW(wName.c_str(), wVal.data(), needed);
  if (written == 0 || written >= needed) {
    return false;
  }
  const int utf8Len = ::WideCharToMultiByte(
      CP_UTF8, WC_ERR_INVALID_CHARS, wVal.data(), static_cast<int>(written),
      nullptr, 0, nullptr, nullptr);
  if (utf8Len <= 0) {
    return false;
  }
  aOut.resize(static_cast<size_t>(utf8Len));
  const int conv = ::WideCharToMultiByte(
      CP_UTF8, WC_ERR_INVALID_CHARS, wVal.data(), static_cast<int>(written),
      aOut.data(), utf8Len, nullptr, nullptr);
  if (conv != utf8Len) {
    aOut.clear();
    return false;
  }
  return true;
#else
  std::string key(aName);
  const char* val = std::getenv(key.c_str());
  if (!val || val[0] == '\0') {
    return false;
  }
  aOut.assign(val);
  return true;
#endif
}

bool FoxTracePipeClient::LoadTokenFile(
    std::string_view aPath,
    std::array<uint8_t, kLocalIpcTokenSize>& aOutToken) noexcept {
  aOutToken.fill(0);
  if (aPath.empty()) {
    return false;
  }
  std::string raw(kMaxTokenFileBytes, '\0');
  size_t got = 0;

#ifdef _WIN32
  const std::wstring wPath = Utf8ToWide(aPath);
  if (wPath.empty()) {
    return false;
  }
  ScopedWinHandle file(::CreateFileW(
      wPath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
      FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr));
  if (!file.IsValid()) {
    return false;
  }
  LARGE_INTEGER fileSize{};
  if (!::GetFileSizeEx(file.Get(), &fileSize) || fileSize.QuadPart <= 0 ||
      fileSize.QuadPart > static_cast<LONGLONG>(kMaxTokenFileBytes)) {
    return false;
  }
  DWORD bytesRead = 0;
  if (!::ReadFile(file.Get(), raw.data(),
                  static_cast<DWORD>(fileSize.QuadPart), &bytesRead, nullptr) ||
      bytesRead != static_cast<DWORD>(fileSize.QuadPart)) {
    WipeMemory(raw.data(), raw.size());
    return false;
  }
  got = static_cast<size_t>(bytesRead);
#else
  std::string pathStr(aPath);
  std::ifstream in(pathStr, std::ios::binary | std::ios::ate);
  if (!in.is_open()) {
    return false;
  }
  const std::streamoff fsize = in.tellg();
  if (fsize <= 0 || static_cast<size_t>(fsize) > kMaxTokenFileBytes) {
    return false;
  }
  in.seekg(0, std::ios::beg);
  in.read(raw.data(), static_cast<std::streamsize>(fsize));
  const std::streamsize g = in.gcount();
  if (g != fsize) {
    WipeMemory(raw.data(), raw.size());
    return false;
  }
  got = static_cast<size_t>(g);
#endif
  raw.resize(got);

  size_t start = 0;
  size_t end = raw.size();
  while (start < end && (raw[start] == ' ' || raw[start] == '\t' ||
                         raw[start] == '\r' || raw[start] == '\n')) {
    ++start;
  }
  while (end > start && (raw[end - 1] == ' ' || raw[end - 1] == '\t' ||
                         raw[end - 1] == '\r' || raw[end - 1] == '\n')) {
    --end;
  }
  const size_t hexLen = end - start;
  if (hexLen != kLocalIpcTokenSize * 2u) {
    WipeMemory(raw.data(), raw.size());
    return false;
  }

  for (size_t i = 0; i < kLocalIpcTokenSize; ++i) {
    const int hi = HexNibble(raw[start + i * 2u]);
    const int lo = HexNibble(raw[start + i * 2u + 1u]);
    if (hi < 0 || lo < 0) {
      WipeMemory(raw.data(), raw.size());
      aOutToken.fill(0);
      return false;
    }
    aOutToken[i] = static_cast<uint8_t>((hi << 4) | lo);
  }

  WipeMemory(raw.data(), raw.size());
  return true;
}

bool FoxTracePipeClient::Start(const PipeClientConfig& aConfig,
                               DisconnectCallback aOnDisconnect) {
  if (mStarted.exchange(true, std::memory_order_acq_rel)) {
    return false;
  }
  if (aConfig.sessionId == 0 ||
      !IsValidLocalPipeName(aConfig.eventPipeName)) {
    mStarted.store(false, std::memory_order_release);
    return false;
  }

  mSessionId = aConfig.sessionId;
  mIoTimeoutMs = aConfig.ioTimeoutMs > 0 ? aConfig.ioTimeoutMs : 5000u;
  mOnDisconnect = std::move(aOnDisconnect);
  mArtifactEventsEnabled.store(aConfig.artifactEventsEnabled,
                               std::memory_order_release);
  mStopping.store(false, std::memory_order_release);
  mArtifactStopping.store(false, std::memory_order_release);
  mRecordingStopping.store(false, std::memory_order_release);
  mDisconnectSignaled.store(false, std::memory_order_release);
  {
    std::lock_guard<std::mutex> lock(mRecordingMutex);
    mRecordingQueue.clear();
    mQueuedRecordingBytes = 0;
    mRecordingSeq = 0;
  }
  {
    std::lock_guard<std::mutex> lock(mEventMutex);
    mStream0Seq = 0;
    mStream1Seq = 0;
    mStream0Ended = false;
    mStream1Ended = false;
  }

#ifdef _WIN32
  ScopedWinHandle stopEvent(::CreateEventW(nullptr, TRUE, FALSE, nullptr));
  if (!stopEvent.IsValid()) {
    mStarted.store(false, std::memory_order_release);
    return false;
  }

  ScopedWinHandle evPipe = ConnectAndAuthenticatePipe(
      aConfig.eventPipeName, aConfig.sessionId, aConfig.token,
      aConfig.connectTimeoutMs, mIoTimeoutMs);
  if (!evPipe.IsValid()) {
    mStarted.store(false, std::memory_order_release);
    return false;
  }

  ScopedWinHandle artPipe;
  if (!aConfig.artifactPipeName.empty()) {
    if (!IsValidLocalPipeName(aConfig.artifactPipeName)) {
      mStarted.store(false, std::memory_order_release);
      return false;
    }
    artPipe = ConnectAndAuthenticatePipe(
        aConfig.artifactPipeName, aConfig.sessionId, aConfig.token,
        aConfig.connectTimeoutMs, mIoTimeoutMs);
    // Artifact pipe is required whenever configured; fail closed if handshake
    // fails so we never silently lose artifacts.
    if (!artPipe.IsValid()) {
      mStarted.store(false, std::memory_order_release);
      return false;
    }
  }

  ScopedWinHandle recPipe;
  if (!aConfig.recordingPipeName.empty() &&
      aConfig.recordingMode != RecordingMode::Off) {
    if (IsValidLocalPipeName(aConfig.recordingPipeName)) {
      recPipe = ConnectAndAuthenticatePipe(
          aConfig.recordingPipeName, aConfig.sessionId, aConfig.token,
          aConfig.connectTimeoutMs, mIoTimeoutMs);
      if (recPipe.IsValid()) {
        ScopedWinHandle hdrEvent(::CreateEventW(nullptr, TRUE, FALSE, nullptr));
        RecordingFileHeader fhdr{};
        fhdr.magic = kFtrecMagic;
        fhdr.version = kFtrecVersion;
        fhdr.header_size = static_cast<uint16_t>(kFtrecFileHeaderSize);
        fhdr.mode = static_cast<uint16_t>(aConfig.recordingMode);
        fhdr.flags = RecordingFlags::kNone;
        fhdr.session_id = aConfig.sessionId;
        fhdr.process_id = CurrentProcessId();
        fhdr.thread_id = CurrentThreadId();
        fhdr.started_monotonic_ns = MonotonicTimeNs();
        fhdr.reserved.fill(0);
        if (!hdrEvent.IsValid() ||
            !WriteAllOverlapped(recPipe.Get(), hdrEvent.Get(),
                                INVALID_HANDLE_VALUE,
                                reinterpret_cast<const uint8_t*>(&fhdr),
                                sizeof(fhdr), mIoTimeoutMs)) {
          recPipe.Reset();
        }
      }
    }
  }

  mStopEvent = FromHandle(stopEvent.Release());
  mEventPipe = FromHandle(evPipe.Release());
  mEventConnected.store(true, std::memory_order_release);

  if (artPipe.IsValid()) {
    mArtifactPipe = FromHandle(artPipe.Release());
    mArtifactConnected.store(true, std::memory_order_release);
  }
  if (recPipe.IsValid()) {
    mRecordingPipe = FromHandle(recPipe.Release());
    mRecordingConnected.store(true, std::memory_order_release);
  }

  mEventThread = std::thread(&FoxTracePipeClient::EventWriterLoop, this);
  if (mArtifactConnected.load(std::memory_order_acquire)) {
    mArtifactThread =
        std::thread(&FoxTracePipeClient::ArtifactWriterLoop, this);
  }
  if (mRecordingConnected.load(std::memory_order_acquire)) {
    mRecordingThread =
        std::thread(&FoxTracePipeClient::RecordingWriterLoop, this);
  }
  return true;
#else
  (void)aConfig;
  mStarted.store(false, std::memory_order_release);
  return false;
#endif
}

bool FoxTracePipeClient::EnqueueEvent(const EventRecord& aRecord) noexcept {
  if (!mEventConnected.load(std::memory_order_acquire)) {
    return false;
  }
  const EventType evType = static_cast<EventType>(aRecord.header.event_type);
  const bool control = IsControlEvent(evType);

  {
    std::lock_guard<std::mutex> lock(mEventMutex);
    if (mStopping.load(std::memory_order_acquire) && !control) {
      return false;
    }
    const size_t limit =
        control ? kMaxPendingEvents : (kMaxPendingEvents - kControlEventReserve);
    if (mEventQueue.size() >= limit) {
      mDroppedEvents.fetch_add(1, std::memory_order_relaxed);
      return false;
    }
    mEventQueue.push_back(aRecord);
  }
  mEventCv.notify_one();
  return true;
}

bool FoxTracePipeClient::EnqueueSequencedEvent(EventRecord& aRecord,
                                               uint32_t aStreamId) noexcept {
  if (!mEventConnected.load(std::memory_order_acquire)) {
    return false;
  }
  if (aStreamId > 1u) {
    return false;
  }
  const EventType evType = static_cast<EventType>(aRecord.header.event_type);
  const bool control = IsControlEvent(evType);

  {
    std::lock_guard<std::mutex> lock(mEventMutex);
    const bool streamEnded = (aStreamId == 0u) ? mStream0Ended : mStream1Ended;
    if (streamEnded || (mStopping.load(std::memory_order_acquire) && !control)) {
      return false;
    }
    const size_t limit =
        control ? kMaxPendingEvents : (kMaxPendingEvents - kControlEventReserve);
    if (mEventQueue.size() >= limit) {
      mDroppedEvents.fetch_add(1, std::memory_order_relaxed);
      return false;
    }
    uint64_t& seq = (aStreamId == 0u) ? mStream0Seq : mStream1Seq;
    ++seq;
    aRecord.header.stream_id = aStreamId;
    aRecord.header.sequence_number = seq;
    if (aRecord.header.monotonic_time_ns == 0) {
      aRecord.header.monotonic_time_ns = MonotonicTimeNs();
    }
    mEventQueue.push_back(aRecord);
  }
  mEventCv.notify_one();
  return true;
}

bool FoxTracePipeClient::EnqueueParentStreamEnd(uint32_t aStreamId,
                                                uint64_t aExtraDropped,
                                                uint64_t aRefused) noexcept {
  if (!mEventConnected.load(std::memory_order_acquire) || aStreamId > 1u) {
    return false;
  }
  {
    std::lock_guard<std::mutex> lock(mEventMutex);
    bool& ended = (aStreamId == 0u) ? mStream0Ended : mStream1Ended;
    if (ended) {
      return true;
    }
    uint64_t& seq = (aStreamId == 0u) ? mStream0Seq : mStream1Seq;
    // Stream 1 (artifact status) only needs a CaptureStreamEnd if at least one
    // record was emitted on it; stream 0 always emits a ledger on shutdown.
    if (aStreamId == 1u && seq == 0) {
      ended = true;
      return true;
    }
    if (mEventQueue.size() >= kMaxPendingEvents) {
      return false;
    }
    const uint64_t lastSeq = seq;
    const uint64_t firstSeq = lastSeq > 0 ? 1u : 0u;
    ended = true;
    ++seq;

    EventRecord endRec{};
    endRec.header.category = static_cast<uint16_t>(EventCategory::Runtime);
    endRec.header.event_type =
        static_cast<uint16_t>(EventType::CaptureStreamEnd);
    endRec.header.session_id = mSessionId;
    endRec.header.process_id = CurrentProcessId();
    endRec.header.thread_id = CurrentThreadId();
    endRec.header.stream_id = aStreamId;
    endRec.header.sequence_number = seq;
    endRec.header.monotonic_time_ns = MonotonicTimeNs();
    FormatStreamEndPayload(endRec, firstSeq, lastSeq, aExtraDropped, aRefused);
    mEventQueue.push_back(endRec);
  }
  mEventCv.notify_one();
  return true;
}

bool FoxTracePipeClient::EnqueueArtifact(PendingArtifact&& aArtifact) noexcept {
  if (!mArtifactConnected.load(std::memory_order_acquire) ||
      mStopping.load(std::memory_order_acquire)) {
    mDroppedArtifacts.fetch_add(1, std::memory_order_relaxed);
    EmitArtifactLifecycleEvent(
        EventType::ArtifactCaptureFailed, aArtifact.artifactId,
        aArtifact.creatorEventId, aArtifact.requestId,
        static_cast<int64_t>(aArtifact.body.size()),
        static_cast<int32_t>(ArtifactAckStatus::IoError),
        "artifact_pipe_disconnected");
    return false;
  }

  if (aArtifact.metaJson.size() > kMaxArtifactMetaBytes ||
      aArtifact.body.size() > kMaxArtifactBytes) {
    mDroppedArtifacts.fetch_add(1, std::memory_order_relaxed);
    EmitArtifactLifecycleEvent(
        EventType::ArtifactCaptureFailed, aArtifact.artifactId,
        aArtifact.creatorEventId, aArtifact.requestId,
        static_cast<int64_t>(aArtifact.body.size()),
        static_cast<int32_t>(ArtifactAckStatus::Oversized),
        "artifact_exceeds_max_limits");
    return false;
  }

  const size_t itemBytes = aArtifact.metaJson.size() + aArtifact.body.size();
  bool backpressure = false;
  uint64_t rejectedArtId = 0;
  uint64_t rejectedCreatorId = 0;
  uint64_t rejectedReqId = 0;
  int64_t rejectedBodyLen = 0;
  {
    std::lock_guard<std::mutex> lock(mArtifactMutex);
    if (mArtifactStopping.load(std::memory_order_acquire) ||
        mArtifactQueue.size() >= kMaxPendingArtifacts ||
        itemBytes > kMaxPendingArtifactBytes ||
        mQueuedArtifactBytes > kMaxPendingArtifactBytes - itemBytes) {
      backpressure = true;
      rejectedArtId = aArtifact.artifactId;
      rejectedCreatorId = aArtifact.creatorEventId;
      rejectedReqId = aArtifact.requestId;
      rejectedBodyLen = static_cast<int64_t>(aArtifact.body.size());
    } else {
      mQueuedArtifactBytes += itemBytes;
      mArtifactQueue.push_back(std::move(aArtifact));
    }
  }
  if (backpressure) {
    mDroppedArtifacts.fetch_add(1, std::memory_order_relaxed);
    EmitArtifactLifecycleEvent(
        EventType::ArtifactCaptureFailed, rejectedArtId, rejectedCreatorId,
        rejectedReqId, rejectedBodyLen,
        static_cast<int32_t>(ArtifactAckStatus::Oversized),
        "artifact_queue_backpressure");
    return false;
  }
  mArtifactCv.notify_one();
  return true;
}

bool FoxTracePipeClient::EnqueueRecordingChunk(
    PendingRecordingChunk&& aChunk) noexcept {
  if (!mRecordingConnected.load(std::memory_order_acquire) ||
      mRecordingStopping.load(std::memory_order_acquire) ||
      mStopping.load(std::memory_order_acquire)) {
    return false;
  }
  if (aChunk.payload.size() > kMaxRecordingChunkBytes) {
    mDroppedRecordingChunks.fetch_add(1, std::memory_order_relaxed);
    return false;
  }
  const size_t itemBytes = aChunk.payload.size();
  {
    std::lock_guard<std::mutex> lock(mRecordingMutex);
    if (mRecordingStopping.load(std::memory_order_acquire) ||
        mRecordingQueue.size() >= kMaxPendingRecordingChunks ||
        itemBytes > kMaxPendingRecordingBytes ||
        mQueuedRecordingBytes > kMaxPendingRecordingBytes - itemBytes) {
      mDroppedRecordingChunks.fetch_add(1, std::memory_order_relaxed);
      return false;
    }
    mQueuedRecordingBytes += itemBytes;
    mRecordingQueue.push_back(std::move(aChunk));
  }
  mRecordingCv.notify_one();
  return true;
}

void FoxTracePipeClient::ShutdownAndDrain(uint32_t aTimeoutMs) {
  if (!mStarted.exchange(false, std::memory_order_acq_rel)) {
    return;
  }

  const auto deadline =
      std::chrono::steady_clock::now() + std::chrono::milliseconds(aTimeoutMs);

  // Phase 1: Drain artifact queue first so all ArtifactCaptured /
  // ArtifactCaptureFailed lifecycle events enqueue before closing event stream.
  mArtifactStopping.store(true, std::memory_order_release);
  mArtifactCv.notify_all();
  {
    std::unique_lock<std::mutex> lock(mArtifactMutex);
    mArtifactDrainedCv.wait_until(lock, deadline, [this]() {
      return mArtifactQueue.empty() ||
             !mArtifactConnected.load(std::memory_order_acquire);
    });
  }
  if (mArtifactThread.joinable()) {
    // If still blocked on I/O past deadline, signal stopEvent below after
    // checking whether queue drained; otherwise ArtifactWriterLoop exits now.
    bool drained = false;
    {
      std::lock_guard<std::mutex> lock(mArtifactMutex);
      drained = mArtifactQueue.empty();
    }
    if (!drained) {
#ifdef _WIN32
      if (IsValidHandle(ToHandle(mStopEvent))) {
        ::SetEvent(ToHandle(mStopEvent));
      }
#endif
    }
    mArtifactCv.notify_all();
    mArtifactThread.join();
  }

  // Phase 1b: Drain deterministic recording chunks so foxtrace-recorder.exe
  // receives a clean EOF and seals the 56B SHA-256 RecordingFooter.
  mRecordingStopping.store(true, std::memory_order_release);
  mRecordingCv.notify_all();
  {
    std::unique_lock<std::mutex> lock(mRecordingMutex);
    mRecordingDrainedCv.wait_until(lock, deadline, [this]() {
      return mRecordingQueue.empty() ||
             !mRecordingConnected.load(std::memory_order_acquire);
    });
  }
  if (mRecordingThread.joinable()) {
    bool recDrained = false;
    {
      std::lock_guard<std::mutex> lock(mRecordingMutex);
      recDrained = mRecordingQueue.empty();
    }
    if (!recDrained) {
#ifdef _WIN32
      if (IsValidHandle(ToHandle(mStopEvent))) {
        ::SetEvent(ToHandle(mStopEvent));
      }
#endif
    }
    mRecordingCv.notify_all();
    mRecordingThread.join();
  }

  // Emit CaptureStreamEnd for Parent's dedicated artifact-status stream
  // (stream_id = 1) atomically under mEventMutex if any lifecycle events were
  // emitted on it.
  (void)EnqueueParentStreamEnd(
      1u, mDroppedArtifacts.load(std::memory_order_acquire), 0);

  // Phase 2: Drain event queue (including CaptureStreamEnd control records).
  mStopping.store(true, std::memory_order_release);
  mEventCv.notify_all();
  {
    std::unique_lock<std::mutex> lock(mEventMutex);
    mEventDrainedCv.wait_until(lock, deadline, [this]() {
      return mEventQueue.empty() ||
             !mEventConnected.load(std::memory_order_acquire);
    });
  }

#ifdef _WIN32
  if (IsValidHandle(ToHandle(mStopEvent))) {
    ::SetEvent(ToHandle(mStopEvent));
  }
#endif
  mEventCv.notify_all();

  if (mEventThread.joinable()) {
    mEventThread.join();
  }

#ifdef _WIN32
  if (IsValidHandle(ToHandle(mEventPipe))) {
    ::FlushFileBuffers(ToHandle(mEventPipe));
    ::CloseHandle(ToHandle(mEventPipe));
    mEventPipe = 0;
  }
  if (IsValidHandle(ToHandle(mArtifactPipe))) {
    ::FlushFileBuffers(ToHandle(mArtifactPipe));
    ::CloseHandle(ToHandle(mArtifactPipe));
    mArtifactPipe = 0;
  }
  if (IsValidHandle(ToHandle(mRecordingPipe))) {
    ::FlushFileBuffers(ToHandle(mRecordingPipe));
    ::CloseHandle(ToHandle(mRecordingPipe));
    mRecordingPipe = 0;
  }
  if (IsValidHandle(ToHandle(mStopEvent))) {
    ::CloseHandle(ToHandle(mStopEvent));
    mStopEvent = 0;
  }
#endif

  mEventConnected.store(false, std::memory_order_release);
  mArtifactConnected.store(false, std::memory_order_release);
  mRecordingConnected.store(false, std::memory_order_release);
}

void FoxTracePipeClient::HandleDisconnect(bool aIsArtifactPipe) {
  if (aIsArtifactPipe) {
    mArtifactConnected.store(false, std::memory_order_release);
  } else {
    mEventConnected.store(false, std::memory_order_release);
  }

  // Immediately turn off all probes in Parent process on broker disconnect.
  DisableCaptureImmediately();

  if (!mDisconnectSignaled.exchange(true, std::memory_order_acq_rel)) {
    if (mOnDisconnect) {
      mOnDisconnect();
    }
  }
}

void FoxTracePipeClient::EmitArtifactLifecycleEvent(
    EventType aType, uint64_t aArtifactId, uint64_t aCreatorEventId,
    uint64_t aRequestId, int64_t aBodyLen, int32_t aErrorCode,
    std::string_view aPayload) noexcept {
  if (!mArtifactEventsEnabled.load(std::memory_order_acquire)) {
    return;
  }
  EventRecord rec{};
  rec.header.category = static_cast<uint16_t>(EventCategory::Artifact);
  rec.header.event_type = static_cast<uint16_t>(aType);
  rec.header.session_id = mSessionId;
  rec.header.process_id = CurrentProcessId();
  rec.header.thread_id = CurrentThreadId();
  rec.header.artifact_id = aArtifactId;
  rec.header.parent_event_id = aCreatorEventId;
  rec.header.request_id = aRequestId;
  rec.header.decoded_body_length = aBodyLen;
  rec.header.error_code = aErrorCode;
  SetInlineUtf8(rec, aPayload);
  (void)EnqueueSequencedEvent(rec, 1u);
}

void FoxTracePipeClient::EventWriterLoop() {
#ifdef _WIN32
  ScopedWinHandle ioEvent(::CreateEventW(nullptr, TRUE, FALSE, nullptr));
  if (!ioEvent.IsValid()) {
    HandleDisconnect(false);
    return;
  }
  HANDLE pipe = ToHandle(mEventPipe);
  HANDLE stopEv = ToHandle(mStopEvent);

  std::vector<EventRecord> batch;
  batch.reserve(64);

  for (;;) {
    batch.clear();
    {
      std::unique_lock<std::mutex> lock(mEventMutex);
      mEventCv.wait(lock, [this]() {
        return !mEventQueue.empty() ||
               mStopping.load(std::memory_order_acquire);
      });
      while (!mEventQueue.empty() && batch.size() < 64) {
        batch.push_back(mEventQueue.front());
        mEventQueue.pop_front();
      }
      if (batch.empty() && mStopping.load(std::memory_order_acquire)) {
        mEventDrainedCv.notify_all();
        break;
      }
    }

    const size_t totalBytes = batch.size() * sizeof(EventRecord);
    if (!WriteAllOverlapped(pipe, ioEvent.Get(), stopEv,
                            reinterpret_cast<const uint8_t*>(batch.data()),
                            totalBytes, mIoTimeoutMs)) {
      HandleDisconnect(false);
      std::lock_guard<std::mutex> lock(mEventMutex);
      mEventQueue.clear();
      mEventDrainedCv.notify_all();
      break;
    }

    {
      std::lock_guard<std::mutex> lock(mEventMutex);
      if (mEventQueue.empty()) {
        mEventDrainedCv.notify_all();
      }
    }
  }
#endif
}

void FoxTracePipeClient::ArtifactWriterLoop() {
#ifdef _WIN32
  ScopedWinHandle ioEvent(::CreateEventW(nullptr, TRUE, FALSE, nullptr));
  if (!ioEvent.IsValid()) {
    HandleDisconnect(true);
    return;
  }
  HANDLE pipe = ToHandle(mArtifactPipe);
  HANDLE stopEv = ToHandle(mStopEvent);

  for (;;) {
    PendingArtifact item{};
    {
      std::unique_lock<std::mutex> lock(mArtifactMutex);
      mArtifactCv.wait(lock, [this]() {
        return !mArtifactQueue.empty() ||
               mArtifactStopping.load(std::memory_order_acquire) ||
               mStopping.load(std::memory_order_acquire);
      });
      if (mArtifactQueue.empty() &&
          (mArtifactStopping.load(std::memory_order_acquire) ||
           mStopping.load(std::memory_order_acquire))) {
        mArtifactDrainedCv.notify_all();
        break;
      }
      item = std::move(mArtifactQueue.front());
      mArtifactQueue.pop_front();
      const size_t itemBytes = item.metaJson.size() + item.body.size();
      mQueuedArtifactBytes =
          mQueuedArtifactBytes >= itemBytes ? (mQueuedArtifactBytes - itemBytes)
                                            : 0;
    }

    ArtifactFrameHeader hdr{};
    hdr.magic = kArtifactMagic;
    hdr.version = kArtifactVersion;
    hdr.header_size = static_cast<uint16_t>(kArtifactHeaderSize);
    hdr.kind = static_cast<uint16_t>(item.kind);
    hdr.flags = item.flags;
    hdr.meta_json_len = static_cast<uint32_t>(item.metaJson.size());
    hdr.session_id = mSessionId;
    hdr.artifact_id = item.artifactId;
    hdr.creator_event_id = item.creatorEventId;
    hdr.request_id = item.requestId;
    hdr.declared_len = static_cast<uint64_t>(item.body.size());
    hdr.reserved.fill(0);

    bool ok = WriteAllOverlapped(
        pipe, ioEvent.Get(), stopEv,
        reinterpret_cast<const uint8_t*>(&hdr), sizeof(hdr), mIoTimeoutMs);
    if (ok && !item.metaJson.empty()) {
      ok = WriteAllOverlapped(
          pipe, ioEvent.Get(), stopEv,
          reinterpret_cast<const uint8_t*>(item.metaJson.data()),
          item.metaJson.size(), mIoTimeoutMs);
    }
    if (ok && !item.body.empty()) {
      ok = WriteAllOverlapped(pipe, ioEvent.Get(), stopEv, item.body.data(),
                              item.body.size(), mIoTimeoutMs);
    }

    ArtifactAck ack{};
    if (ok) {
      ok = ReadExactOverlapped(pipe, ioEvent.Get(), stopEv,
                               reinterpret_cast<uint8_t*>(&ack), sizeof(ack),
                               mIoTimeoutMs);
    }

    if (!ok) {
      EmitArtifactLifecycleEvent(
          EventType::ArtifactCaptureFailed, item.artifactId,
          item.creatorEventId, item.requestId,
          static_cast<int64_t>(item.body.size()),
          static_cast<int32_t>(ArtifactAckStatus::IoError),
          "artifact_pipe_io_error");
      HandleDisconnect(true);
      std::lock_guard<std::mutex> lock(mArtifactMutex);
      mArtifactQueue.clear();
      mQueuedArtifactBytes = 0;
      mArtifactDrainedCv.notify_all();
      break;
    }

    if (ack.magic == kArtifactMagic && ack.artifact_id == item.artifactId &&
        ack.status == static_cast<uint32_t>(ArtifactAckStatus::Ok)) {
      const std::string shaHex =
          BytesToLowerHex(ack.sha256.data(), ack.sha256.size());
      EmitArtifactLifecycleEvent(
          EventType::ArtifactCaptured, item.artifactId, item.creatorEventId,
          item.requestId, static_cast<int64_t>(item.body.size()), 0, shaHex);
    } else {
      EmitArtifactLifecycleEvent(
          EventType::ArtifactCaptureFailed, item.artifactId,
          item.creatorEventId, item.requestId,
          static_cast<int64_t>(item.body.size()),
          static_cast<int32_t>(ack.status), "artifact_receiver_refused");
    }

    {
      std::lock_guard<std::mutex> lock(mArtifactMutex);
      if (mArtifactQueue.empty()) {
        mArtifactDrainedCv.notify_all();
      }
    }
  }
#endif
}

void FoxTracePipeClient::RecordingWriterLoop() {
#ifdef _WIN32
  ScopedWinHandle ioEvent(::CreateEventW(nullptr, TRUE, FALSE, nullptr));
  if (!ioEvent.IsValid()) {
    mRecordingConnected.store(false, std::memory_order_release);
    return;
  }
  HANDLE pipe = ToHandle(mRecordingPipe);
  HANDLE stopEv = ToHandle(mStopEvent);

  for (;;) {
    PendingRecordingChunk item{};
    uint64_t seq = 0;
    {
      std::unique_lock<std::mutex> lock(mRecordingMutex);
      mRecordingCv.wait(lock, [this]() {
        return !mRecordingQueue.empty() ||
               mRecordingStopping.load(std::memory_order_acquire) ||
               mStopping.load(std::memory_order_acquire);
      });
      if (mRecordingQueue.empty() &&
          (mRecordingStopping.load(std::memory_order_acquire) ||
           mStopping.load(std::memory_order_acquire))) {
        mRecordingDrainedCv.notify_all();
        break;
      }
      item = std::move(mRecordingQueue.front());
      mRecordingQueue.pop_front();
      const size_t itemBytes = item.payload.size();
      mQueuedRecordingBytes =
          mQueuedRecordingBytes >= itemBytes
              ? (mQueuedRecordingBytes - itemBytes)
              : 0;
      seq = ++mRecordingSeq;
    }

    RecordingChunkHeader chdr{};
    chdr.kind = static_cast<uint16_t>(item.kind);
    chdr.flags = item.flags;
    chdr.payload_len = static_cast<uint32_t>(item.payload.size());
    chdr.sequence_number = seq;
    chdr.monotonic_time_ns =
        item.monotonicTimeNs != 0 ? item.monotonicTimeNs : MonotonicTimeNs();
    chdr.invocation_id = item.invocationId;
    chdr.site_id = item.siteId;
    chdr.reserved = 0;

    bool ok = WriteAllOverlapped(pipe, ioEvent.Get(), stopEv,
                                 reinterpret_cast<const uint8_t*>(&chdr),
                                 sizeof(chdr), mIoTimeoutMs);
    if (ok && !item.payload.empty()) {
      ok = WriteAllOverlapped(pipe, ioEvent.Get(), stopEv, item.payload.data(),
                              item.payload.size(), mIoTimeoutMs);
    }
    if (!ok) {
      mRecordingConnected.store(false, std::memory_order_release);
      std::lock_guard<std::mutex> lock(mRecordingMutex);
      mRecordingQueue.clear();
      mQueuedRecordingBytes = 0;
      mRecordingDrainedCv.notify_all();
      break;
    }

    {
      std::lock_guard<std::mutex> lock(mRecordingMutex);
      if (mRecordingQueue.empty()) {
        mRecordingDrainedCv.notify_all();
      }
    }
  }
#endif
}

}  // namespace mozilla::foxtrace
