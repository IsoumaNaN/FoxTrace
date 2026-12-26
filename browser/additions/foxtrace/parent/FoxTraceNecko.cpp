/* -*- Mode: C++; tab-width: 2; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "FoxTraceNecko.h"

#include <cstdio>
#include <cstring>
#include <mutex>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "mozilla/dom/BrowsingContext.h"
#include "mozilla/foxtrace/FoxTraceChild.h"
#include "mozilla/foxtrace/FoxTraceParent.h"
#include "nsComponentManagerUtils.h"
#include "nsIContentPolicy.h"
#include "nsIHttpChannel.h"
#include "nsIHttpHeaderVisitor.h"
#include "nsIInputStream.h"
#include "nsILoadInfo.h"
#include "nsIOutputStream.h"
#include "nsIRequestObserver.h"
#include "nsISeekableStream.h"
#include "nsIStreamListener.h"
#include "nsIStreamListenerTee.h"
#include "nsITraceableChannel.h"
#include "nsIURI.h"
#include "nsNetCID.h"
#include "nsString.h"

namespace mozilla::foxtrace::necko {

namespace {

constexpr size_t kMaxHeaderJsonBytes = 64u * 1024u;
constexpr size_t kMaxUploadPeekBytes = 4u * 1024u * 1024u;

std::string EscapeJson(std::string_view aInput, size_t aMaxLen) {
  std::string out;
  const size_t limit = aInput.size() < aMaxLen ? aInput.size() : aMaxLen;
  out.reserve(limit + 8);
  for (size_t i = 0; i < limit; ++i) {
    const unsigned char c = static_cast<unsigned char>(aInput[i]);
    switch (c) {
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
        if (c < 0x20u) {
          char esc[8];
          std::snprintf(esc, sizeof(esc), "\\u%04x", static_cast<unsigned>(c));
          out += esc;
        } else {
          out.push_back(static_cast<char>(c));
        }
        break;
    }
  }
  return out;
}

size_t NeckoUtf8CharLen(std::string_view aInput, size_t aPos) noexcept {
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

std::string NeckoEscapeJsonToFit(std::string_view aInput,
                                 size_t aMaxEscapedBytes) {
  std::string out;
  out.reserve(aInput.size() < aMaxEscapedBytes ? aInput.size()
                                               : aMaxEscapedBytes);
  size_t i = 0;
  while (i < aInput.size()) {
    const unsigned char c = static_cast<unsigned char>(aInput[i]);
    if (c >= 0x80u) {
      const size_t seqLen = NeckoUtf8CharLen(aInput, i);
      if (seqLen == 0u) {
        if (out.size() + 1u > aMaxEscapedBytes) {
          break;
        }
        out.push_back('?');
        ++i;
        continue;
      }
      if (out.size() + seqLen > aMaxEscapedBytes) {
        break;
      }
      out.append(aInput.data() + i, seqLen);
      i += seqLen;
      continue;
    }
    char esc[8];
    const char* chunk = nullptr;
    size_t chunkLen = 0;
    switch (c) {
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
        if (c < 0x20u) {
          const int n =
              std::snprintf(esc, sizeof(esc), "\\u%04x", static_cast<unsigned>(c));
          chunk = esc;
          chunkLen = n > 0 ? static_cast<size_t>(n) : 0u;
        } else {
          esc[0] = static_cast<char>(c);
          chunk = esc;
          chunkLen = 1u;
        }
        break;
    }
    if (out.size() + chunkLen > aMaxEscapedBytes) {
      break;
    }
    out.append(chunk, chunkLen);
    ++i;
  }
  return out;
}

void ResolveLoadInfoIds(nsILoadInfo* aLoadInfo, uint32_t& aOutTabId,
                        uint64_t& aOutFrameId,
                        uint16_t& aOutResourceType) noexcept {
  aOutTabId = 0;
  aOutFrameId = 0;
  aOutResourceType = 0;
  if (!aLoadInfo) {
    return;
  }
  nsContentPolicyType policyType = nsIContentPolicy::TYPE_OTHER;
  if (NS_SUCCEEDED(aLoadInfo->GetExternalContentPolicyType(&policyType))) {
    aOutResourceType = static_cast<uint16_t>(policyType);
  }

  RefPtr<dom::BrowsingContext> bc;
  (void)aLoadInfo->GetBrowsingContext(getter_AddRefs(bc));
  if (!bc) {
    (void)aLoadInfo->GetAssociatedBrowsingContext(getter_AddRefs(bc));
  }
  if (bc) {
    aOutFrameId = bc->Id();
    dom::BrowsingContext* top = bc->Top();
    const uint64_t topId = top ? top->Id() : aOutFrameId;
    aOutTabId = FoxTraceParentService::Get().ResolveTabId(aOutFrameId, topId);
  } else {
    (void)aLoadInfo->GetBrowsingContextID(&aOutFrameId);
    if (aOutFrameId == 0) {
      (void)aLoadInfo->GetAssociatedBrowsingContextID(&aOutFrameId);
    }
    if (aOutFrameId != 0) {
      aOutTabId =
          FoxTraceParentService::Get().ResolveTabIdByFrame(aOutFrameId);
    }
  }
}

class HeaderJsonCollector final : public nsIHttpHeaderVisitor {
 public:
  NS_DECL_ISUPPORTS

  explicit HeaderJsonCollector(bool aRedactSensitive)
      : mRedactSensitive(aRedactSensitive) {
    mJson.reserve(512);
    mJson.push_back('{');
  }

  NS_IMETHOD VisitHeader(const nsACString& aHeader,
                         const nsACString& aValue) override {
    if (mJson.size() >= kMaxHeaderJsonBytes) {
      return NS_OK;
    }
    const std::string_view key(aHeader.BeginReading(), aHeader.Length());
    const std::string_view val(aValue.BeginReading(), aValue.Length());

    const bool isCookie = aHeader.LowerCaseEqualsLiteral("cookie");
    const bool isSensitive = isCookie ||
                             aHeader.LowerCaseEqualsLiteral("set-cookie") ||
                             aHeader.LowerCaseEqualsLiteral("authorization");
    if (isCookie && !mRedactSensitive && mCookieHeader.empty()) {
      mCookieHeader.assign(val.data(), val.size());
    }

    if (!mFirst) {
      mJson.push_back(',');
    }
    mFirst = false;
    mJson.push_back('"');
    mJson += EscapeJson(key, 256);
    mJson += "\":\"";
    if (mRedactSensitive && isSensitive) {
      mJson += "[redacted]";
    } else {
      mJson += EscapeJson(val, 4096);
    }
    mJson.push_back('"');
    return NS_OK;
  }

  void AddMetaField(std::string_view aKey, std::string_view aVal,
                    size_t aMaxLen) {
    if (aKey.empty() || aVal.empty() || mJson.size() >= kMaxHeaderJsonBytes) {
      return;
    }
    if (!mFirst) {
      mJson.push_back(',');
    }
    mFirst = false;
    mJson.push_back('"');
    mJson += EscapeJson(aKey, 64);
    mJson += "\":\"";
    mJson += EscapeJson(aVal, aMaxLen);
    mJson.push_back('"');
  }

  std::string FinishJson() {
    mJson.push_back('}');
    return std::move(mJson);
  }

  const std::string& CookieHeader() const noexcept { return mCookieHeader; }

 private:
  ~HeaderJsonCollector() = default;

  bool mRedactSensitive = false;
  bool mFirst = true;
  std::string mJson;
  std::string mCookieHeader;
};

NS_IMPL_ISUPPORTS(HeaderJsonCollector, nsIHttpHeaderVisitor)

// Thread-safe nsIOutputStream + nsIRequestObserver sink attached to Necko's
// nsIStreamListenerTee to accumulate response body bytes into a bounded
// FoxTraceBodyTeeBuffer and commit the artifact on OnStopRequest.
class FoxTraceTeeSink final : public nsIOutputStream,
                              public nsIRequestObserver {
 public:
  NS_DECL_THREADSAFE_ISUPPORTS

  FoxTraceTeeSink(uint64_t aChannelId, uint32_t aTabId, uint64_t aFrameId,
                  uint16_t aResourceType, uint16_t aFlags,
                  std::string aUrl, std::string aContentType,
                  std::string aContentEncoding)
      : mChannelId(aChannelId),
        mTabId(aTabId),
        mFrameId(aFrameId),
        mResourceType(aResourceType),
        mFlags(aFlags),
        mUrl(std::move(aUrl)),
        mContentType(std::move(aContentType)),
        mContentEncoding(std::move(aContentEncoding)) {}

  NS_IMETHOD Close() override {
    std::lock_guard<std::mutex> lock(mMutex);
    mClosed = true;
    return NS_OK;
  }

  NS_IMETHOD Flush() override { return NS_OK; }

  NS_IMETHOD StreamStatus() override {
    std::lock_guard<std::mutex> lock(mMutex);
    return mClosed ? NS_BASE_STREAM_CLOSED : NS_OK;
  }

  NS_IMETHOD Write(const char* aBuf, uint32_t aCount,
                   uint32_t* aRetval) override {
    if (!aRetval) {
      return NS_ERROR_NULL_POINTER;
    }
    *aRetval = aCount;
    if (!aBuf || aCount == 0) {
      return NS_OK;
    }
    std::lock_guard<std::mutex> lock(mMutex);
    if (!mClosed) {
      mBuffer.Append(reinterpret_cast<const uint8_t*>(aBuf),
                     static_cast<size_t>(aCount));
    }
    return NS_OK;
  }

  NS_IMETHOD WriteFrom(nsIInputStream* aFromStream, uint32_t aCount,
                       uint32_t* aRetval) override {
    if (!aFromStream || !aRetval) {
      return NS_ERROR_NULL_POINTER;
    }
    *aRetval = 0;
    char tmp[16384];
    uint32_t remaining = aCount;
    while (remaining > 0) {
      const uint32_t chunk = remaining < sizeof(tmp) ? remaining : sizeof(tmp);
      uint32_t got = 0;
      nsresult rv = aFromStream->Read(tmp, chunk, &got);
      if (NS_FAILED(rv) || got == 0) {
        break;
      }
      uint32_t written = 0;
      (void)Write(tmp, got, &written);
      *aRetval += got;
      remaining -= got;
    }
    return NS_OK;
  }

  NS_IMETHOD WriteSegments(nsReadSegmentFun aReader, void* aClosure,
                           uint32_t aCount, uint32_t* aRetval) override {
    if (!aReader || !aRetval) {
      return NS_ERROR_NULL_POINTER;
    }
    *aRetval = 0;
    char tmp[16384];
    uint32_t total = 0;
    while (total < aCount) {
      const uint32_t chunk =
          (aCount - total) < sizeof(tmp) ? (aCount - total) : sizeof(tmp);
      uint32_t got = 0;
      nsresult rv = aReader(this, aClosure, tmp, total, chunk, &got);
      if (NS_FAILED(rv) || got == 0) {
        break;
      }
      uint32_t written = 0;
      (void)Write(tmp, got, &written);
      total += got;
    }
    *aRetval = total;
    return NS_OK;
  }

  NS_IMETHOD IsNonBlocking(bool* aNonBlocking) override {
    if (!aNonBlocking) {
      return NS_ERROR_NULL_POINTER;
    }
    *aNonBlocking = false;
    return NS_OK;
  }

  NS_IMETHOD OnStartRequest(nsIRequest* /*aRequest*/) override { return NS_OK; }

  NS_IMETHOD OnStopRequest(nsIRequest* /*aRequest*/,
                           nsresult aStatus) override {
    std::vector<uint8_t> body;
    uint64_t totalSeen = 0;
    bool truncated = false;
    {
      std::lock_guard<std::mutex> lock(mMutex);
      mClosed = true;
      totalSeen = mBuffer.TotalSeenBytes();
      truncated = mBuffer.IsTruncated();
      body = mBuffer.TakeBytes();
    }

    if (!IsCategoryActive(EventCategory::Network)) {
      return NS_OK;
    }

    uint16_t flags = mFlags;
    if (truncated) {
      flags = static_cast<uint16_t>(flags | EventFlags::kPayloadTruncated);
    }

    uint64_t artId = 0;
    if (!body.empty() && !IsMetadataOnly()) {
      std::string meta = "{\"url\":\"";
      meta += EscapeJson(mUrl, 8192);
      meta += "\",\"content_type\":\"";
      meta += EscapeJson(mContentType, 256);
      meta += "\",\"content_encoding\":\"";
      meta += EscapeJson(mContentEncoding, 64);
      meta += "\"}";
      artId = FoxTraceParentService::Get().SubmitParentArtifact(
          ArtifactKind::HttpResponseBody, 0, mChannelId, meta, std::move(body),
          truncated ? EventFlags::kPayloadTruncated : 0u);
    }

    std::string inlineMeta;
    if (!mContentType.empty()) {
      // Emit structured JSON {"content_type":"..."} (<= 128B) instead of a
      // bare MIME string so ResponseBody inline metadata can never be
      // mistaken for response body bytes when artId == 0.
      constexpr size_t kContentTypeJsonOverhead = 19u;  // {"content_type":""}
      inlineMeta.reserve(kInlinePayloadSize);
      inlineMeta = "{\"content_type\":\"";
      inlineMeta += NeckoEscapeJsonToFit(
          mContentType, kInlinePayloadSize - kContentTypeJsonOverhead);
      inlineMeta += "\"}";
    }

    FoxTraceParentService::Get().EmitNetworkEvent(
        EventType::ResponseBody, mChannelId, mTabId, mFrameId, 0,
        NS_FAILED(aStatus) ? static_cast<int32_t>(aStatus) : 0,
        static_cast<int64_t>(totalSeen), static_cast<int64_t>(totalSeen),
        mResourceType, flags, inlineMeta, artId);
    return NS_OK;
  }

 private:
  ~FoxTraceTeeSink() = default;

  std::mutex mMutex;
  bool mClosed = false;
  FoxTraceBodyTeeBuffer mBuffer;

  uint64_t mChannelId = 0;
  uint32_t mTabId = 0;
  uint64_t mFrameId = 0;
  uint16_t mResourceType = 0;
  uint16_t mFlags = 0;
  std::string mUrl;
  std::string mContentType;
  std::string mContentEncoding;
};

NS_IMPL_ISUPPORTS(FoxTraceTeeSink, nsIOutputStream, nsIRequestObserver)

}  // namespace

void CaptureHttpRequestStart(nsIHttpChannel* aChannel, nsILoadInfo* aLoadInfo,
                             uint64_t aChannelId, nsIURI* aUri,
                             nsIInputStream* aUploadStream) noexcept {
  if (!IsCategoryActive(EventCategory::Network) || !aChannel) {
    return;
  }

  uint32_t tabId = 0;
  uint64_t frameId = 0;
  uint16_t resourceType = 0;
  ResolveLoadInfoIds(aLoadInfo, tabId, frameId, resourceType);

  nsAutoCString method;
  (void)aChannel->GetRequestMethod(method);
  nsAutoCString spec;
  if (aUri) {
    (void)aUri->GetSpec(spec);
  }

  auto& svc = FoxTraceParentService::Get();

  std::string initPayload = "{\"method\":\"";
  initPayload += EscapeJson(
      std::string_view(method.BeginReading(), method.Length()), 16);
  initPayload += "\",\"url\":\"";
  initPayload += EscapeJson(
      std::string_view(spec.BeginReading(), spec.Length()), 96);
  initPayload += "\"}";
  svc.EmitNetworkEvent(EventType::RequestInitiated, aChannelId, tabId, frameId,
                       0, 0, -1, -1, resourceType, EventFlags::kNone,
                       initPayload);

  // Request headers, full un-truncated URL/method metadata, & Cookie snapshot.
  RefPtr<HeaderJsonCollector> collector =
      new HeaderJsonCollector(IsMetadataOnly());
  if (!spec.IsEmpty()) {
    collector->AddMetaField(
        "__url", std::string_view(spec.BeginReading(), spec.Length()), 16384u);
  }
  if (!method.IsEmpty()) {
    collector->AddMetaField(
        "__method", std::string_view(method.BeginReading(), method.Length()),
        32u);
  }
  (void)aChannel->VisitRequestHeaders(collector);
  std::string hdrJson = collector->FinishJson();
  uint64_t hdrArtId = 0;
  if (hdrJson.size() > kInlinePayloadSize) {
    std::vector<uint8_t> hdrBytes(hdrJson.begin(), hdrJson.end());
    hdrArtId = svc.SubmitParentArtifact(
        ArtifactKind::HttpRequestBody, 0, aChannelId,
        "{\"kind\":\"request_headers\"}", std::move(hdrBytes));
  }
  svc.EmitNetworkEvent(EventType::RequestHeaders, aChannelId, tabId, frameId, 0,
                       0, static_cast<int64_t>(hdrJson.size()),
                       static_cast<int64_t>(hdrJson.size()), resourceType,
                       EventFlags::kNone, hdrJson, hdrArtId);

  if (!collector->CookieHeader().empty() && !IsMetadataOnly()) {
    svc.EmitNetworkEvent(EventType::CookieList, aChannelId, tabId, frameId, 0,
                         0, -1, -1, resourceType, EventFlags::kNone,
                         collector->CookieHeader());
  }

  // Non-destructive seekable upload stream peek for request body capture.
  if (aUploadStream && !IsMetadataOnly()) {
    nsCOMPtr<nsISeekableStream> seekable = do_QueryInterface(aUploadStream);
    if (seekable) {
      int64_t origPos = 0;
      if (NS_SUCCEEDED(seekable->Tell(&origPos))) {
        std::vector<uint8_t> body;
        char buf[16384];
        bool truncated = false;
        while (body.size() < kMaxUploadPeekBytes) {
          const size_t remain = kMaxUploadPeekBytes - body.size();
          const uint32_t toRead = static_cast<uint32_t>(
              remain < sizeof(buf) ? remain : sizeof(buf));
          uint32_t got = 0;
          nsresult rv = aUploadStream->Read(buf, toRead, &got);
          if (NS_FAILED(rv) || got == 0) {
            break;
          }
          body.insert(body.end(), reinterpret_cast<const uint8_t*>(buf),
                      reinterpret_cast<const uint8_t*>(buf) + got);
        }
        // Check if additional unread bytes exist beyond cap.
        uint64_t avail = 0;
        if (NS_SUCCEEDED(aUploadStream->Available(&avail)) && avail > 0) {
          truncated = true;
        }
        (void)seekable->Seek(nsISeekableStream::NS_SEEK_SET, origPos);

        if (!body.empty()) {
          const size_t bodyLen = body.size();
          std::string meta = "{\"url\":\"";
          meta += EscapeJson(
              std::string_view(spec.BeginReading(), spec.Length()), 8192);
          meta += "\",\"kind\":\"http_request_body\"}";
          const uint64_t bodyArtId = svc.SubmitParentArtifact(
              ArtifactKind::HttpRequestBody, 0, aChannelId, meta,
              std::move(body), truncated ? EventFlags::kPayloadTruncated : 0u);
          svc.EmitNetworkEvent(
              EventType::RequestBody, aChannelId, tabId, frameId, 0, 0,
              static_cast<int64_t>(bodyLen), static_cast<int64_t>(bodyLen),
              resourceType, truncated ? EventFlags::kPayloadTruncated : 0u, "",
              bodyArtId);
        }
      }
    }
  }
}

void CaptureHttpRedirect(uint64_t aChannelId, nsILoadInfo* aLoadInfo,
                         uint32_t aRedirectType,
                         const nsACString& aLocation) noexcept {
  if (!IsCategoryActive(EventCategory::Network)) {
    return;
  }
  uint32_t tabId = 0;
  uint64_t frameId = 0;
  uint16_t resourceType = 0;
  ResolveLoadInfoIds(aLoadInfo, tabId, frameId, resourceType);

  FoxTraceParentService::Get().EmitNetworkEvent(
      EventType::RequestRedirected, aChannelId, tabId, frameId,
      static_cast<int32_t>(aRedirectType), 0, -1, -1, resourceType,
      EventFlags::kNone,
      std::string_view(aLocation.BeginReading(), aLocation.Length()));
}

void CaptureResponseHeadersAndAttachTee(nsIHttpChannel* aChannel,
                                        nsITraceableChannel* aTraceable,
                                        nsILoadInfo* aLoadInfo,
                                        uint64_t aChannelId, bool aFromCache,
                                        bool aFromServiceWorker) noexcept {
  if (!IsCategoryActive(EventCategory::Network) || !aChannel) {
    return;
  }
  uint32_t tabId = 0;
  uint64_t frameId = 0;
  uint16_t resourceType = 0;
  ResolveLoadInfoIds(aLoadInfo, tabId, frameId, resourceType);

  uint16_t flags = EventFlags::kNone;
  if (aFromCache) {
    flags = static_cast<uint16_t>(flags | EventFlags::kFromCache);
  }
  if (aFromServiceWorker) {
    flags = static_cast<uint16_t>(flags | EventFlags::kFromServiceWorker);
  }

  uint32_t status = 0;
  (void)aChannel->GetResponseStatus(&status);

  nsAutoCString contentType;
  (void)aChannel->GetContentType(contentType);
  nsAutoCString contentEncoding;
  (void)aChannel->GetResponseHeader("Content-Encoding"_ns, contentEncoding);

  nsCOMPtr<nsIURI> uri;
  (void)aChannel->GetURI(getter_AddRefs(uri));
  nsAutoCString spec;
  if (uri) {
    (void)uri->GetSpec(spec);
  }

  RefPtr<HeaderJsonCollector> collector =
      new HeaderJsonCollector(IsMetadataOnly());
  (void)aChannel->VisitResponseHeaders(collector);
  std::string hdrJson = collector->FinishJson();

  auto& svc = FoxTraceParentService::Get();
  uint64_t hdrArtId = 0;
  if (hdrJson.size() > kInlinePayloadSize) {
    std::vector<uint8_t> hdrBytes(hdrJson.begin(), hdrJson.end());
    hdrArtId = svc.SubmitParentArtifact(
        ArtifactKind::HttpResponseBody, 0, aChannelId,
        "{\"kind\":\"response_headers\"}", std::move(hdrBytes));
  }
  svc.EmitNetworkEvent(EventType::ResponseHeaders, aChannelId, tabId, frameId,
                       static_cast<int32_t>(status), 0,
                       static_cast<int64_t>(hdrJson.size()),
                       static_cast<int64_t>(hdrJson.size()), resourceType,
                       flags, hdrJson, hdrArtId);

  if (!IsMetadataOnly() && aTraceable) {
    nsCOMPtr<nsIStreamListenerTee> tee =
        do_CreateInstance(NS_STREAMLISTENERTEE_CONTRACTID);
    if (tee) {
      RefPtr<FoxTraceTeeSink> sink = new FoxTraceTeeSink(
          aChannelId, tabId, frameId, resourceType, flags,
          std::string(spec.BeginReading(), spec.Length()),
          std::string(contentType.BeginReading(), contentType.Length()),
          std::string(contentEncoding.BeginReading(),
                      contentEncoding.Length()));
      nsCOMPtr<nsIStreamListener> origListener;
      if (NS_SUCCEEDED(aTraceable->SetNewListener(
              tee, false, getter_AddRefs(origListener))) &&
          origListener) {
        if (NS_FAILED(tee->Init(origListener, sink, sink))) {
          nsCOMPtr<nsIStreamListener> discarded;
          (void)aTraceable->SetNewListener(origListener, false,
                                           getter_AddRefs(discarded));
        }
      }
    }
  }
}

void CaptureHttpRequestStop(nsIHttpChannel* aChannel, nsILoadInfo* aLoadInfo,
                            uint64_t aChannelId, nsresult aStatus,
                            int64_t aEncodedBytes, int64_t aDecodedBytes,
                            bool aFromCache, bool aFromServiceWorker) noexcept {
  if (!IsCategoryActive(EventCategory::Network)) {
    return;
  }
  uint32_t tabId = 0;
  uint64_t frameId = 0;
  uint16_t resourceType = 0;
  ResolveLoadInfoIds(aLoadInfo, tabId, frameId, resourceType);

  uint16_t flags = EventFlags::kNone;
  if (aFromCache) {
    flags = static_cast<uint16_t>(flags | EventFlags::kFromCache);
  }
  if (aFromServiceWorker) {
    flags = static_cast<uint16_t>(flags | EventFlags::kFromServiceWorker);
  }

  uint32_t httpStatus = 0;
  if (aChannel) {
    (void)aChannel->GetResponseStatus(&httpStatus);
  }

  const EventType evType =
      NS_SUCCEEDED(aStatus) ? EventType::RequestCompleted
                            : EventType::RequestFailed;
  FoxTraceParentService::Get().EmitNetworkEvent(
      evType, aChannelId, tabId, frameId, static_cast<int32_t>(httpStatus),
      NS_FAILED(aStatus) ? static_cast<int32_t>(aStatus) : 0, aEncodedBytes,
      aDecodedBytes, resourceType, flags, "");
}

void CaptureWebSocketOpened(uint64_t aChannelId, nsILoadInfo* aLoadInfo,
                            nsIURI* aUri) noexcept {
  if (!IsCategoryActive(EventCategory::Network)) {
    return;
  }
  uint32_t tabId = 0;
  uint64_t frameId = 0;
  uint16_t resourceType = 0;
  ResolveLoadInfoIds(aLoadInfo, tabId, frameId, resourceType);

  nsAutoCString spec;
  if (aUri) {
    (void)aUri->GetSpec(spec);
  }
  FoxTraceParentService::Get().EmitNetworkEvent(
      EventType::WebSocketOpened, aChannelId, tabId, frameId, 101, 0, 0, 0,
      resourceType, EventFlags::kNone,
      std::string_view(spec.BeginReading(), spec.Length()));
}

void CaptureWebSocketFrame(uint64_t aChannelId, nsILoadInfo* aLoadInfo,
                           bool aOutgoing, bool aIsBinary,
                           const nsACString& aPayload) noexcept {
  if (!IsCategoryActive(EventCategory::Network)) {
    return;
  }
  uint32_t tabId = 0;
  uint64_t frameId = 0;
  uint16_t resourceType = 0;
  ResolveLoadInfoIds(aLoadInfo, tabId, frameId, resourceType);

  auto& svc = FoxTraceParentService::Get();
  uint64_t artId = 0;
  if (!IsMetadataOnly() && aPayload.Length() > 0) {
    std::vector<uint8_t> bytes(
        reinterpret_cast<const uint8_t*>(aPayload.BeginReading()),
        reinterpret_cast<const uint8_t*>(aPayload.BeginReading()) +
            aPayload.Length());
    const std::string meta =
        aOutgoing ? (aIsBinary ? "{\"dir\":\"send\",\"opcode\":2}"
                               : "{\"dir\":\"send\",\"opcode\":1}")
                  : (aIsBinary ? "{\"dir\":\"recv\",\"opcode\":2}"
                               : "{\"dir\":\"recv\",\"opcode\":1}");
    artId = svc.SubmitParentArtifact(ArtifactKind::WebSocketPayload, 0,
                                     aChannelId, meta, std::move(bytes));
  }

  char summary[128];
  const int n = std::snprintf(
      summary, sizeof(summary),
      "{\"dir\":\"%s\",\"opcode\":%u,\"len\":%zu}",
      aOutgoing ? "send" : "recv", aIsBinary ? 2u : 1u,
      static_cast<size_t>(aPayload.Length()));
  const std::string_view view(
      summary,
      (n > 0 && static_cast<size_t>(n) < sizeof(summary))
          ? static_cast<size_t>(n)
          : 0u);
  svc.EmitNetworkEvent(EventType::WebSocketFrame, aChannelId, tabId, frameId, 0,
                       0, static_cast<int64_t>(aPayload.Length()),
                       static_cast<int64_t>(aPayload.Length()), resourceType,
                       EventFlags::kNone, view, artId);
}

void CaptureWebSocketClosed(uint64_t aChannelId, nsILoadInfo* aLoadInfo,
                            uint16_t aCloseCode,
                            const nsACString& aReason) noexcept {
  if (!IsCategoryActive(EventCategory::Network)) {
    return;
  }
  uint32_t tabId = 0;
  uint64_t frameId = 0;
  uint16_t resourceType = 0;
  ResolveLoadInfoIds(aLoadInfo, tabId, frameId, resourceType);

  FoxTraceParentService::Get().EmitNetworkEvent(
      EventType::WebSocketClosed, aChannelId, tabId, frameId,
      static_cast<int32_t>(aCloseCode), 0, 0, 0, resourceType,
      EventFlags::kNone,
      std::string_view(aReason.BeginReading(), aReason.Length()));
}

void CaptureScriptCookieAccess(uint64_t aFrameId, bool aIsSet,
                               const nsACString& aCookiePreview) noexcept {
  if (!IsCategoryActive(EventCategory::Network)) {
    return;
  }
  EventRecord rec{};
  rec.header.category = static_cast<uint16_t>(EventCategory::Network);
  rec.header.event_type = static_cast<uint16_t>(EventType::ScriptCookieAccess);
  rec.header.frame_id = aFrameId;

  std::string payload = aIsSet ? "{\"op\":\"set\"" : "{\"op\":\"get\"";
  if (!IsMetadataOnly() && aCookiePreview.Length() > 0) {
    payload += ",\"val\":\"";
    payload += EscapeJson(
        std::string_view(aCookiePreview.BeginReading(),
                         aCookiePreview.Length()),
        96);
    payload += "\"";
  }
  payload += "}";
  SetInlineUtf8(rec, payload);

  if (RefPtr<FoxTraceChild> child = FoxTraceChild::GetSingleton()) {
    child->EmitEvent(rec);
  } else {
    FoxTraceParentService::Get().EmitParentEvent(rec);
  }
}

}  // namespace mozilla::foxtrace::necko
