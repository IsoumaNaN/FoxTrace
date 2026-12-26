/* -*- Mode: C++; tab-width: 2; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#ifndef FOXTRACE_PARENT_FOXTRACE_NECKO_H_
#define FOXTRACE_PARENT_FOXTRACE_NECKO_H_

// Native Necko C++ capture helpers for HTTP/HTTPS, Cookies, and WebSockets.
// Uses only public Gecko XPCOM interfaces (nsIHttpChannel, nsITraceableChannel,
// nsILoadInfo, nsIInputStream) so Necko patches remain minimal and resilient.

#include <cstdint>

#include "nsError.h"
#include "nsStringFwd.h"

class nsIHttpChannel;
class nsIInputStream;
class nsILoadInfo;
class nsITraceableChannel;
class nsIURI;

namespace mozilla::foxtrace::necko {

// Captures RequestInitiated, RequestHeaders, CookieList, and bounded
// seekable RequestBody upload preview on nsHttpChannel::AsyncOpen / modify.
void CaptureHttpRequestStart(nsIHttpChannel* aChannel, nsILoadInfo* aLoadInfo,
                             uint64_t aChannelId, nsIURI* aUri,
                             nsIInputStream* aUploadStream) noexcept;

// Captures RequestRedirected on nsHttpChannel::AsyncProcessRedirection.
void CaptureHttpRedirect(uint64_t aChannelId, nsILoadInfo* aLoadInfo,
                         uint32_t aRedirectType,
                         const nsACString& aLocation) noexcept;

// Captures ResponseHeaders (including Set-Cookie) and installs an
// nsIStreamListenerTee response-body tap when capture is active and not in
// metadata-only mode.
void CaptureResponseHeadersAndAttachTee(nsIHttpChannel* aChannel,
                                        nsITraceableChannel* aTraceable,
                                        nsILoadInfo* aLoadInfo,
                                        uint64_t aChannelId, bool aFromCache,
                                        bool aFromServiceWorker) noexcept;

// Captures RequestCompleted or RequestFailed on nsHttpChannel stop.
void CaptureHttpRequestStop(nsIHttpChannel* aChannel, nsILoadInfo* aLoadInfo,
                            uint64_t aChannelId, nsresult aStatus,
                            int64_t aEncodedBytes, int64_t aDecodedBytes,
                            bool aFromCache, bool aFromServiceWorker) noexcept;

// Captures WebSocket lifecycle and frames in Browser Parent.
void CaptureWebSocketOpened(uint64_t aChannelId, nsILoadInfo* aLoadInfo,
                            nsIURI* aUri) noexcept;

void CaptureWebSocketFrame(uint64_t aChannelId, nsILoadInfo* aLoadInfo,
                           bool aOutgoing, bool aIsBinary,
                           const nsACString& aPayload) noexcept;

void CaptureWebSocketClosed(uint64_t aChannelId, nsILoadInfo* aLoadInfo,
                            uint16_t aCloseCode,
                            const nsACString& aReason) noexcept;

// Captures `document.cookie` script access (works in Content or Parent).
void CaptureScriptCookieAccess(uint64_t aFrameId, bool aIsSet,
                               const nsACString& aCookiePreview) noexcept;

}  // namespace mozilla::foxtrace::necko

#endif  // FOXTRACE_PARENT_FOXTRACE_NECKO_H_
