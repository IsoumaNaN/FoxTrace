/* -*- Mode: C++; tab-width: 2; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#ifndef FOXTRACE_COMMON_FOXTRACE_SHA256_H_
#define FOXTRACE_COMMON_FOXTRACE_SHA256_H_

// Header-only FIPS 180-4 SHA-256 with zero heap allocation and zero external
// library dependencies so both js/src/ (SpiderMonkey) and browser/additions/
// compute identical 64-char lowercase hex script/module hashes.

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>

namespace mozilla::foxtrace {

class Sha256State {
 public:
  Sha256State() noexcept { Reset(); }

  void Reset() noexcept {
    mState[0] = 0x6a09e667u;
    mState[1] = 0xbb67ae85u;
    mState[2] = 0x3c6ef372u;
    mState[3] = 0xa54ff53au;
    mState[4] = 0x510e527fu;
    mState[5] = 0x9b05688cu;
    mState[6] = 0x1f83d9abu;
    mState[7] = 0x5be0cd19u;
    mTotalBytes = 0;
    mBufLen = 0;
  }

  void Update(const uint8_t* aData, size_t aLen) noexcept {
    if (!aData || aLen == 0) {
      return;
    }
    mTotalBytes += static_cast<uint64_t>(aLen);
    size_t off = 0;
    if (mBufLen > 0) {
      const size_t need = 64u - mBufLen;
      const size_t take = aLen < need ? aLen : need;
      std::memcpy(mBuf + mBufLen, aData, take);
      mBufLen += take;
      off += take;
      if (mBufLen == 64u) {
        Transform(mBuf);
        mBufLen = 0;
      }
    }
    while (off + 64u <= aLen) {
      Transform(aData + off);
      off += 64u;
    }
    if (off < aLen) {
      const size_t rem = aLen - off;
      std::memcpy(mBuf, aData + off, rem);
      mBufLen = rem;
    }
  }

  void Finalize(uint8_t aOut[32]) noexcept {
    const uint64_t totalBits = mTotalBytes * 8u;
    mBuf[mBufLen++] = 0x80u;
    if (mBufLen > 56u) {
      while (mBufLen < 64u) {
        mBuf[mBufLen++] = 0u;
      }
      Transform(mBuf);
      mBufLen = 0;
    }
    while (mBufLen < 56u) {
      mBuf[mBufLen++] = 0u;
    }
    for (int i = 7; i >= 0; --i) {
      mBuf[56u + static_cast<size_t>(7 - i)] =
          static_cast<uint8_t>((totalBits >> (i * 8)) & 0xFFu);
    }
    Transform(mBuf);
    for (size_t i = 0; i < 8u; ++i) {
      aOut[i * 4u + 0u] = static_cast<uint8_t>((mState[i] >> 24u) & 0xFFu);
      aOut[i * 4u + 1u] = static_cast<uint8_t>((mState[i] >> 16u) & 0xFFu);
      aOut[i * 4u + 2u] = static_cast<uint8_t>((mState[i] >> 8u) & 0xFFu);
      aOut[i * 4u + 3u] = static_cast<uint8_t>(mState[i] & 0xFFu);
    }
    Reset();
  }

 private:
  static inline uint32_t Rotr(uint32_t aVal, uint32_t aBits) noexcept {
    return (aVal >> aBits) | (aVal << (32u - aBits));
  }

  void Transform(const uint8_t aBlock[64]) noexcept {
    static constexpr uint32_t kRound[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu,
        0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u, 0xd807aa98u, 0x12835b01u,
        0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u,
        0xc19bf174u, 0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
        0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau, 0x983e5152u,
        0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u,
        0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu,
        0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u,
        0xd6990624u, 0xf40e3585u, 0x106aa070u, 0x19a4c116u, 0x1e376c08u,
        0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu,
        0x682e6ff3u, 0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
        0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u};

    uint32_t w[64];
    for (size_t i = 0; i < 16u; ++i) {
      w[i] = (static_cast<uint32_t>(aBlock[i * 4u + 0u]) << 24u) |
             (static_cast<uint32_t>(aBlock[i * 4u + 1u]) << 16u) |
             (static_cast<uint32_t>(aBlock[i * 4u + 2u]) << 8u) |
             static_cast<uint32_t>(aBlock[i * 4u + 3u]);
    }
    for (size_t i = 16u; i < 64u; ++i) {
      const uint32_t s0 =
          Rotr(w[i - 15u], 7u) ^ Rotr(w[i - 15u], 18u) ^ (w[i - 15u] >> 3u);
      const uint32_t s1 =
          Rotr(w[i - 2u], 17u) ^ Rotr(w[i - 2u], 19u) ^ (w[i - 2u] >> 10u);
      w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
    }

    uint32_t a = mState[0];
    uint32_t b = mState[1];
    uint32_t c = mState[2];
    uint32_t d = mState[3];
    uint32_t e = mState[4];
    uint32_t f = mState[5];
    uint32_t g = mState[6];
    uint32_t h = mState[7];

    for (size_t i = 0; i < 64u; ++i) {
      const uint32_t s1 = Rotr(e, 6u) ^ Rotr(e, 11u) ^ Rotr(e, 25u);
      const uint32_t ch = (e & f) ^ ((~e) & g);
      const uint32_t temp1 = h + s1 + ch + kRound[i] + w[i];
      const uint32_t s0 = Rotr(a, 2u) ^ Rotr(a, 13u) ^ Rotr(a, 22u);
      const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
      const uint32_t temp2 = s0 + maj;

      h = g;
      g = f;
      f = e;
      e = d + temp1;
      d = c;
      c = b;
      b = a;
      a = temp1 + temp2;
    }

    mState[0] += a;
    mState[1] += b;
    mState[2] += c;
    mState[3] += d;
    mState[4] += e;
    mState[5] += f;
    mState[6] += g;
    mState[7] += h;
  }

  uint32_t mState[8] = {};
  uint64_t mTotalBytes = 0;
  uint8_t mBuf[64] = {};
  size_t mBufLen = 0;
};

inline void DigestToLowerHex(const uint8_t aDigest[32],
                             char aOutHex[65]) noexcept {
  static constexpr char kHex[] = "0123456789abcdef";
  for (size_t i = 0; i < 32u; ++i) {
    aOutHex[i * 2u + 0u] = kHex[(aDigest[i] >> 4u) & 0x0Fu];
    aOutHex[i * 2u + 1u] = kHex[aDigest[i] & 0x0Fu];
  }
  aOutHex[64] = '\0';
}

inline void ComputeSha256Hex(const uint8_t* aData, size_t aLen,
                             char aOutHex[65]) noexcept {
  Sha256State st;
  st.Update(aData, aLen);
  uint8_t digest[32] = {};
  st.Finalize(digest);
  DigestToLowerHex(digest, aOutHex);
}

inline void ComputeSha256Hex3(const uint8_t* aPart1, size_t aLen1,
                              const uint8_t* aPart2, size_t aLen2,
                              const uint8_t* aPart3, size_t aLen3,
                              char aOutHex[65]) noexcept {
  Sha256State st;
  st.Update(aPart1, aLen1);
  st.Update(aPart2, aLen2);
  st.Update(aPart3, aLen3);
  uint8_t digest[32] = {};
  st.Finalize(digest);
  DigestToLowerHex(digest, aOutHex);
}

}  // namespace mozilla::foxtrace

#endif  // FOXTRACE_COMMON_FOXTRACE_SHA256_H_
