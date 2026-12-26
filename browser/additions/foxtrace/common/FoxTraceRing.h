/* -*- Mode: C++; tab-width: 2; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#ifndef FOXTRACE_COMMON_FOXTRACE_RING_H_
#define FOXTRACE_COMMON_FOXTRACE_RING_H_

// Lock-free bounded MPSC shared-memory ring buffer between sandboxed
// Content/Worker processes (producers) and Browser Parent (single consumer).
//
// Security invariants:
// - Producers NEVER block on a full ring; they atomically increment
//   `dropped_count` and return `PushResult::Full`.
// - Consumer keeps its own process-private `mLocalReadIndex`, clamps every
//   drain batch to `kRingSlotCount`, masks every index with `& kRingSlotMask`,
//   and copies each 320B EventRecord once into private memory before reading
//   header fields (eliminating TOCTOU double-fetch against untrusted Content).

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <new>

#include "FoxTraceEvent.h"

namespace mozilla::foxtrace {

inline constexpr uint32_t kRingMagic = 0x46545247u;  // "FTRG"
inline constexpr uint32_t kRingVersion = 1u;
inline constexpr uint32_t kRingSlotCount = 32768u;
inline constexpr uint32_t kRingSlotMask = kRingSlotCount - 1u;

static_assert((kRingSlotCount & kRingSlotMask) == 0,
              "kRingSlotCount must be a power of 2");
static_assert(std::atomic<uint32_t>::is_always_lock_free,
              "Cross-process SHM ring requires lock-free 32-bit atomics");
static_assert(std::atomic<uint64_t>::is_always_lock_free,
              "Cross-process SHM ring requires lock-free 64-bit atomics");

enum class SlotState : uint32_t {
  Empty = 0,
  Writing = 1,
  Ready = 2,
  Consuming = 3,
};

enum class PushResult : uint8_t {
  Ok = 0,
  Full = 1,
  Closed = 2,
  Invalid = 3,
};

struct alignas(64) RingSlot {
  std::atomic<uint32_t> state{static_cast<uint32_t>(SlotState::Empty)};
  uint32_t reserved_pad{0};
  uint8_t cache_pad[56]{};
  EventRecord record{};
};

static_assert(sizeof(RingSlot) == 384,
              "RingSlot must be 6 cache lines (64B state + 320B EventRecord)");
static_assert(alignof(RingSlot) == 64);

struct alignas(64) RingHeader {
  // Cache line 0: immutable stream metadata published on init.
  std::atomic<uint32_t> magic{0};
  std::atomic<uint32_t> version{0};
  std::atomic<uint32_t> slot_count{0};
  std::atomic<uint32_t> process_id{0};
  std::atomic<uint32_t> stream_id{0};
  uint32_t reserved0{0};
  std::atomic<uint64_t> session_id{0};
  uint8_t pad0[32]{};

  // Cache line 1: producer-hot MPSC fields.
  alignas(64) std::atomic<uint64_t> write_index{0};
  std::atomic<uint64_t> dropped_count{0};
  std::atomic<uint32_t> wake_pending{0};
  std::atomic<uint32_t> closed{0};
  uint8_t pad1[40]{};

  // Cache line 2: consumer-hot fields (published by Parent consumer only).
  alignas(64) std::atomic<uint64_t> read_index{0};
  std::atomic<uint64_t> consumed_count{0};
  uint8_t pad2[48]{};
};

static_assert(sizeof(RingHeader) == 192,
              "RingHeader must occupy exactly 3 cache lines");
static_assert(alignof(RingHeader) == 64);

struct alignas(64) SharedRingBuffer {
  RingHeader header;
  RingSlot slots[kRingSlotCount];

  static SharedRingBuffer* InitializeInPlace(void* aMemory, size_t aByteLength,
                                             uint64_t aSessionId,
                                             uint32_t aProcessId,
                                             uint32_t aStreamId) noexcept {
    if (!aMemory || aByteLength < sizeof(SharedRingBuffer)) {
      return nullptr;
    }
    if ((reinterpret_cast<uintptr_t>(aMemory) % alignof(SharedRingBuffer)) !=
        0) {
      return nullptr;
    }
    std::memset(aMemory, 0, sizeof(SharedRingBuffer));
    auto* ring = ::new (aMemory) SharedRingBuffer();
    for (uint32_t i = 0; i < kRingSlotCount; ++i) {
      ring->slots[i].state.store(static_cast<uint32_t>(SlotState::Empty),
                                 std::memory_order_relaxed);
    }
    ring->header.version.store(kRingVersion, std::memory_order_relaxed);
    ring->header.slot_count.store(kRingSlotCount, std::memory_order_relaxed);
    ring->header.process_id.store(aProcessId, std::memory_order_relaxed);
    ring->header.stream_id.store(aStreamId, std::memory_order_relaxed);
    ring->header.session_id.store(aSessionId, std::memory_order_relaxed);
    ring->header.write_index.store(0, std::memory_order_relaxed);
    ring->header.dropped_count.store(0, std::memory_order_relaxed);
    ring->header.wake_pending.store(0, std::memory_order_relaxed);
    ring->header.closed.store(0, std::memory_order_relaxed);
    ring->header.read_index.store(0, std::memory_order_relaxed);
    ring->header.consumed_count.store(0, std::memory_order_relaxed);
    // Publish magic last with release ordering so consumer observes initialized
    // header metadata and zeroed slot states.
    ring->header.magic.store(kRingMagic, std::memory_order_release);
    return ring;
  }

  static SharedRingBuffer* AttachConsumerView(void* aMemory,
                                              size_t aByteLength) noexcept {
    if (!aMemory || aByteLength < sizeof(SharedRingBuffer)) {
      return nullptr;
    }
    if ((reinterpret_cast<uintptr_t>(aMemory) % alignof(SharedRingBuffer)) !=
        0) {
      return nullptr;
    }
    auto* ring = reinterpret_cast<SharedRingBuffer*>(aMemory);
    if (ring->header.magic.load(std::memory_order_acquire) != kRingMagic) {
      return nullptr;
    }
    if (ring->header.version.load(std::memory_order_relaxed) != kRingVersion) {
      return nullptr;
    }
    if (ring->header.slot_count.load(std::memory_order_relaxed) !=
        kRingSlotCount) {
      return nullptr;
    }
    return ring;
  }

  // Lock-free MPSC producer enqueue. Stamps monotonic 1-based sequence_number,
  // process_id, and stream_id onto `aRecord` before publishing the slot.
  PushResult TryPush(EventRecord& aRecord,
                     bool* aOutShouldWake = nullptr) noexcept {
    if (aOutShouldWake) {
      *aOutShouldWake = false;
    }
    if (header.closed.load(std::memory_order_acquire) != 0) {
      return PushResult::Closed;
    }

    uint64_t w = header.write_index.load(std::memory_order_acquire);
    for (;;) {
      if (header.closed.load(std::memory_order_acquire) != 0) {
        return PushResult::Closed;
      }
      const uint64_t r = header.read_index.load(std::memory_order_acquire);
      if (w < r || (w - r) >= kRingSlotCount) {
        // Reload write_index before declaring full: another producer may have
        // advanced w while our local `w` was stale (including r advancing past
        // a stale `w`).
        const uint64_t freshW =
            header.write_index.load(std::memory_order_acquire);
        if (freshW != w) {
          w = freshW;
          continue;
        }
        header.dropped_count.fetch_add(1, std::memory_order_relaxed);
        return PushResult::Full;
      }
      RingSlot& candidate = slots[w & kRingSlotMask];
      if (candidate.state.load(std::memory_order_acquire) !=
          static_cast<uint32_t>(SlotState::Empty)) {
        // Another producer may have claimed `w` and transitioned the slot to
        // Writing/Ready before we checked it. Retry if write_index moved.
        const uint64_t freshW =
            header.write_index.load(std::memory_order_acquire);
        if (freshW != w) {
          w = freshW;
          continue;
        }
        header.dropped_count.fetch_add(1, std::memory_order_relaxed);
        return PushResult::Full;
      }
      if (header.write_index.compare_exchange_weak(
              w, w + 1, std::memory_order_acq_rel, std::memory_order_acquire)) {
        break;
      }
    }

    RingSlot& slot = slots[w & kRingSlotMask];
    slot.state.store(static_cast<uint32_t>(SlotState::Writing),
                     std::memory_order_relaxed);

    aRecord.header.sequence_number = w + 1;
    if (aRecord.header.process_id == 0) {
      aRecord.header.process_id =
          header.process_id.load(std::memory_order_relaxed);
    }
    aRecord.header.stream_id = header.stream_id.load(std::memory_order_relaxed);
    slot.record = aRecord;

    slot.state.store(static_cast<uint32_t>(SlotState::Ready),
                     std::memory_order_release);

    if (aOutShouldWake) {
      // seq_cst pairs with consumer's wake_pending.store(0, seq_cst) before
      // checking slot.state to prevent lost wakeups.
      *aOutShouldWake =
          (header.wake_pending.exchange(1, std::memory_order_seq_cst) == 0);
    }
    return PushResult::Ok;
  }

  void MarkClosed() noexcept {
    header.closed.store(1, std::memory_order_release);
  }

  void SnapshotLedger(uint64_t& aFirstSeq, uint64_t& aLastSeq,
                      uint64_t& aDropped) const noexcept {
    const uint64_t written = header.write_index.load(std::memory_order_acquire);
    aDropped = header.dropped_count.load(std::memory_order_acquire);
    aFirstSeq = written > 0 ? 1u : 0u;
    aLastSeq = written;
  }
};

static_assert(alignof(SharedRingBuffer) == 64);

// Single-consumer reader owned by Browser Parent. Keeps read cursor private
// so a compromised Content process cannot forge read_index.
class RingConsumer {
 public:
  RingConsumer() = default;
  explicit RingConsumer(SharedRingBuffer* aRing) noexcept : mRing(aRing) {}

  [[nodiscard]] bool IsAttached() const noexcept { return mRing != nullptr; }
  [[nodiscard]] SharedRingBuffer* Raw() const noexcept { return mRing; }
  [[nodiscard]] uint64_t LocalReadIndex() const noexcept {
    return mLocalReadIndex;
  }

  template <typename Callback>
  size_t Drain(size_t aMaxRecords, Callback&& aOnRecord) noexcept {
    if (!mRing || aMaxRecords == 0) {
      return 0;
    }
    const size_t limit =
        aMaxRecords < kRingSlotCount ? aMaxRecords : kRingSlotCount;

    mRing->header.wake_pending.store(0, std::memory_order_seq_cst);

    size_t drained = 0;
    while (drained < limit) {
      RingSlot& slot = mRing->slots[mLocalReadIndex & kRingSlotMask];
      uint32_t expected = static_cast<uint32_t>(SlotState::Ready);
      if (!slot.state.compare_exchange_strong(
              expected, static_cast<uint32_t>(SlotState::Consuming),
              std::memory_order_acquire, std::memory_order_relaxed)) {
        break;
      }

      // Single copy into private stack memory avoids TOCTOU double-fetch.
      const EventRecord localCopy = slot.record;

      slot.state.store(static_cast<uint32_t>(SlotState::Empty),
                       std::memory_order_release);
      ++mLocalReadIndex;
      mRing->header.read_index.store(mLocalReadIndex,
                                     std::memory_order_release);
      mRing->header.consumed_count.fetch_add(1, std::memory_order_relaxed);
      ++drained;

      aOnRecord(localCopy);
    }
    return drained;
  }

  // Called ONLY after the producer Content process has shut down or crashed.
  // Recovers any Ready records past a slot permanently abandoned in Writing
  // and reports how many in-flight slots were lost.
  template <typename Callback>
  size_t ForceDrainOnShutdown(Callback&& aOnRecord,
                              uint64_t& aOutStuckSlots) noexcept {
    aOutStuckSlots = 0;
    if (!mRing) {
      return 0;
    }
    size_t drained = 0;
    for (size_t i = 0; i < kRingSlotCount; ++i) {
      RingSlot& slot = mRing->slots[mLocalReadIndex & kRingSlotMask];
      const uint32_t st = slot.state.load(std::memory_order_acquire);
      if (st == static_cast<uint32_t>(SlotState::Empty)) {
        break;
      }
      if (st == static_cast<uint32_t>(SlotState::Ready)) {
        uint32_t expected = static_cast<uint32_t>(SlotState::Ready);
        if (slot.state.compare_exchange_strong(
                expected, static_cast<uint32_t>(SlotState::Consuming),
                std::memory_order_acquire, std::memory_order_relaxed)) {
          const EventRecord localCopy = slot.record;
          slot.state.store(static_cast<uint32_t>(SlotState::Empty),
                           std::memory_order_release);
          ++mLocalReadIndex;
          mRing->header.read_index.store(mLocalReadIndex,
                                         std::memory_order_release);
          ++drained;
          aOnRecord(localCopy);
          continue;
        }
      }
      // Slot stuck in Writing or Consuming after producer process death.
      ++aOutStuckSlots;
      slot.state.store(static_cast<uint32_t>(SlotState::Empty),
                       std::memory_order_release);
      ++mLocalReadIndex;
      mRing->header.read_index.store(mLocalReadIndex,
                                     std::memory_order_release);
    }
    return drained;
  }

 private:
  SharedRingBuffer* mRing = nullptr;
  uint64_t mLocalReadIndex = 0;
};

}  // namespace mozilla::foxtrace

#endif  // FOXTRACE_COMMON_FOXTRACE_RING_H_
