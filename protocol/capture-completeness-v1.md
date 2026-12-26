# FoxTrace Capture Completeness Accounting Specification (v1)

- **Schema ID**: `foxtrace.completeness.v1`
- **Related Schemas**: `foxtrace.event.v1`, `foxtrace.broker_stop.v1`

---

## 1. Design Principle

Because FoxTrace uses fixed-capacity lock-free shared-memory rings and bounded Named Pipe queues to protect browser timing parity and prevent deadlocks, the system MUST never silently drop evidence. Every loss, refusal, truncation, or abrupt shutdown is explicitly accounted for and surfaced to analysts and AI agents via a deterministic completeness verdict.

---

## 2. Signals & Evidence Sources

Completeness evaluation reads four independent inputs from `<session_dir>/`:

1. **`CaptureStreamEnd` events (`EventType::CaptureStreamEnd = 52`)**
   Emitted by each producer stream `(process_id, stream_id)` upon clean flush/shutdown.
   Expected inline UTF-8 JSON payload:
   ```json
   {
     "first_seq": 1,
     "last_seq": 1420,
     "dropped_count": 0,
     "refused_count": 0,
     "process_kind": "content"
   }
   ```
2. **`Gap` events (`EventType::Gap = 50`)**
   Synthesized by `foxtrace-broker` whenever a received `sequence_number` for `(process_id, stream_id)` jumps past `last_seq + 1`.
   Expected payload:
   ```json
   {
     "expected_seq": 41,
     "actual_seq": 45,
     "missing": 4
   }
   ```
3. **`BrokerRefusal` events (`EventType::BrokerRefusal = 51`)**
   Written by `foxtrace-broker` when an incoming event fails policy validation (disallowed category bit, expired session, malformed payload) so sequence continuity remains auditable.
4. **`broker_stop.json` (`foxtrace.broker_stop.v1`)**
   Atomically written by `foxtrace-broker.exe` after draining active pipe clients (up to 3s grace period):
   ```json
   {
     "schema": "foxtrace.broker_stop.v1",
     "session_id": 123456789,
     "clean_shutdown": true,
     "drained_clients": 3,
     "timed_out_clients": 0,
     "total_accepted_events": 4210,
     "total_gaps": 0,
     "total_missing_events": 0,
     "total_refusals": 0,
     "total_auth_failures": 0,
     "stream_ends_recorded": 3,
     "streams_without_end": 0,
     "total_reported_drops": 0,
     "stopped_monotonic_ns": 1766728000000
   }
   ```
5. **`session.json`**
   Records launch-time capture flags, specifically `metadata_only: bool` and `category_mask: u64`.

---

## 3. Completeness Verdict State Machine

`foxtrace-backend` computes a single deterministic `verdict` string with precedence from highest severity to clean:

| Priority | Verdict | Condition |
| ---: | :--- | :--- |
| 1 | `drops_detected` | Any of: `total_dropped > 0`, `gap_count > 0`, `missing_sequence_total > 0`, `refusal_count > 0`, `artifact_failure_count > 0`, or an observed stream has no `CaptureStreamEnd` after `broker_stop.json` was written |
| 2 | `incomplete_shutdown` | Session is not currently active, yet `broker_stop.json` is missing or has `clean_shutdown == false` |
| 3 | `in_progress` | Session is currently active in Supervisor and `broker_stop.json` does not exist yet (and no drops/gaps detected so far) |
| 4 | `metadata_only` | Clean shutdown with zero drops/gaps/refusals, and `session.json` has `metadata_only == true` |
| 5 | `complete` | Clean shutdown (`broker_stop.json` present with `clean_shutdown == true`), every observed `(process_id, stream_id)` closed with `CaptureStreamEnd`, and `total_dropped == 0`, `gap_count == 0`, `refusal_count == 0`, `artifact_failure_count == 0` |

### 3.1 Additional Diagnostic Counters
Even when `verdict == "complete"`, the completeness report also exposes:
- `truncated_event_count`: number of events with `EventFlags::PAYLOAD_TRUNCATED` set.
- `per_stream`: array of stream ledgers `{ process_id, stream_id, observed_events, first_seq, last_seq, dropped_count, refused_count, stream_ended }`.
- `warnings`: human-readable list of concrete reasons whenever `verdict != "complete"`.
