# Public C11 API (`include/dmp/`)

Portable, header-only public interface for DMP v2 (`v2.0.0-alpha.1`). Public headers expose no OS, RTOS, socket, ESP-IDF, or Noise/libsodium types; callers own all memory backing and supply platform clocks, entropy, and transport I/O through explicit callback ports.

## Header map

| Header | Layer | Key types and entry points |
|---|---|---|
| [`base.h`](base.h) | Foundation | `DMP_VERSION_*` macros, `dmp_status` codes, checked `dmp_bytes` / `dmp_buffer` spans, monotonic `dmp_time_ms` (`dmp_deadline_after`), and generation-fenced `dmp_peer_handle` (`dmp_generation_next`) |
| [`core.h`](core.h) | Wire codec | Message types (`dmp_type`), frame flags, TLV tags, canonical ULEB helpers, structural parser/encoder (`dmp_core_parse`, `dmp_core_encode`), and role validation (`dmp_core_check_role`) |
| [`integrity.h`](integrity.h) | Integrity | Castagnoli `CRC32C` (`dmp_crc32c`) for `NONE` core trailers and `Stream R` envelopes |
| [`stream.h`](stream.h) | Stream framing | Canonical COBS codec and bounded `Stream L` / `Stream R` encoders and resynchronizing state-machine decoders (`dmp_stream_*`) |
| [`transport.h`](transport.h) | Adapter port | Borrowed vs. copied TX buffer lifetime, generation-tagged completion/cancellation outcomes, and adapter callback table |
| [`identity.h`](identity.h) | Identity & admission | Full and compact (`SEC-1` sequence-only) message keys, peer identity contexts, and JSON-free typed manifest validation (`dmp_config_admit`) |
| [`reassembly.h`](reassembly.h) | Reassembly | Fixed-stride slice collection, `SELECTIVE-32` missing-mask snapshots, best-effort completion fences, and expiry tombstones |
| [`reliability.h`](reliability.h) | Reliability | Stop-and-wait `REQ`/`RSP`/`ERR` and `DATA` state machine, `validate_result` hook, cached receipts/results, and `SELECTIVE-32` repair/probe scheduling |
| [`mesh.h`](mesh.h) | Overlay relay | Transparent static-unicast and bounded-flood forwarding engine with cooldown, duplicate count, TTL, and expired-slot reclamation |
| [`endpoint.h`](endpoint.h) | Endpoint | Unified multi-peer `dmp_endpoint` API (`NONE` and `SEC-1`), `Stream R` and `Packet` bindings, ACL/S7 freshness grants, fair round-robin polling, and static pool sizing queries |

## Build-time switches

- **`DMP_HS_SHARED_ADMISSION_ONLY` (`0` default, `1` shared):** `0` embeds a 48-entry pre-auth admission registry inside each `dmp_hs` instance (`8,280 / 8,288 B`, external registry optional for 1-peer `SEC-1`); `1` omits inline entries (`6,304 B`) and requires one shared external 256-entry registry (`dmp_endpoint_handshake_admission_size()` = `10,288 B`, 8-byte aligned).
- **`libdmp` vs. `libdmp_none`:** link `dmp::dmp` for full `SEC-1` + `NONE` support, or `dmp::dmp_none` when building crypto-free `NONE` deployments without Noise/libsodium dependencies.

See [`../src/README.md`](../../src/README.md) for module dependencies and [`../../dev/DMP_Footprint_Report.md`](../../dev/DMP_Footprint_Report.md) for measured struct and pool sizes.
