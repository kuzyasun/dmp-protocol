# DMP v2 Alpha (`v2.0.0-alpha.1`) — Memory and Code-Size Report

**Date:** 2026-11-30\
**Contract baseline:** DMP document revision 12, SEC-1 revision 6 (`BOOT_VERSION=2`), SELECTIVE-32 revision 2, SAMPLE-1 revision 4, manifest format `DMP-test-manifest/1.2`.\
**Scope:** consolidated host, 32-bit Cortex-M4 EABI, and ESP32-S3 / ESP32-C3 (ESP-IDF 6.1.0) RAM and Flash measurements after Unified DATA (`U01`–`U04`), RAM/CPU efficiency waves (`E01`–`E06`), and first-release endpoint/handshake refinements (`FR01`–`FR05f`).

Host lifecycle high-water marks, compile-only 32-bit MCU struct layouts, and ESP-IDF static DRAM links are distinct evidence classes and are reported separately below. Physical multi-peer runtime heap/stack peaks and RF energy measurements remain open hardware qualification items.

---

## 1. SEC-1 Handshake and Admission Storage

Private handshake plaintext capture is disabled by default across host CMake, the ESP-IDF component, and freestanding builds (enabled only in dedicated `dmp_test_handshake_capture` targets).

- **Default manager (`DMP_HS_SHARED_ADMISSION_ONLY=OFF`)**: embeds a 48-entry inline admission registry suitable for standalone or single-peer endpoints (`dmp_endpoint_init` allows omitting the external admission arena for 1-peer SEC-1 endpoints).
- **Shared-admission manager (`DMP_HS_SHARED_ADMISSION_ONLY=ON`)**: omits inline admission entries and borrows a single endpoint-wide 256-entry external registry (`dmp_endpoint_handshake_admission_size()`, 8-byte aligned).

| Object / query | Cortex-M4 (32-bit EABI) | ESP32-S3 (IDF 6.1) | ESP32-C3 (IDF 6.1) | Notes |
|---|---:|---:|---:|---|
| `dmp_hs_size()` — default (inline 48 entries, capture off) | 8,280 B | 8,280 B | 8,288 B | Standalone 1-peer SEC-1 needs no external registry |
| `dmp_hs_size()` — shared admission (`DMP_HS_SHARED_ADMISSION_ONLY=ON`) | 6,304 B | 6,304 B | 6,304 B | Used by multi-peer and ESP-NOW qualification builds |
| `dmp_hs_attempt_size()` — single attempt slot | 1,384 B | 1,384 B | 1,384 B | Down from 1,768 B after compact attempt/flight state |
| `dmp_endpoint_handshake_admission_size()` — external registry | 10,288 B | 10,288 B | 10,288 B | 256 entries, 8-byte alignment (`0 B` in `libdmp_none`) |
| `dmp_provider_size()` — Noise provider adapter | 768 B | 768 B | 768 B | Excludes transient Noise/libsodium heap allocations |
| **1 peer + external registry (shared mode)** | **16,592 B** | **16,592 B** | **16,592 B** | Down from 25,512 / 25,520 B in pre-optimization Stage 0 (−35.0%) |
| **4 peers + external registry (shared mode)** | **35,504 B** | **35,504 B** | **35,504 B** | Down from 58,896 / 58,928 B in pre-optimization Stage 0 (−39.7%) |

---

## 2. 32-Bit MCU Caller-Owned Object Layouts (`arm-none-eabi-gcc` 13.3.1)

Measured via `tests/memory/mcu_layout.c` (`-std=c11 -mcpu=cortex-m4 -mthumb -mfloat-abi=soft -ffreestanding -fno-builtin -Os -DDMP_ENABLE_TEST_APIS=0`):

| Type / slot | `sizeof` (B) | `alignof` (B) | Purpose |
|---|---:|---:|---|
| `endpoint` (`dmp_endpoint`) | 2,032 | 8 | Top-level endpoint instance |
| `endpoint_bundle` | 2,544 | 8 | Endpoint + single-peer bundle wrapper |
| `endpoint_peer_state` | 520 | 8 | Per-peer routing, association, and scheduling state |
| `reliability` (`dmp_reliability`) | 528 | 8 | Stop-and-wait, receipt/result, and repair engine |
| `reassembly` (`dmp_reassembly`) | 392 | 8 | Fixed-stride reassembly and SELECTIVE-32 receiver state |
| `config` (`dmp_config`) | 324 | 4 | Validated typed profile admission configuration |
| `endpoint_storage` | 304 | 8 | Caller-supplied pool descriptor table |
| `sender_slot` | 256 | 8 | Outgoing reliable / acknowledged transfer slot |
| `correlation_slot` | 208 | 8 | Outgoing request-to-result correlation record |
| `history_slot` | 184 | 8 | Accepted-message deduplication and receipt replay record |
| `reassembly_slot` | 176 | 8 | Active incoming fragmented message descriptor |
| `result_slot` | 168 | 8 | Cached reliable response / terminal application error |
| `replay_window` | 144 | 8 | 1,024-bit SEC-1 sliding replay window + counters |
| `adapter_slot` | 112 | 8 | Transport TX frame ownership/completion slot |
| `freshness_slot` | 104 | 8 | SEC-1 S7 freshness token record |
| `endpoint_tx` | 80 | 8 | Endpoint TX staging descriptor |
| `identity_slot` | 64 | 8 | Admitted peer identity context slot (2 per peer) |
| `stream_decoder` | 56 | 8 | Stream L / Stream R framing state machine |
| `reassembly_tombstone` | 48 | 8 | Fragment completion / expiry / rejection fence |
| `identity_context` | 40 | 8 | Logical namespace/node/epoch/SEQ context |
| `identity_table` | 32 | 8 | Endpoint identity table header |
| `transport` | 20 | 4 | Transport callback port descriptor |
| `identity_handle` | 16 | 8 | Generation-fenced identity handle |
| `endpoint_grant` | 12 | 4 | Per-peer/service ACL maximum or active grant |

---

## 3. Host Lifecycle RAM High-Water vs. 32-Bit MCU Static Layout

Measured on Windows x64 (`GCC 15.2.0`, Release, CMake `3.28.1`, CTest `-L memory` 33/33 passed) with process-isolated peer endpoints (`dmp_ram_endpoint_process`) and instrumented Noise/libsodium allocations (`dmp_ram_measure` against `esphome/libsodium 1.10021.11`):

| Deployment profile | Host static arrays (B) | 32-bit MCU static layout (B) | Observed Noise peak (1 assoc, B) | Host requested high-water (B) | Host budget projection (B) | Manifest RAM reserved / limit (B) |
|---|---:|---:|---:|---:|---:|---:|
| `direct-nnpsk0` | 33,220 | 31,660 | 1,477 | 34,697 | 51,987 | 82,614 / 131,072 |
| `radio-nnpsk0` | 39,301 | 37,725 | 1,477 | 40,778 | 58,068 | 89,616 / 131,072 |
| `test-direct-minimal-128` | 25,156 | 23,596 | 1,477 | 26,633 | 40,526 | 60,292 / 131,072 |
| `test-direct-minimal-256` | 26,308 | 24,748 | 1,477 | 27,785 | 41,806 | 62,084 / 131,072 |

- **Host budget projection** includes caller-owned static arrays + manifest rotation provider reserve (`4,431 B` standard / `2,954 B` minimal) + application queue reserve + conservative `12,288 B` stack reserve. Every profile fits within its manifest additive charge with zero undercoverage (`13,717 B` headroom on `direct-nnpsk0`, `14,140 B` on `radio-nnpsk0`).
- Reassembly slots are released immediately upon synchronous delivery of fragmented `REQ`, `RSP`, and application `ERR` messages (`FR02`), allowing a single `1,024 B` per-peer assembly buffer to serve consecutive fragmented exchanges.

---

## 4. ESP32-S3 and ESP32-C3 Target Footprint (ESP-IDF 6.1.0, GCC 15.2.0)

### 4.1 ESP-NOW SEC-1 Qualification Firmware (`tests/embedded/espnow_dmp`)

Uninstrumented ESP-IDF 6.1.0 builds (`-Os`, `DMP_HS_SHARED_ADMISSION_ONLY=ON`, private capture disabled). Static DRAM sums `.dram0.data + .dram0.bss` in the linked ELF:

| Firmware variant | Role & capacity | ESP32-S3 static DRAM (B) | ESP32-C3 static DRAM (B) | Static DRAM saved vs. universal (S3 / C3) |
|---|---|---:|---:|---:|
| Universal (`default`) | Runtime-selectable controller/peer, up to 4 peers (`4,096 B` msg ceiling) | 119,360 | 113,040 | baseline |
| Fixed `retry-2` Controller (`DMP_QUAL_FIXED_RETRY2_CONTROLLER=ON`) | Node 10 producer + NVS epoch owner, 1 peer (`1,024 B` msg ceiling) | 68,192 | 61,856 | −51,168 B / −51,184 B (−42.9% / −45.3%) |
| Fixed `retry-2` Peer (`DMP_QUAL_FIXED_RETRY2_PEER=ON`) | Node 20 consumer/reader, 1 peer (`1,024 B` msg ceiling, no epoch owner) | 67,216 | 60,888 | −52,144 B / −52,152 B (−43.7% / −46.1%) |

- **Generated fixed-role endpoint backing** (`qualification_retry2_{controller,peer}_storage.h`): **`20,056 B`** total across all 20 typed endpoint pools on both ESP32-S3 and ESP32-C3 (including `4 × 1,024 B` TX, `4 × 1,024 B` cached results, and `1 × 1,024 B` reassembly).
- Compared to the pre-optimization 2026-10-17 qualification image (`139,008 B` static qualification footprint), universal static DRAM is ~20–26 KiB smaller and fixed single-peer roles save ~71–78 KiB of static RAM.

### 4.2 Linked Flash Contributions (ESP-IDF 6.1.0, `-Os`)

| Composition | ESP32-S3 DMP Flash | ESP32-C3 DMP Flash | Notes |
|---|---:|---:|---|
| Core + CRC32C (`tests/embedded/size`) | ~4.5 KiB (4,472 B) | ~4.8 KiB (4,886 B) | Codec + CRC32C only, no endpoint/crypto |
| Core + CRC32C + Stream R | ~6.6 KiB (6,708 B) | ~7.0 KiB (7,163 B) | Adds COBS + Stream R state machine |
| RADIO-1 `NONE` (Packet-only, SELECTIVE-32) | ~42.6 KiB (43,580 B) | ~45.3 KiB (46,396 B) | `DMP_ENABLE_ENDPOINT_STREAM_R=OFF`, zero crypto symbols |
| RADIO-1 `NONE` (with Stream R enabled) | ~44.6 KiB (45,631 B) | ~47.3 KiB (48,390 B) | Endpoint Stream R option costs ~2.0 KiB Flash |
| DIRECT-1 `NONE` (Stream R + SAMPLE-1) | ~53.2 KiB (54,438 B) | ~56.5 KiB (57,885 B) | Includes `libdmp_none` + `libdmp_sample1_none` |
| SEC-1 `Noise + libsodium` dependency | 38,766 B | 41,700 B | Pinned `noise-c` + checked `esphome/libsodium 1.10021.11` |
| Full SEC-1 + SAMPLE-1 (`espnow_dmp`, trimmed → default) | ~86.4–87.4 KiB | ~91.0–91.9 KiB | Combined DMP + Noise + sodium: ~125.2–126.2 KiB (S3), ~132.7–133.6 KiB (C3) |

---

## 5. Freestanding Cortex-M4 Archives (`arm-none-eabi-gcc` 13.3.1, Thumb-2 `-Os`)

Compiled with `tests/provider/targets/cortex-m4.cmake` (`-mcpu=cortex-m4 -mthumb -mfloat-abi=soft -ffreestanding -fno-builtin -Os -ffunction-sections -fdata-sections`), verified free of `malloc`/`calloc`/`realloc`/`free` references via `tools/check_core_allocators.py`:

| Target / probe | `.text` (B) | `.data` (B) | `.bss` (B) | Notes |
|---|---:|---:|---:|---|
| `libdmp.a` (archive sum, unstripped sections) | 91,863 | 0 | 4 | Full portable C core + endpoint + SEC-1 + mesh (excludes Noise/sodium) |
| `libdmp_none.a` (archive sum, unstripped sections) | 76,105 | 0 | 0 | Crypto-free portable core + endpoint + SELECTIVE-32 + mesh |
| Linked `codec_probe` — Core + CRC32C (`--gc-sections`) | 6,264 | 0 | 0 | Standalone freestanding link with `-lgcc` |
| Linked `codec_probe` — Core + CRC32C + Stream R (`--gc-sections`) | 10,252 | 0 | 264 | Includes 263-byte Stream R scratch buffer |

---

## 6. Reproduce Locally

```powershell
# 1. Validate all deployment manifests and RAM reserve tables
python -m unittest discover -s tests/profiles -p "test_*.py" -v

# 2. Build freestanding Cortex-M4 archives
cmake -S . -B build/cortex-m4 -G Ninja -DCMAKE_TOOLCHAIN_FILE=tests/provider/targets/cortex-m4.cmake -DDMP_BUILD_TESTS=OFF
cmake --build build/cortex-m4 --target libdmp libdmp_none --parallel
arm-none-eabi-size -t build/cortex-m4/libdmp.a build/cortex-m4/libdmp_none.a

# 3. Run host lifecycle RAM & 32-bit MCU layout suite (with prepared DMP_SODIUM_SOURCE_DIR)
cmake -S . -B build/host-mem -G Ninja -DCMAKE_BUILD_TYPE=Release -DDMP_SODIUM_SOURCE_DIR=<prepared-libsodium-path>
cmake --build build/host-mem --parallel
ctest --test-dir build/host-mem --output-on-failure -L memory
```
