# DMP implementation work packages

**Status (`v2.0.0-alpha.1`, 2026-11-30):** All core protocol, optional `NONE`/`SEC-1` security, unified `DATA` delivery, RAM/CPU optimizations, and static storage generators are implemented and verified across host, freestanding Cortex-M4 compile/ABI, and ESP32-S3 / ESP32-C3 ESP-IDF 6.1 build and QEMU interoperability gates.

- **Current verification summary:**
  - **Host CTest:** 251/251 passed on Windows GNU (GCC 15.2.0) with pinned Noise/libsodium including all 33 `memory.*` lifecycle/report/Cortex-M4-layout checks; 208/208 native CTests on macOS AppleClang; 106/106 on Windows MSVC Release; ASan/UBSan and 1,000-run seeded Clang libFuzzer checks (`core`, `stream`) passed.
  - **Independent Python peer (`tests/peer/`):** 467/467 passed (zero skips), including C/Python direct, routed `SELECTIVE-32`, mixed TCP Stream R / packet, and freshness scenarios.
  - **Offline manifests & traceability:** 20/20 format 1.2 deployment manifests match `profiles/deployments/digests.json`; all 137 rows in [DMP_Normative_Cases.json](DMP_Normative_Cases.json) resolve declared C and Python test symbols.
  - **Embedded targets:** Freestanding Cortex-M4 (`arm-none-eabi-gcc` 13.3.1) `libdmp.a` / `libdmp_none.a` compile cleanly with zero C allocator references. ESP32-S3 and ESP32-C3 (ESP-IDF 6.1.0) pass compile/link, QEMU interoperability (`direct-nnpsk0` and `radio-xx`), and ESP-NOW universal/fixed-role QEMU startup and paired reboot suites. Current memory and Flash metrics are recorded in [DMP_Footprint_Report.md](DMP_Footprint_Report.md).
- **Remaining gates before stable `2.0.0` (`P01C`, `P12` hardware subset, `P25`):** Four-peer physical ESP-NOW resource/RF qualification, external UART0-bridge reset soak on C3, target RNG entropy quality certification, NVS fault/rollback hardware tests, and energy instrumentation. Non-Espressif physical runtime remains explicitly deferred to a post-`2.0` stage.

**Authority:** [DMP_Implementation_Plan.md](DMP_Implementation_Plan.md) and the normative documents in `docs/`.

---

## Core milestone board (`P00`–`P25`)

| ID | Milestone / scope | Depends on | Status | Outcome and boundaries |
|---|---|---|---|---|
| `P00` | Scope, baseline, and scaffold | — | `done` | Toolchains, C11 build scaffold, and experimental provider envelopes established. |
| `P01A` | Provider development feasibility | `P00` | `done` | Pinned `noise-c` fork (explicit receive `PN`, strict DH, checked RNG/init, bounded arena) and checked `libsodium` startup verified. |
| `P01B` | Library Noise provider adapter | `P04`, `P01A` | `done` | `src/security/provider_adapter.c` verified for unordered PN decrypt, low-order DH rejection, OOM/entropy failure cleanup, and secret erasure. |
| `P01C` | Integrated target qualification | `P15` | `pending` | 1-peer physical ESP32-S3/ESP32-C3 ESP-NOW pair, live epoch rotation, software reset, and cold power-on NVS progression passed; 4-peer physical RF, UART0 reset soak, entropy certification, and energy remain open. |
| `P01` | Provider/security/target umbrella | `P01A`–`C`, `P13`, `P15` | `running` | Host 35-case provider/secret-copy matrix and QEMU S3/C3 suites complete; awaits `P01C` physical closure for stable `2.0.0`. |
| `P02` | Manifest contract and validator | `P00` | `done` | Format 1.2 schema (`profiles/schema/manifest-v1.schema.json`) and `tools/validate_profile.py` accepted. |
| `P03` | Reference & test deployment freeze | `P02`, `P01A` | `done` | 20 deployment/test manifests pinned in `profiles/deployments/digests.json` with 137-row normative ledger. |
| `P04` | `libdmp` target and core seams | `P03` | `done` | Public headers under `include/dmp/`, checked spans, deadlines, generations, and transport callback contract. |
| `P05` | Structural codec and role validation | `P04` | `done` | Canonical ULEB, header/TLV parser and encoder, extension role checks, and 64 public packet vectors. |
| `P06` | CRC32C and Stream L/R framing | `P04` | `done` | Castagnoli CRC32C, canonical COBS, and bounded Stream L/R decoders. |
| `P07` | Deterministic fault/event harness | `P04` | `done` | Virtual monotonic clock, seeded loss/reorder/duplication, and delayed TX completion/cancellation (`tests/harness/`). |
| `P08` | CI, sanitizers, fuzzing, MCU compile | `P05`–`P07` | `done` | GitHub Actions Linux GCC, Windows MSVC, Clang ASan/UBSan + libFuzzer, Cortex-M4 archive, and ESP32-S3 IDF 6.1 jobs. |
| `P09` | Identity contexts and typed admission | `P08` | `done` | Generation-safe contexts and JSON-free `dmp_config_admit` startup validation. |
| `P10` | Direct reliability and result cache | `P09` | `done` | Stop-and-wait, receipt vs. result correlation, cached rejections, and retry/expiry bounds. |
| `P11` | Bounded fixed-stride reassembly | `P09` | `done` | Fixed-stride slice collection, conflict detection, completion fences, and expiry tombstones. |
| `P12` | Direct endpoint and `SAMPLE-1` | `P10`, `P11` | `running` | Software complete (host + S3/C3 QEMU + 1-peer physical pair); 5 primary ledger rows retain `partial` status pending target NVS fault-injection and full-image restore hardware checks. |
| `P13` | SEC-1 bootstrap and enrollment | `P12`, `P01B` | `done` | Abort-first `HELLO` flights, candidate verification, transactional enrollment commit, and work/episode budgets. |
| `P14` | Protected transport and lifecycle | `P13` | `done` | ChaChaPoly AEAD/AAD, 1,024-bit replay window, protected `FINISH`/`READY`, failed-AEAD ceiling, and rotation/draining. |
| `P15` | Authenticated endpoint integration | `P14` | `done` | End-to-end SEC-1 ACLs, S7 freshness leases, multi-peer isolation, and host/MCU layout reconciliation. |
| `P16` | `SELECTIVE-32` state machine | `P15` | `done` | Type 8 `FRAG_STATUS` masks, arrival-based collection timers, bounded slice repairs, and final-fragment probes. |
| `P17` | Transparent mesh relay | `P15` | `done` | Static-unicast and bounded-flood forwarding, TTL/CRC update, cooldowns, and expired-entry reclamation. |
| `P18` | Protected `FRAG_STATUS` vectors | `P15` | `done` | Independent recovery vector generator/verifier and `docs/DMP_v2_Recovery_Test_Vectors.json` (26 cases, 8 mutations). |
| `P19` | Fragmented workloads & RAM gate | `P16`–`P18` | `done` | Full `R6`/`R7` recovery matrix, Service-2 fragmented workloads, and process-isolated RAM lifecycle checks (`33/33` CTests). |
| `P20` | Independent peer contract | `P19` | `done` | CPython + `cryptography` independent endpoint and TCP Stream R loopback contract (`tests/peer/CLI_PROTOCOL.md`). |
| `P21` | Independent Python peer | `P20` | `done` | Independent codec, delivery, reassembly, SEC-1, `SELECTIVE-32`, and relay (`467/467` tests, zero skips). |
| `P22` | Host bindings and redacted decoder | `P20` | `done` | TCP Stream R binding, mixed TCP/packet bridge, and secret-redacting `dmp_peer/decoder_cli.py`. |
| `P23` | C/Python interoperability & QEMU | `P19`, `P21`, `P22` | `done` | Full bidirectional C/Python interop including mixed-binding `S10.11` and ESP32-S3/ESP32-C3 QEMU responder suites (`10/10`). |
| `P24` | Equivalent-workload benchmark CLI | `P23` | `done` | `tools/bench.py` comparing digest-bound `RADIO-1` (`selective-32`) vs. `TEST-RADIO-RETRY-ALL` (`retry-all`). |
| `P25` | Alpha readiness & release gate | `P24`, `P01` | `pending` | Software Alpha (`v2.0.0-alpha.1`) complete; final `2.0.0` hardware release sign-off awaits `P01C` and remaining `P12` physical checks. |

---

## Completed Alpha consolidations and optimizations

| Area | Status | Summary |
|---|---|---|
| Optional `NONE` / `SEC-1` | `done` | Explicit per-instance `NONE` (with mandatory Core CRC32C) or `SEC-1`, plus crypto-free `libdmp_none` / `libdmp_sample1_none` archives. |
| Unified `DATA` delivery | `done` | Single `DATA` type (type 7; type 5 reserved), directional one-frame/fragmented geometry, best-effort completion fences, and reduced 4-peer central reserves. |
| Layout & CPU efficiency | `done` | Reclaimed expired relay/radio cache rows, single outer TX staging, compact `SEC-1` attempt/Noise handle state (`dmp_hs` shared manager `6,304 B`), zero-serialization header sizing, and direct `dmp_config_admit` output (`80 B` stack frame on ESP, `72 B` on Cortex-M4). |
| Request & framing ergonomics | `done` | Guaranteed single terminal outcome per admitted `REQ`, optional pre-acceptance `validate_result` callback, immediate reassembly-slot release on synchronous delivery, and `Stream R` continuation across trailing records after a discarded candidate. |
| Admission & generated pools | `done` | Quota-bounded slot scans, omitting private `SEC-1` plaintext capture by default (`8,280 / 8,288 B` inline `dmp_hs_size()`), shared `10,288 B` external 256-entry admission registry, and manifest-generated fixed `retry-2` storage (`20,056 B` backing; `68,192 / 61,856 B` controller and `67,216 / 60,888 B` peer static DRAM on S3/C3). |

---

## Assignment template

```text
Package: <ID and bounded objective>
Repository: <actual absolute checkout path>
Baseline: <HEAD plus hashes/diff of relevant dirty files>
Dependencies: <accepted package IDs and evidence links>
Read: <specific normative sections, contracts and local files>
Do not read: <primary implementation paths for independent peer, if applicable>
Allowed edits: <exclusive exact files or bounded directories>
Coordinator-owned / excluded: <shared headers/build/manifests/docs and unrelated work>
Contract: <inputs/outputs, quotas, lifetimes, errors and injected ports>
Implement: <concrete behaviors; no unrelated refactoring>
Acceptance: <named requirement cases and exact existing test commands>
Stop and report: <contract contradiction, incompatible provider, missing material input>
Return: <diff/files, exact commands/results, matrix rows, limitations/open issues>
No recursive delegation; no staging/commits/publishing/hardware operations.
```
