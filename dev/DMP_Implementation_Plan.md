# DMP v2 standalone implementation plan

**Status:** DMP v2 Alpha (`v2.0.0-alpha.1`) software scope complete; physical multi-peer and hardware qualification gates remain open before a stable `2.0.0` release.\
**Protocol baseline:** DMP document revision 12, SEC-1 profile revision 6 (`BOOT_VERSION=2`), SELECTIVE-32 revision 2, SAMPLE-1 revision 4, and manifest format `DMP-test-manifest/1.2`.\
**Authoritative inputs:** [main specification](../docs/DMP_v2_Device_Messaging_Protocol_Specification.md), [SEC-1](../docs/DMP_v2_Security_Profile.md), [SELECTIVE-32](../docs/DMP_v2_Selective_Recovery.md), [profiles](../docs/DMP_v2_Deployment_Profiles.md), [SAMPLE-1](../docs/DMP_v2_Reference_Application.md), [test manifest contract](../docs/DMP_Test_Manifest_Contract.md), [design tradeoffs](../docs/DMP_v2_Design_Tradeoffs.md), public SEC-1/recovery test vectors, and the `dev/dmp_*_vectors*` generator/verifier scripts.

Execution status and package acceptance are tracked in [work packages](DMP_Work_Packages.md), following [AGENTS.md](../AGENTS.md). Current RAM and Flash measurements are consolidated in [DMP_Footprint_Report.md](DMP_Footprint_Report.md).

## Goal and boundary

Provide a portable C11 DMP library (`libdmp` and crypto-free `libdmp_none`), an independent host peer and deterministic verification suite, and explicitly specified bindings and deployment manifests. The reusable core knows nothing of ESP-IDF, FreeRTOS, sockets, application state, or payload codecs. DTrack adoption, board flashing, credential provisioning, and eFuse changes remain separate owner-authorized tasks.

Key protocol and implementation invariants:

- **Unified DATA delivery:** `DATA` (type 7; type 5 reserved) carries application payloads in one frame or bounded fixed-stride fragments with caller-selected `ACK_REQ` where admitted by the profile.
- **Explicit security selection:** Each endpoint instance selects `NONE` (requiring Core CRC32C and explicit identity contexts) or `SEC-1` (Noise `NNpsk0` or `XX` with ChaCha20-Poly1305, abort-first bootstrap, 1,024-bit sliding replay window, and optional S7 freshness grants). Plaintext downgrade is forbidden.
- **Bounded selective recovery:** Optional `SELECTIVE-32` (`FRAG_STATUS`, type 8) repairs missing slices for up to 32 fragments within manifest-verified schedules, deadlines, and tombstones.

## Repository layout and ownership

| Area | Responsibility and boundary |
|---|---|
| `include/dmp/`, `src/core/` | Public C11 API (`v2.0.0-alpha.1`), checked spans, deadlines, generations, canonical ULEB, structural codec, and role validation. |
| `src/integrity/`, `src/stream/` | Castagnoli CRC32C; canonical COBS and Stream L / Stream R framing with bounded caller-owned scratch and multi-record continuation (`FR03`). |
| `src/identity/`, `src/reliability/`, `src/reassembly/` | Full/compact message identity, typed `dmp_config` profile admission, single-terminal-outcome request/result state (`FR01`), optional result validation (`FR01b`), immediate reassembly slot release (`FR02`), and `SELECTIVE-32` state. |
| `src/security/` | SEC-1 state machine, abort-first handshake, inline (48-entry) or shared external (256-entry) admission registries (`FR05b`–`FR05d`), replay window, AEAD framing, ACL/freshness, and Noise provider adapter (`FR04` omits test plaintext capture by default). |
| `src/mesh/` | Optional transparent static-unicast and bounded-flood forwarding with cooldown, count, TTL, and expired-entry reclamation. |
| `src/endpoint/`, `src/application/` | Multi-peer endpoint state machine (Stream R and Packet bindings) and separate `SAMPLE-1/4` reference producer/consumer, epoch-transition owner, and NVS epoch anchor. |
| `profiles/` | Manifest format 1.2 JSON Schema, 20 pinned deployment/test manifests, original-byte SHA-256 digests, and resource input pins. |
| `tests/`, `tools/`, `dev/` | Unit/integration/fuzz/memory/size CTests, deterministic fault harness, independent Python peer (`tests/peer/`) with redacted decoder CLI, benchmark CLI (`tools/bench.py`), offline validator (`tools/validate_profile.py`), ESP-IDF qualification/QEMU apps (`tests/embedded/`), and vector scripts. |

<a id="abort-first-provider-experiment-before-p01-acceptance"></a>

## Provider, security, and target qualification gates

1. **P00/P01A development basis (done):** Pinned controlled `noise-c` submodule (`third_party/noise-c`, patch ledger in `DMP_PATCHES.md`) and checked `esphome/libsodium 1.10021.11` startup integration (`tests/provider/backend/`), following the [Noise ADR](DMP_Noise_ADR.md) and [provider survey](DMP_Noise_Provider_Survey.md).
2. **P01B library provider adapter (done):** Portable `src/security/provider_adapter.c` verified across explicit receive nonces (`PN=2` then `PN=1`), low-order X25519 rejection, fallible entropy/init/allocation sweeps, and secret cleanup.
3. **P13–P15 SEC-1 lifecycle and endpoint integration (done for host/QEMU):** Abort-first bootstrap, enrollment vs. activation separation, AEAD/AAD/replay window, ACL/freshness, association rotation/draining, and 4-peer shared-endpoint isolation (`four_serial` and `four_parallel`).
4. **P01C / P25 physical target qualification (open for stable `2.0.0`):** Selected first-version hardware targets are **ESP32-S3** and **ESP32-C3** (non-Espressif physical runtime is deferred while retaining freestanding Cortex-M4 compile/ABI/allocator gates). One physical S3/C3 ESP-NOW pair has verified SEC-1, SAMPLE-1 READ, 1,024-byte fragmented Service-2 transfer, live epoch rotation, software reboot, and operator-attested cold power-cycle NVS continuity. Four-peer physical RF resource peaks, UART0 bridge ROM-reset soak (`MCU-05`), certified RNG entropy quality, and energy instrumentation remain open.

## Verification and footprint commands

```text
cmake -S . -B build/host -DDMP_BUILD_TESTS=ON
cmake --build build/host --parallel
ctest --test-dir build/host --output-on-failure

python tools/validate_profile.py profiles/deployments/direct-nnpsk0.json
python tools/validate_profile.py profiles/deployments/radio-xx.json
python -m unittest discover -s tests/profiles -p "test_*.py" -v
python -m unittest discover -s tests/benchmark -p "test_*.py" -v
PYTHONPATH=tests/peer:tests/peer/tests python -m unittest discover -s tests/peer/tests -p "test_*.py" -v
node dev/dmp_verify_security_vectors.cjs
node dev/dmp_verify_recovery_vectors.cjs
```

Current host lifecycle high-water marks (`34,697 B` `direct-nnpsk0`, `40,778 B` `radio-nnpsk0`, `26,633 B` `minimal-128`, `27,785 B` `minimal-256`), 32-bit MCU static layouts (`31,660 B` direct, `37,725 B` radio), handshake/registry sizes (`8,280 / 8,288 B` inline, `6,304 B` shared manager, `10,288 B` external registry), and ESP32-S3/ESP32-C3 universal (`119,360 / 113,040 B`) vs. fixed-role (`67,216–68,192 B` S3 / `60,888–61,856 B` C3) static DRAM figures are detailed in [DMP_Footprint_Report.md](DMP_Footprint_Report.md).
