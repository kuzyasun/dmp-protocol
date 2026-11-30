# DMP — Device Messaging Protocol

**Status:** Alpha (`v2.0.0-alpha.1`)

DMP is a compact, transport-independent device messaging protocol. It carries opaque payloads over explicitly specified stream and packet bindings, with optional static routing, bounded reliability, fixed-stride fragmentation, selective slice recovery, and pairwise end-to-end encryption.

## Introduction and motivation

DMP grew out of DTrack, an embedded project where devices and clients exchange live telemetry, configuration, commands, and results over different communication channels. DTrack separates logical ports from their transport and protocol: the same application may need a wired device connection, a Bluetooth client, and a network connection. Similar needs in other projects motivated extracting DMP into a reusable device messaging protocol, including deployments with small raw-radio packets and expensive airtime, such as LoRa links.

The early TLV approach kept application messages compact, but evolving payloads and communication requirements called for more flexibility. MessagePack became a practical basis for DTrack's structured messages. As fragmentation, delivery guarantees, and optional encryption became necessary, the design grew beyond payload serialization. In this specification, MessagePack is one possible payload encoding; an application can instead define another encoding or carry opaque binary data without changing the core messaging rules.

The problem DMP solves is keeping one consistent message and delivery model as the connection changes: from a direct wire to a constrained wireless link, or to a path through transparent relays. DMP places framing, correlation, retry, fragmentation, and optional end-to-end security into a portable core with explicitly configured bindings and deployment profiles:

- **Transport and payload independence.** Stream and packet bindings define boundaries, MTU, and buffer ownership; applications define their own services and payload schemas. The core requires neither IP nor a central broker.
- **Predictable delivery outcomes.** Live state updates can discard obsolete unsent samples, while requests and results use bounded reliable exchange. When `dmp_endpoint_submit_req_to` returns `DMP_OK`, the application receives exactly one terminal notice for the returned handle — distinguishing a response, an application error, a protocol rejection with its wire status, a locally unsent request, and an unknown outcome where the peer may have acted. Receipt ACKs only stop request retries. An optional `validate_result` callback checks correlated responses or application errors before acceptance.
- **Recovery matched to transmission cost.** Simple links can retry a whole fragmented message (`retry-all`). Optional `SELECTIVE-32` requests missing fragments on expensive links within fixed memory, timing, and feedback limits. Recovery policy is agreed in the profile, never guessed or downgraded after a timeout.
- **Optional end-to-end security across relays.** `SEC-1` defines pairwise protection with pre-shared keys (`NNpsk0`) or authenticated static-key pairing (`XX`). Transparent relays forward protected frames without holding endpoint traffic keys. `DIRECT-1` and `RADIO-1` instances explicitly select `NONE` or `SEC-1`; `NONE` provides no cryptographic identity guarantee.
- **Caller-owned, bounded memory.** Hot paths perform zero heap allocation. Profiles declare finite frame sizes, queues, retries, lifetimes, and memory envelopes, and fixed-role storage generators size endpoint pools directly from validated manifests.

Existing protocols address overlapping needs — [MQTT 5.0](https://docs.oasis-open.org/mqtt/mqtt/v5.0/os/mqtt-v5.0-os.html) for brokered pub/sub over ordered connections, and [CoAP](https://www.rfc-editor.org/rfc/rfc7252.html) with [OSCORE](https://www.rfc-editor.org/rfc/rfc8613.html) for resource-oriented RESTful exchanges through proxies. DMP targets direct device-to-device and relayed raw-packet/stream messaging without a broker, URI/resource model, or fixed payload serializer. See [design tradeoffs](docs/DMP_v2_Design_Tradeoffs.md) for prior art and rationale.

```mermaid
%%{init: {'flowchart': {'nodeSpacing': 45, 'rankSpacing': 48}}}%%
flowchart TB
    APP["Application Service (SAMPLE-1 or Custom Schema)"]
    CORE["DMP Endpoint & Core (DATA, REQ/RSP, FRAG)"]
    SEC["Protection: SEC-1 (Noise AEAD) or NONE (CRC32C)"]
    MESH["Optional Mesh Overlay (ROUTE + TTL)"]
    BIND["Transport Binding: Packet, Stream R, or Stream L"]
    PHY["Channel: UART, Raw Radio, BLE, or TCP"]

    APP --> CORE --> SEC --> MESH --> BIND --> PHY
```

## Profiles, bindings, and modes at a glance

DMP intentionally omits runtime capability negotiation: two endpoints agree upfront on an exact configuration manifest (`PROFILE_HASH`), and standard module combinations are given short names. A `-1` suffix marks the first generation of a profile family (with revisions written as `DIRECT-1/6`), while `-32` denotes a fixed 32-bit protocol bound.

| Category | Name | Origin and what it means |
|---|---|---|
| **Deployment families** | `DIRECT-1` | **Direct point-to-point link** (UART with `Stream R`, or a specified BLE channel). No DMP `ROUTE` header, up to 16 fragments (`1,024 B`), and whole-message `retry-all` on cheap, fast links. |
| | `RADIO-1` | **Raw-radio packet link** (such as raw LoRa or sub-GHz radio, distinct from LoRaWAN/Thread/BLE Mesh) across zero or more transparent relays. Requires explicit `CONTEXT`, static `TO_NODE` routing (up to 4 hops), return receive windows, up to 32 fragments, and `SELECTIVE-32` recovery. |
| **Fragment recovery** | `retry-all` | Baseline recovery: if any slice is lost, the sender retransmits the entire fragmented message after timeout. Minimal RAM and control state. |
| | `SELECTIVE-32` | **Selective slice repair (`32`-bit mask):** the receiver sends a `FRAG_STATUS` (type 8) control frame carrying one fixed `uint32_t` missing-fragment bitmap (`2..32` slices), and the sender repairs only the missing slices without dynamic sliding-window state. |
| **Security modes** | `SEC-1` | **Security Profile 1:** pairwise end-to-end encryption using Noise rev 34 (`NNpsk0` pre-shared keys or `XX` static X25519 keys), `ChaCha20-Poly1305` AEAD, a 1,024-bit replay window, abort-first bootstrap, and optional S7 freshness tokens. |
| | `NONE` | Explicit crypto-free mode (compilable as `libdmp_none` with zero Noise/libsodium code). Requires Core `CRC32C` on every frame and configured peer contexts; never entered via silent fallback from `SEC-1`. |
| **Transport bindings** | `Packet` | One complete DMP Core frame per lower-layer packet or datagram. |
| | `Stream L` | **Length-delimited stream:** `"DMP"` magic + `ULEB32` frame length + Core frame for ordered, lossless byte streams such as TCP; framing errors terminate the session. |
| | `Stream R` | **Resynchronizing stream:** canonical COBS framing (`0x00` delimiter) around `CORE_FRAME + CRC32C` for UART and noisy serial links; discards corrupted bytes up to the next `0x00` delimiter and continues on subsequent frames. |
| **Application & test** | `SAMPLE-1` | **Reference Sample Service 1:** minimal producer/consumer contract (`DATA` sample updates + reliable `READ`/`STATUS` and monotonic epoch sync) used to verify end-to-end interoperability independently of product-specific schemas. |
| | `TEST-*` | Separate `DMP-test/...` manifests (e.g., `TEST-RADIO-RETRY-ALL`, `TEST-DIRECT-MULTIPEER`) used whenever a benchmark or stress test overrides a fixed rule of `DIRECT-1` or `RADIO-1`, keeping reference family guarantees strict. |

## Current contract and library structure

**Baseline (`DMP_VERSION_STRING = "2.0.0-alpha.1"`, wire major `2`):** manifest format `1.2`, protocol specification revision `12`, `SEC-1` revision `6` (`BOOT_VERSION` `2`), `SELECTIVE-32` revision `2`, and `SAMPLE-1` revision `4`.

- **Exact manifest agreement:** peers agree upfront on exact deployment and manifest bytes (`PROFILE_HASH`); there is no runtime feature negotiation or silent fallback.
- **Unified `DATA` delivery:** `DATA` (type 7; type 5 reserved) carries application payloads in one frame or bounded fixed-stride fragments, with the sender choosing `ACK_REQ` where admitted by the service policy. `SAMPLE-1` owns its latest-state publication and per-peer synchronization.
- **Explicit instance protection:** each endpoint selects `NONE` (mandatory Core `CRC32C` + configured identity contexts) or `SEC-1` (Noise `NNpsk0` or `XX` with `ChaCha20-Poly1305` and abort-first bootstrap).
- **Independent framing bounds:** `DIRECT-1` enforces a 256-byte decoded Core frame ceiling, while `Stream R` wraps each Core frame with its own mandatory COBS + envelope `CRC32C` (`263 B` max encoded).

The public C11 API is documented in [include/dmp/](include/dmp/README.md); implementation layers live in [src/](src/README.md), including the full `libdmp` archive, the crypto-free `libdmp_none` composition, and the separate `SAMPLE-1` application component (`libdmp_sample1` / `libdmp_sample1_none`). Host CTest, 32-bit MCU layout/ABI gates, ESP-IDF 6.1 QEMU suites, and the independent Python peer cover protocol, security lifecycle, profile, and interoperability behavior; see the [footprint report](dev/DMP_Footprint_Report.md) and [normative case ledger](dev/DMP_Normative_Cases.md).

## Memory and code footprint (`v2.0.0-alpha.1`)

Full tables, build flags, and reproduction commands are in [dev/DMP_Footprint_Report.md](dev/DMP_Footprint_Report.md):

- **32-bit MCU core & caller-owned state (`arm-none-eabi-gcc` 13.3.1, Thumb-2 `-Os`):** `dmp_endpoint` is `2,032 B` (`520 B` per peer state, `144 B` per 1,024-bit replay window). Complete 1-peer caller-owned static endpoint layout is `31,660 B` (`direct-nnpsk0`), `37,725 B` (`radio-nnpsk0`), and `23,596 B` (`test-direct-minimal-128`).
- **SEC-1 handshake & admission storage:** default handshake manager (`dmp_hs_size()`, inline 48-entry admission, capture off) is `8,280 B` on Cortex-M4/ESP32-S3 and `8,288 B` on ESP32-C3; shared-admission manager (`DMP_HS_SHARED_ADMISSION_ONLY=ON`) is `6,304 B`, paired with a single `10,288 B` external 256-entry admission registry (`35,504 B` total for 4 peers + shared registry).
- **ESP32-S3 / ESP32-C3 static DRAM (`tests/embedded/espnow_dmp`, ESP-IDF 6.1.0):** universal multi-peer/dual-role qualifier uses `119,360 B` (S3) / `113,040 B` (C3) static DRAM; manifest-generated fixed `retry-2` roles use `68,192 B` / `61,856 B` (controller) and `67,216 B` / `60,888 B` (peer), with `20,056 B` generated endpoint pool backing.
- **Linked Flash (ESP-IDF 6.1.0, `-Os`):** Core + CRC32C is `4.5 KiB` (S3) / `4.8 KiB` (C3); Core + Stream R is `6.6 KiB` / `7.0 KiB`; crypto-free `RADIO-1 NONE` (Packet-only, `SELECTIVE-32`) is `42.6 KiB` / `45.3 KiB`; `DIRECT-1 NONE` (Stream R + `SAMPLE-1`) is `53.2 KiB` / `56.5 KiB`; full `SEC-1` + `SAMPLE-1` + `Noise`/`libsodium` combined is `~125.2 KiB` (S3) / `~132.7 KiB` (C3).

## Read first

| Document | Purpose |
|---|---|
| [Protocol specification](docs/DMP_v2_Device_Messaging_Protocol_Specification.md) | Core wire format, identity, delivery, routing, fragmentation, and API boundaries |
| [SEC-1 security](docs/DMP_v2_Security_Profile.md) | PSK/pairing, AEAD, replay, authorization, freshness, and key lifecycle |
| [SELECTIVE-32](docs/DMP_v2_Selective_Recovery.md) | Missing-fragment feedback and bounded recovery on expensive links |
| [Deployment profiles](docs/DMP_v2_Deployment_Profiles.md) | `DIRECT-1` and `RADIO-1` choices, ceilings, and mandatory site-specific parameters |
| [Reference application](docs/DMP_v2_Reference_Application.md) | `SAMPLE-1` publication, `READ`, `STATUS`, and peer synchronization |
| [Test manifest format](docs/DMP_Test_Manifest_Contract.md) | Format 1.2 configuration bytes, `DATA` policy, authorization, `NONE`/`SEC-1` mode, and offline constraints |
| [Design tradeoffs](docs/DMP_v2_Design_Tradeoffs.md) and [comparative critique](dev/dmp-comparative-critique.md) | Rationale, prior art, architectural limitations, and comparison with `libcsp`, `CoAP`, `MAVLink`, `Cyphal`, and `Zenoh` |
| [Public C11 API](include/dmp/README.md) and [portable sources](src/README.md) | Header map, `libdmp` / `libdmp_none` targets, and zero-allocation boundaries |
| [Memory and code-size report](dev/DMP_Footprint_Report.md) | Host, Cortex-M4, and ESP32-S3/ESP32-C3 RAM and Flash measurements |
| [Plain-language guide (Ukrainian)](dev/DMP_Explained_UA.md) | Accessible overview of DMP concepts, profiles, security, and footprints in Ukrainian |
| [Noise ADR](dev/DMP_Noise_ADR.md) and [provider evaluation](dev/DMP_Noise_Provider_Survey.md) | Abort-first handshake rationale and controlled Noise-C / libsodium backend evaluation |
| [Normative case ledger](dev/DMP_Normative_Cases.md) | 137-case conformance matrix mapping specification requirements to C and Python tests |

`docs/` is the normative protocol specification; `dev/` holds engineering reports, architecture notes, traceability ledgers, and vector scripts.

## Build, validation, and tooling

Build and run the default host test suite with CMake 3.20+, a C11 compiler, Python 3.10+, and Node.js (C++ header checks run automatically when a C++ compiler is present):

```text
cmake -S . -B build/host -DDMP_BUILD_TESTS=ON
cmake --build build/host --parallel
ctest --test-dir build/host --output-on-failure
```

Use `-DDMP_BUILD_TESTS=OFF` for the standalone C11 archive without test tools, or `-DDMP_FUZZ=ON` with Clang's GNU-style driver for the bounded ASan/UBSan and libFuzzer checks described in [tests/fuzz/README.md](tests/fuzz/README.md). Host and ESP-IDF DMP libraries omit private handshake plaintext capture by default; with the [pinned backend prepared](tests/provider/README.md#reproduce-on-a-host), configure with `-DDMP_SODIUM_SOURCE_DIR=<absolute-path>` to include the real `SEC-1` handshake, C/Python interoperability, benchmark, and lifecycle RAM tests.

Verify public cryptographic and selective-recovery fixtures from the repository root with Node.js:

```text
node dev/dmp_verify_security_vectors.cjs
node dev/dmp_verify_recovery_vectors.cjs
```

To regenerate [public SEC-1 fixtures](docs/DMP_v2_Security_Test_Vectors.json) from the upstream Cacophony vector file (expected SHA-256 `3bde7c09a6f349ee11c825c50fcc02649f8f02a47c857a459206b357f9386cae`):

```text
python dev/dmp_generate_security_vectors.py --upstream <verified-cacophony.txt>
node dev/dmp_verify_security_vectors.cjs
```

Validate offline manifests, run the independent Python peer (`tests/peer/`), redacted frame decoder, and equivalent-workload benchmark tests (`Python 3.10+`):

```text
python tools/validate_profile.py profiles/deployments/direct-nnpsk0.json
python tools/validate_profile.py profiles/deployments/radio-xx.json
python -m unittest discover -s tests/profiles -p "test_*.py" -v
python -m unittest discover -s tests/benchmark -p "test_*.py" -v

cd tests/peer
python -m unittest discover -s tests -p "test_*.py" -v
```

The [schema](profiles/schema/manifest-v1.schema.json), [deployment catalog](profiles/deployments/README.md), and [137-case normative ledger](dev/DMP_Normative_Cases.md) verify all pinned format 1.2 manifests and test symbol bindings. Software Alpha (`v2.0.0-alpha.1`) is complete across host, Cortex-M4 freestanding compile/ABI, and ESP32-S3/ESP32-C3 QEMU targets; full physical 4-peer RF, C3 UART0 reset soak, RNG certification, and energy measurements remain open before a stable `2.0.0` release.

## License

See [LICENSE](LICENSE). The existing repository license is preserved; external dependencies and upstream fixtures retain their own provenance and require review before distribution.
