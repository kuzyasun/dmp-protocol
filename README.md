# DMP — Device Messaging Protocol

**Status:** Alpha (`v2.0.0-alpha.1`)

DMP is a compact, transport-independent device messaging protocol. It carries opaque payloads over explicitly specified stream and packet bindings, with optional static routing, bounded reliability, fixed-stride fragmentation, selective slice recovery, and pairwise end-to-end encryption.

**Current contract:** manifest format 1.2, document revision 12, SEC-1 profile revision 6, `BOOT_VERSION` 2, SELECTIVE-32 revision 2, and SAMPLE-1 revision 4. Wire major version is 2 (`DMP_VERSION_STRING = "2.0.0-alpha.1"`). Peers agree on the exact deployment and manifest bytes. `DATA` carries application payloads in one frame or bounded fragments, with the sender choosing `ACK_REQ` for the complete message where admitted by the profile. Type 5 is reserved. SAMPLE-1 owns its latest-state publication and per-peer progress. Endpoint instances select `NONE` or `SEC-1`: `NONE` requires Core CRC32C for corruption detection and configured identity contexts; `SEC-1` binds Noise `NNpsk0` or `XX` with ChaCha20-Poly1305 and abort-first bootstrap. `DIRECT-1` retains a 256-byte decoded Core frame ceiling and Stream R its independent envelope CRC.

The public C11 API is under [include/dmp/](include/dmp/); implementation layers live in [src/](src/README.md), including both the full `libdmp` archive, the crypto-free `libdmp_none` composition, and the separate [SAMPLE-1 application component](src/application/). Host CTest, 32-bit MCU layout/ABI gates, ESP-IDF 6.1 QEMU suites, and the independent Python peer cover protocol, security lifecycle, profile, and interoperability behavior; see [work packages](dev/DMP_Work_Packages.md) and the [footprint report](dev/DMP_Footprint_Report.md).

```text
cmake -S . -B build/host -DDMP_BUILD_TESTS=ON
cmake --build build/host --parallel
ctest --test-dir build/host --output-on-failure
```

Tests require Python 3.10+ and Node; C++ header checks run when a C++ compiler is available. Use `-DDMP_BUILD_TESTS=OFF` for the standalone C11 archive without test tools, or `-DDMP_FUZZ=ON` with Clang's GNU-style driver for the bounded ASan/UBSan and libFuzzer checks described in [tests/fuzz/README.md](tests/fuzz/README.md).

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

## Memory and code footprint (`v2.0.0-alpha.1`)

Full tables, build flags, and reproduction commands are in [dev/DMP_Footprint_Report.md](dev/DMP_Footprint_Report.md):

- **32-bit MCU core & caller-owned state (`arm-none-eabi-gcc` 13.3.1, Thumb-2 `-Os`):** `dmp_endpoint` is `2,032 B` (`520 B` per peer state, `144 B` per 1,024-bit replay window). Complete 1-peer caller-owned static endpoint layout is `31,660 B` (`direct-nnpsk0`), `37,725 B` (`radio-nnpsk0`), and `23,596 B` (`test-direct-minimal-128`).
- **SEC-1 handshake & admission storage:** default handshake manager (`dmp_hs_size()`, inline 48-entry admission, capture off) is `8,280 B` on Cortex-M4/ESP32-S3 and `8,288 B` on ESP32-C3; shared-admission manager (`DMP_HS_SHARED_ADMISSION_ONLY=ON`) is `6,304 B`, paired with a single `10,288 B` external 256-entry admission registry (`35,504 B` total for 4 peers + shared registry, down 39.7% from pre-optimization Stage 0).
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
| [Design tradeoffs](docs/DMP_v2_Design_Tradeoffs.md) | Rationale, prior art, and measurement boundaries |
| [Memory and code-size report](dev/DMP_Footprint_Report.md) | Host, Cortex-M4, and ESP32-S3/ESP32-C3 RAM and Flash measurements |
| [Implementation plan](dev/DMP_Implementation_Plan.md) and [work packages](dev/DMP_Work_Packages.md) | Architecture boundaries, milestone status, and open hardware qualification gates |
| [Noise ADR](dev/DMP_Noise_ADR.md) and [provider survey](dev/DMP_Noise_Provider_Survey.md) | Abort-first handshake rationale and controlled Noise-C / libsodium backend evaluation |
| [Agent workflow](AGENTS.md) | Coordinator, worker, build, and review rules |

`docs/` is the normative source where a document says so; `dev/` holds engineering status, footprint reports, traceability ledgers, and vector scripts.

## Security fixtures, profile validation, and tooling

Host and ESP-IDF DMP libraries omit private handshake plaintext capture by default. With the [pinned backend prepared](tests/provider/README.md#reproduce-on-a-host), configure with `-DDMP_SODIUM_SOURCE_DIR=<absolute-path>` to include the real SEC-1 handshake, P23 interoperability, benchmark, and lifecycle RAM tests.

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

Validate offline manifests, run the independent Python peer (`tests/peer/`), redacted frame decoder, and equivalent-workload benchmark CLI (`Python 3.10+`):

```text
python tools/validate_profile.py profiles/deployments/direct-nnpsk0.json
python tools/validate_profile.py profiles/deployments/radio-xx.json
python -m unittest discover -s tests/profiles -p "test_*.py" -v
python -m unittest discover -s tests/benchmark -p "test_*.py" -v
PYTHONPATH=tests/peer:tests/peer/tests python -m unittest discover -s tests/peer/tests -p "test_*.py" -v
```

The [schema](profiles/schema/manifest-v1.schema.json), [deployment catalog](profiles/deployments/README.md), and [137-case normative ledger](dev/DMP_Normative_Cases.md) verify all pinned format 1.2 manifests and test symbol bindings. Software Alpha (`v2.0.0-alpha.1`) is complete across host, Cortex-M4 freestanding compile/ABI, and ESP32-S3/ESP32-C3 QEMU targets; full physical 4-peer RF, C3 UART0 reset soak, RNG certification, and energy measurements remain open before a stable `2.0.0` release.

## License

See [LICENSE](LICENSE). The existing repository license is preserved; external dependencies and upstream fixtures retain their own provenance and require review before distribution.
