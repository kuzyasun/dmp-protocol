# P23 ESP-IDF size and interoperability fixture

Each image runs one C responder (node 20) with the checked Noise/libsodium
provider. The independent P23 Python peer runs node 10 and the two transparent
relays for RADIO-1. The emulator serial channel carries length-delimited P23
test records. Inside the records, DIRECT-1 uses Stream R and RADIO-1 uses raw
Packet frames. Simulated time, public fixture credentials, UART and response
buffers belong to the test harness.

The build validates the raw manifest against `digests.json`. It generates the
C endpoint configuration, grants, supported handshake budgets and arena sizes
from that manifest. The responder admits its selected digest and Noise mode.
DIRECT-1 runs the existing P23 1,024-byte request/result exchange. RADIO-1
runs routed XX, freshness grants and rejections, and selective repair after a
dropped fragment. The runner also checks profile and Noise mode mismatch.

## Build and run

Initialize the pinned `third_party/noise-c` submodule. Activate ESP-IDF 6.1
with its Espressif QEMU Xtensa and RISC-V tools. Run from the repository root.

```text
eim run "idf.py -C tests/embedded/p23 -B build/p23-s3-direct -DIDF_TARGET=esp32s3 -DDMP_P23_PROFILE=direct-nnpsk0 -DPROJECT_VER=v2.0.0-alpha.1 build" v6.1
eim run "python -B tests/embedded/p23/run_qemu.py build/p23-s3-direct esp32s3 direct-nnpsk0" v6.1
```

Use a separate build directory for each `esp32s3` or `esp32c3` and
`direct-nnpsk0` or `radio-xx` combination. Production builds omit private handshake
plaintext capture by default. For a RADIO-1 Packet-only comparison, set
`-DDMP_ENABLE_ENDPOINT_STREAM_R=OFF` in a separate build. Pass the same
configuration arguments to `size`, `size-components` and `size-files`.
Keep the application `.bin`, ELF, map, `sdkconfig`, dependency lock and run
log for each image. Use `--emulator` to specify the Espressif QEMU executable
if the activated SDK leaves it off `PATH`.

The QEMU runner checks that the merged Flash image contains the measured app
binary byte for byte. It uses loopback for the serial connection and disables
guest networking. These sizes describe the linked responder and test harness.
Physical transport and on-device latency, heap and stack peaks require
hardware measurements.

## Pinned manifest inputs and current responder sizing

The P23 responder uses ESP-IDF 6.1.0, GCC 15.2.0, Espressif QEMU 9.2.2, and size
optimization (`-Os`), linking Noise `c40f2dca78eee064e521233a5d884853d471028a`
and checked ESPHome libsodium `1.10021.11`. Generated responder profiles are
bound to the exact original-byte manifest digests in `profiles/deployments/digests.json`:

| Profile | SHA-256 |
| --- | --- |
| `direct-nnpsk0.json` | `c5550b29e2974bba75270e053548ae80833e664d9e4e4cb19e0eba9333065a8d` |
| `radio-xx.json` | `998d61093d718a2cb813357717b4cc64e960d68f15aaaa975dd57c4f4cc3a584` |

Each P23 guest initializes its responder through `dmp_hs_init()` with
responder-owned inline admission (48 entries) and plaintext capture disabled by
default. On ESP-IDF 6.1.0 / GCC 15.2.0, the responder reports:

| Metric | ESP32-S3 | ESP32-C3 |
| --- | ---: | ---: |
| `dmp_hs_size()` (inline 48-entry admission, capture off) | 8,280 B | 8,288 B |
| `dmp_endpoint_handshake_admission_size()` (external 256-entry registry) | 10,288 B | 10,288 B |
| `Noise + libsodium` linked Flash contribution | 38,766 B | 41,700 B |
| Endpoint Stream R removal delta (`-DDMP_ENABLE_ENDPOINT_STREAM_R=OFF` on Tier 5 `.bin`) | −2,032 B | −1,984 B |
| QEMU interoperability checks (`direct-nnpsk0` + `radio-xx`) | 5/5 passed | 5/5 passed |

Both Packet-only ELFs omit Stream and COBS symbols. For full current library,
caller-owned layout, and ESP-NOW universal/fixed-role RAM and Flash measurements,
see [DMP_Footprint_Report.md](../../../dev/DMP_Footprint_Report.md).
