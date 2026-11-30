# Embedded targets and qualification apps

Every target under `tests/embedded/` compiles the same portable `src/` library
and `SAMPLE-1` application sources used by the root CMake build, wrapped via the
shared IDF component in `components/dmp/`.

## Target inventory

| Target / directory | Purpose | Scope |
|---|---|---|
| Cortex-M4 archive (`tests/provider/targets/cortex-m4.cmake`) | Builds freestanding `libdmp` + `libdmp_none` (`-DDMP_BUILD_TESTS=OFF`, Thumb-2 EABI5, `arm-none-eabi-gcc`) | Static archive sections, 32-bit struct/ABI layout checks, and zero-allocator object symbol verification |
| `esp32s3/` and `esp32c3/` | Isolated ESP-IDF 6.1 compile/link probes linking `libdmp` and `SAMPLE-1` | Linker maps, IDF size reports, and hot-path allocator symbol checks (compile/link only) |
| `size/` | Incremental feature-slice firmware (`core`, `stream_r`, `none_radio1`, `none_direct1`, `sec1_full`, `sec1_full_sample1`) | Attributable Flash and static RAM deltas on ESP32-S3 and ESP32-C3 |
| [`p23/`](p23/README.md) | QEMU `SEC-1` C responder firmware (`esp32s3` and `esp32c3`, `Stream R` & `Packet`) | Cross-architecture interoperability over virtual UART against the independent Python peer (`run_qemu.py`) |
| [`espnow_pair/`](espnow_pair/README.md) | Hardware ESP-NOW RF smoke, four-node topology, and coredump test app | Radio link bring-up, packet framing, and NVS coredump collection |
| [`espnow_dmp/`](espnow_dmp/README.md) | Full hardware ESP-NOW `SEC-1` + `SAMPLE-1` qualification firmware | End-to-end encrypted handshake, `SAMPLE-1` epoch persistence across resets, fragmented 1,024 B transfers, and generated fixed-profile (`retry-2`) static RAM layouts |

## Toolchain and measurements

ESP-IDF projects target **ESP-IDF 6.1** via EIM, for example:

```text
eim run "idf.py -C tests/embedded/esp32s3 -B build/esp32s3 -DIDF_TARGET=esp32s3 build" v6.1
```

Host `core.allocator_paths` and archive symbol checks verify that core parse/encode
and Stream L/R paths invoke zero C heap allocators. Measured Cortex-M4, ESP32-S3,
and ESP32-C3 RAM and Flash footprints across all targets are recorded in
[dev/DMP_Footprint_Report.md](../../dev/DMP_Footprint_Report.md).
