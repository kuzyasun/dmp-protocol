# Noise Provider and Cryptographic Backend Evaluation

**Scope:** Technical comparison of Noise Protocol Framework (revision 34) engines and software cryptographic backends for DMP `SEC-1` (document revision 12, `SEC-1` revision 6, `BOOT_VERSION=2`). See the accompanying [Noise ADR](DMP_Noise_ADR.md) and [DMP_Footprint_Report.md](DMP_Footprint_Report.md).

## 1. Screened Noise engine candidates

| Candidate & inspected commit | License & status | Fit for DMP `SEC-1` |
|---|---|---|
| `esphome-libs/noise-c` (`44722c19f7795dd409b46728712067fac87ffc53`) | MIT; active C fork with modern `NNpsk0`/`XX` and generic CMake | **Selected base for controlled fork:** clean C11 footprint; required targeted patches for explicit unordered receive `PN`, strict all-zero X25519 rejection, fallible RNG port, and caller-owned bounded arenas |
| `rweather/noise-c` (`cfe25410979a87391bb9ac8d4d4bef64e9f268c6`) | MIT; original C reference | Obsolete `NoisePSK` two-output HKDF mixing does not match modern Noise rev 34 `NNpsk0`; larger delta than the modernized fork |
| `blckngm/noise-rust` (`ffb4de5b752c88256ea31c118c0c4af5269093fc`) | Unlicense (`noise-protocol` 0.2.1 / `noise-rust-crypto` 0.6.2) | Clean `HandshakeState` cloning and `extract()` transport traits, but requires Rust cross-toolchains/C FFI plus custom MCU RNG and queued-PSK zeroization |
| `mcginty/snow` (`8ac60f51cfe3e010c84f0a454cc575ad9204fa12`) | Apache-2.0 OR MIT (`0.10.0`) | Stateless explicit-nonce transport API, `no_std` still requires `alloc`; well suited for host comparison rather than freestanding C builds |
| `Inria-Prosecco/noise-star` (`ca2a3643821cb1433caf1d104f4020534b0d52c6`) | Apache-2.0; formally verified generated C | High-level session/peer ownership does not directly map to DMP's per-packet `PN`/AAD and CID model without invasive wrapper changes |
| `jedisct1/libhydrogen` | ISC | Incompatible key-exchange primitives (Gimli rather than X25519 / ChaChaPoly / SHA-256) |

## 2. Key `SEC-1` integration requirements on `noise-c`

1. **Modern `NNpsk0` transcript mixing:** `esphome-libs/noise-c` expands `psk0` with three-output HKDF in [`noise_symmetricstate_mix_key_and_hash`](https://github.com/esphome-libs/noise-c/blob/44722c19f7795dd409b46728712067fac87ffc53/src/protocol/symmetricstate.c#L340) ([pattern table](https://github.com/esphome-libs/noise-c/blob/44722c19f7795dd409b46728712067fac87ffc53/src/protocol/patterns.c#L624)), matching Noise rev 34 and Cacophony vectors, whereas original `rweather/noise-c` used legacy two-output mixing ([legacy handshake](https://github.com/rweather/noise-c/blob/cfe25410979a87391bb9ac8d4d4bef64e9f268c6/src/protocol/handshakestate.c#L832)). Full 32-byte handshake hashes and role-correct `Split` are mandatory.
2. **Explicit unordered receive `PN`:** Stock [`noise_cipherstate_decrypt_with_ad`](https://github.com/esphome-libs/noise-c/blob/44722c19f7795dd409b46728712067fac87ffc53/src/protocol/cipherstate.c#L377) increments an internal nonce, and `set_nonce` rejects lower values (blocking valid `PN=2` then `PN=1` reordering) while leaving failed high `PN`s installed. The controlled fork adds an explicit-nonce receive path that never mutates an implicit counter while keeping transmit `PN` strictly monotonic and DMP's 1,024-bit replay window authoritative.
3. **Strict low-order X25519 rejection:** Noise rev 34 ([§12.1](https://noiseprotocol.org/noise_rev34.html#the-25519-dh-functions)) permits all-zero X25519 outputs, while `SEC-1` mandates rejecting all-zero shared secrets before `MixKey` for both ephemeral and static DH. Stock reference [`dh-curve25519.c`](https://github.com/esphome-libs/noise-c/blob/44722c19f7795dd409b46728712067fac87ffc53/src/backend/ref/dh-curve25519.c#L123) and `nulls_allowed` masking in [`dhstate.c`](https://github.com/esphome-libs/noise-c/blob/44722c19f7795dd409b46728712067fac87ffc53/src/protocol/dhstate.c#L736) required explicit enforcement and dedicated low-order public-key tests.
4. **Abort-first scratch, bounded arenas, and fallible RNG:** `noise_handshakestate_read_message` ([source](https://github.com/esphome-libs/noise-c/blob/44722c19f7795dd409b46728712067fac87ffc53/src/protocol/handshakestate.c#L1806)) mutates candidate state and wipes input on error, aligning naturally with `SEC-1` abort-first over caller-supplied scratch. Constructor and `Split` allocations ([`util.c`](https://github.com/esphome-libs/noise-c/blob/44722c19f7795dd409b46728712067fac87ffc53/src/protocol/util.c#L136), [`symmetricstate.c`](https://github.com/esphome-libs/noise-c/blob/44722c19f7795dd409b46728712067fac87ffc53/src/protocol/symmetricstate.c#L569)) are routed into caller-owned bounded arenas with zero-before-free checks, and `void` OS RNG calls are replaced by a checked fallible entropy port. Generic CMake source tables are used instead of stock single-pattern IDF defaults so both `NNpsk0` and `XX` remain enabled.

## 3. Primitive backend and license provenance

Engine selection is decoupled from cryptographic primitive selection:

| Component / backend | Provenance & license | Technical notes |
|---|---|---|
| ESPHome `libsodium` port (`40c22448d6e8f42be56c45f739b52a5c8d21c8ca`, pkg `1.10021.11`, nested `libsodium` `d24faf56214469b354b01c8ba36257e04737101e`) | MIT port wrapper + upstream ISC `libsodium` ([port](https://github.com/esphome-libs/libsodium/tree/40c22448d6e8f42be56c45f739b52a5c8d21c8ca)) | **Selected software backend:** constant-time `ref10` X25519 (with low-order checks), IETF ChaCha20-Poly1305, and SHA-256 without requiring hardware AES; paired with DMP's two-file checked `sodium_init` canary patch (`tests/provider/backend/`) |
| Upstream `jedisct1/libsodium` (`c960b3b0c6e430ff2dfdb776bf1c990e62f3f18b`) | ISC ([LICENSE](https://github.com/jedisct1/libsodium/blob/c960b3b0c6e430ff2dfdb776bf1c990e62f3f18b/LICENSE)) | Reference upstream baseline; note that `libsodium` AES-256-GCM requires hardware AES-NI / ARMv8 Crypto, so `SEC-1` cipher 2 (`AESGCM`) remains disabled on generic MCUs |
| Bundled `noise-c` reference crypto (`STROBE` / `Donna` X25519, Southern Storm ChaCha/SHA-256, `Poly1305` Donna) | Mixed notices across `src/crypto/` (MIT, 3-clause BSD in 32-bit Donna, public domain in c64/Poly1305) | Retained only for upstream unit comparison, not selected for `SEC-1` builds; mixed per-file notices require individual attribution if distributed |
| `LoupVaillant/Monocypher` (`1830c06d5910fba451cec329c8f30f348fc607db`) | BSD-2-Clause OR CC0-1.0 ([manual](https://monocypher.org/manual/)) | Compact C primitives, but provides BLAKE2b / optional SHA-512 rather than SHA-256 required by `SEC-1` |

## 4. Verification boundary

Public DMP headers remain independent of `noise-c` and `libsodium` types. Correctness and memory safety are verified across upstream Noise unit/vector suites, Cacophony cross-checks, explicit unordered-`PN` and low-order-DH probes, fallible RNG/startup/arena OOM sweeps, secret-erasure checks, and cross-implementation C/Python interoperability (`tests/provider/`, `tests/security/`, and `tests/peer/`). Target RNG entropy certification on physical hardware remains separate from software backend tests.
