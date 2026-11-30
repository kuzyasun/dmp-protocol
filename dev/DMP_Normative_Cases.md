# DMP Normative Conformance Case Ledger

Traceability index mapping the **137** normative conformance requirements across the DMP v2 Alpha (`v2.0.0-alpha.1`: main specification revision 12, `SEC-1` revision 6, `SELECTIVE-32` revision 2, `SAMPLE-1` revision 4, manifest format `1.2`) to executable C, Python peer, interoperability, and profile-validator tests in [DMP_Normative_Cases.json](DMP_Normative_Cases.json).

## Suite and verification status

- **Host CTest suite:** `251/251` passing (including all `33` `memory.*` lifecycle high-water and freestanding 32-bit Cortex-M4 EABI layout checks), plus ASan/UBSan and Clang `libFuzzer` framing targets.
- **Independent Python peer (`tests/peer/`):** `467/467` passing (zero skips), including `NONE` and `SEC-1` modes, `SELECTIVE-32` recovery, transparent relays, and C/Python direct, routed, and mixed-binding interoperability.
- **Offline manifests & vectors:** `20/20` deployment manifests validated against `profiles/deployments/digests.json`; `64` `SEC-1` packet vectors (`44` mutations) and `26` `SELECTIVE-32` vectors (`8` mutations) verified via Node `crypto`.
- **Per-row ledger disposition:** [DMP_Normative_Cases.json](DMP_Normative_Cases.json) conservatively retains `partial` status on hardware-dependent durability/RF rows (such as `s-a1-epoch`, `s-a1-epoch-transition`, `s-a2-designated-read`, `s-a4-restart`, and `s-a4-persistence` for physical target NVS fault injection and power-loss qualification) until full hardware qualification closes (`0` `not-run` rows). Automated profile tests verify that every test symbol referenced in `DMP_Normative_Cases.json` resolves to an existing C or Python test function.

## Evidence layers in `DMP_Normative_Cases.json`

Each requirement row records executable symbol bindings and scope boundaries across four independent axes:

| Evidence field | Rows with bindings | Symbol bindings | Scope |
|---|---:|---|
| `primary_checks` | 125 of 137 | 390 links across 153 unique C test functions (`tests/`) |
| `peer_checks` | 83 of 137 | 130 links across 114 unique Python peer tests (`tests/peer/tests/`) |
| `interop_checks` | 53 of 137 | 77 links across 46 bidirectional C/Python endpoint scenarios (`46` passed, `7` partial, `84` local-only / not applicable) |
| `profile_checks` | 4 of 137 | 4 links to `tools/validate_profile.py` (paired with runtime `dmp_config_admit` checks for excluded features) |

`not-applicable` on the interoperability axis marks single-endpoint unit invariants (such as local buffer borrow/cancel lifetimes or offline rejection cases) rather than missing endpoint interoperability. Plaintext wire vectors exercise structural codec rules and never authorize plaintext traffic on `SEC-1` associations.

## Requirement breakdown by specification area

| Specification area | Case rows |
|---|---:|
| Core wire and `SEC-1` byte vectors (main §22.1–§22.7, §22.9–§22.11) | 26 |
| Core protocol required behavior cases (main §22.8) | 31 |
| `Stream R` candidate timeout and startup resynchronization | 2 |
| `SEC-1` security fault and lifecycle cases (annex §S10, 18 numbered groups) | 24 |
| `SELECTIVE-32` loss matrix (annex §R6) | 10 |
| `SELECTIVE-32` state-machine and relay obligations (annex §R7) | 16 |
| `SAMPLE-1` encoding, synchronization, and epoch persistence (annex §A1–§A4) | 24 |
| Manifest schema/admission rejections for unsupported features (`AESGCM`, groups, dynamic routing) | 4 |
| **Total normative rows** | **137** |
