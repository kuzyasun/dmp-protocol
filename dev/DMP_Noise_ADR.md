# Architecture Decision Record: Abort-First SEC-1 and Controlled Noise Core

**Status:** Adopted for DMP v2 Alpha (`v2.0.0-alpha.1`)\
**Protocol baseline:** DMP document revision 12, SEC-1 profile revision 6, `BOOT_VERSION=2`

## Decision summary

| Area | Decision | Consequence |
|---|---|---|
| Handshake failure handling | Abort-first for any admitted expected Noise flight whose processing or mandatory post-read pin/payload check fails | Eliminates mandatory handshake-state cloning and duplicate RAM buffers; structural drops and conflicting processed-flight duplicates still preserve the pending attempt |
| Provider boundary | Portable C adapter boundary separating DMP framing, SEC-1 lifecycle/ACLs, Noise state machine, primitive backend, and platform ports | Public DMP headers (`include/dmp/`) expose zero Noise, libsodium, or SDK types; hot paths perform zero heap allocation |
| Noise engine | Controlled `noise-c` fork (`third_party/noise-c`) with a minimal, patch-ledgered delta over standard Noise rev 34 | Preserves standard `NNpsk0`/`XX` protocol transitions and upstream test ancestry while adding explicit receive-PN decrypt, strict low-order DH rejection, fallible entropy, and bounded arena hooks |
| Cryptographic backend | Separately pinned and hash-verified software `libsodium` backend (`esphome/libsodium 1.10021.11`) with checked startup canary | Works without vendor hardware crypto engines and propagates cold-boot entropy failures instead of aborting the process |

## Rationale and boundaries

Under [SEC-1 §S3.1](../docs/DMP_v2_Security_Profile.md#s31-noise-flights), packet loss, outer framing discards, unknown continuations, invalid public structure, and conflicting duplicates of an already processed flight remain cheap pre-Noise drops that preserve the pending attempt. Ordinary loss uses cached flight bytes without re-running `WriteMessage`.

When an admitted expected flight fails Noise `ReadMessage` (including low-order X25519 or AEAD failure) or fails mandatory post-read checks (static-key pin, decrypted payload format, or nonzero remote CID), the endpoint destroys only that disposable attempt and wipes candidate secrets. No error frame or immediate automatic retry is emitted; a bounded establishment scheduler governs any subsequent attempt, and global/ingress work budgets never reset per attempt. Active traffic associations and committed long-term credentials are unaffected. Protected `FINISH`/`READY` and transport AEAD tag failures follow their separate [§S4](../docs/DMP_v2_Security_Profile.md#s4-traffic-keys-identity-and-confirmation), [§S5](../docs/DMP_v2_Security_Profile.md#s5-protected-packet-encoding), and [§S8](../docs/DMP_v2_Security_Profile.md#s8-limits-reboot-rotation-and-revocation) rules.

Preserve-state (tentative clone/rollback across `ReadMessage` and post-read pin checks) remains a deferred future extension rather than a second enabled policy. Adding it later would require its own demonstrated deployment need, bounded clone storage/erasure accounting, and non-rollbackable CPU/time budgets.

## Engine and alternative trade-offs

- **Controlled C fork (selected):** Keeps a small, auditable delta (`DMP_PATCHES.md`) over standard Noise rev 34 with upstream license attribution, deterministic Cacophony/DMP byte vectors, and adversarial fault tests; see [DMP_Noise_Provider_Survey.md](DMP_Noise_Provider_Survey.md).
- **Unmodified upstream C library:** Rejected because stock `noise-c` lacks stateless/unordered transport receive nonces (`PN=2` followed by `PN=1`) and masks certain zero-output DH paths.
- **Rust-to-C translation:** Rejected as primary route because manual translation forfeits Rust's memory-safety guarantees while creating a much larger newly owned security-critical C surface.
- **Rust engine behind a C FFI (`noise-rust` / `snow`):** Viable comparison or host peer route where target toolchains and FFI/allocator constraints allow, without changing the portable C core contract.

Measured RAM, Flash, and arena footprints for the integrated `SEC-1` adapter are documented in [DMP_Footprint_Report.md](DMP_Footprint_Report.md).
