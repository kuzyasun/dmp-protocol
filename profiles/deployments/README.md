# Frozen host development deployments

Every manifest in this directory uses the single format 1.2 described in
[the test manifest contract](../../docs/DMP_Test_Manifest_Contract.md). Profile
identities select their constraints; every profile uses the same format and
parser. These are complete configuration inputs for host implementations and
their independent peer, not physical bindings. Changes require review and an
explicit update of `digests.json`. Hash original bytes, without parsing or
reserializing them.
Deployment instance owner is `DMP-test`, name is the manifest basename without
`.json`, and instance revision is 1. This instance name is distinct from the
reference-family identity inside the file. `digests.json` pins the exact
configuration for each name; SEC-1 binds those configuration bytes, not a filename.

| Manifest file(s) | Identity | Path | Recovery & notes |
|---|---|---|---|
| `direct-nnpsk0.json`, `direct-xx.json` | `DMP-reference/DIRECT-1/6` | `SIM-STREAM-R/1`, nodes `10/20` | `retry-all`, `SEC-1` (`NNpsk0` / `XX`) |
| `direct-none.json` | `DMP-reference/DIRECT-1/6` | `SIM-STREAM-R/1`, nodes `10/20` | `retry-all`, `NONE` with Core `CRC32C` |
| `test-direct-none-five-peers.json` | `DMP-reference/DIRECT-1/6` | `SIM-STREAM-R/1`, node `10` + 5 peers (`20..60`) | `retry-all`, `NONE` 5-peer shared capacity |
| `direct-nnpsk0-async.json` | `DMP-test/TEST-DIRECT-ASYNC/1` | `SIM-STREAM-R/1`, nodes `10/20` | `retry-all`, asynchronous TX completion (`synchronous_completion=false`) |
| `test-direct-minimal-128.json`, `test-direct-minimal-256.json` | `DMP-test/TEST-DIRECT-MINIMAL-128/1`, `-256/1` | `SIM-STREAM-R/1`, nodes `10/20` | `retry-all`, `128 B` (2 slices) and `256 B` (4 slices) minimal-RAM `SEC-1` sizing |
| `test-direct-data-both-none.json` | `DMP-test/TEST-DIRECT-DATA-BOTH-NONE/1` | `SIM-STREAM-R/1`, nodes `10/20` | both `DATA` modes and geometries on service 2, `NONE` (`CRC32C`) |
| `test-direct-data-both-nnpsk0.json` | `DMP-test/TEST-DIRECT-DATA-BOTH-NNPSK0/1` | `SIM-STREAM-R/1`, nodes `10/20` | both `DATA` modes and geometries on service 2, `SEC-1` `NNpsk0` |
| `test-direct-sample-retry-2-nnpsk0.json` | `DMP-test/TEST-DIRECT-SAMPLE-RETRY-2/1` | `SIM-STREAM-R/1`, nodes `10/20` | `retry-all`; two `SAMPLE-1` `READ` attempts |
| `test-direct-multi-peer-nnpsk0.json` | `DMP-test/TEST-DIRECT-MULTIPEER/1` | `SIM-STREAM-R/1`, one endpoint + four peers | shared `SEC-1` admission; `four_serial` / `four_parallel` sizing rows |
| `radio-nnpsk0.json`, `radio-xx.json` | `DMP-reference/RADIO-1/6` | `SIM-PACKET/1`, `10 -> 30 -> 40 -> 20` | `selective-32`, `SEC-1` (`NNpsk0` / `XX`) |
| `radio-none.json` | `DMP-reference/RADIO-1/6` | `SIM-PACKET/1`, `10 -> 30 -> 40 -> 20` | `selective-32`, `NONE` with Core `CRC32C` |
| `radio-nnpsk0-n2.json` | `DMP-test/TEST-RADIO-N2/1` | `SIM-PACKET/1`, direct 2-node (`10/20`, 0 relays) | `selective-32`, `SEC-1` `NNpsk0` |
| `test-radio-retry-all-nnpsk0.json`, `test-radio-retry-all-xx.json` | `DMP-test/TEST-RADIO-RETRY-ALL/1` | `SIM-PACKET/1`, `10 -> 30 -> 40 -> 20` | `retry-all` benchmark control (`NNpsk0` / `XX`) |

Each security mode has separate exact manifest bytes and PROFILE_HASH. Cipher 1
is ChaChaPoly. Credentials are separately provisioned; these files contain no
PSK, private key or implicit trust decision. NNpsk0 uses a pairwise PSK; XX needs
authenticated OOB verification. One pending, one active and one draining
association are admitted per pair, with one crypto slot. The endpoint resource
template scales pair-scoped association, provider, bootstrap, assembly and
expiry-tombstone pools by the configured peer count. Capacity exhaustion
refuses new work; it never evicts live work or protected history.

The separate multi-peer fixture fixes one endpoint-wide admission
owner, four unique peer identities, one pending/active/draining association per
peer, four shared lifecycle slots of each kind, four sender slots, two services,
and four application operations. Its two sensitivity rows use one and two shared
crypto slots respectively. The profile declares a 4096-byte message ceiling,
128-byte chunks, 32 fragments, a 256-byte decoded Core MTU, a 263-byte maximum
encoded Stream R frame, and a 1000/250 ms return schedule. Its separate 256 KiB
`host-multipeer-sizing-only.v1` region is a host design reservation; it does not
change the existing MCU experiment envelopes or qualify target hardware.

SAMPLE-1/4 on default service 1 publishes one-frame best-effort DATA with a
16-byte payload. The producer has DATA and result permissions. The consumer has
READ and STATUS permissions. Service 2 is the opaque, idempotent test workload,
with separate REQ, DATA, and result permissions. The reference inputs permit
only acknowledged DATA on service 2. SEC-1 radio inputs enable its S7 freshness
requirement with a 12-second lease.

The two positive DATA deployments allow service 2 to send up to 1024 bytes in
either mode with a 64-byte fragment chunk. One-frame DATA can carry 226 bytes
in NONE or 219 bytes in SEC-1 NNpsk0 with the worst admitted headers. Both reserve
1088 ms and two adapter attempts per slice for local work, plus a 90 ms adapter
settlement interval. The 1113 ms completion horizon at a minimum 128 ms
fragmented transfer span reserves nine valid completions and one in-progress
identity within the 16-entry fence pool. The endpoint RAM ledger charges
3840 bytes for the ten completion metadata rows alongside the shared fence
entries. These are host design reserves.

The separate two-attempt SAMPLE-1 initialization profile reserves a 24010 ms
absolute deadline (`2*12000 + 5 + 5`), leaving 5 ms after the second READ
deadline for attempt exhaustion to be recorded. Both DIRECT-1 manifests retain
their single-attempt 12000 ms deadline.
Groups, AESGCM, dynamic routes, lower segmentation and physical bindings are
outside these simulation profiles.

## TCP Stream R host bindings

These profile instances use format 1.2.

| Manifest | Profile | TCP/packet path | Recovery & notes |
| --- | --- | --- | --- |
| `test-peer-tcp-stream-r-nnpsk0.json` | `DMP-test/PEER-TCP-STREAM-R/1` | TCP Stream R between peer processes on loopback (node `10` producer) | `retry-all` |
| `test-peer-tcp-stream-r-sample20-nnpsk0.json` | `DMP-test/PEER-TCP-STREAM-R/1` | TCP Stream R on loopback with reversed roles (node `20` `SAMPLE-1` producer) | `retry-all` |
| `test-mixed-tcp-stream-r-sim-packet-nnpsk0.json` | `DMP-test/MIXED-TCP-STREAM-R-SIM-PACKET/1` | TCP Stream R from node `10` to bridge `30`, then `SIM-PACKET` via relay `40` to node `20` | `selective-32` |

Both use the separately selected NNpsk0 provisioning mode and contain no key
material. TCP binding fields, strict-latest-start semantics, profile arithmetic,
resource caps, and digest rules are specified in the linked contract. These
loopback/simulated profiles are not physical transport qualification.

## Comparable simulated schedules

Both radio families use exactly the same identities/ACLs, security policy,
payload ceilings, 256-byte core/packet MTU, 32-byte fragment chunk, two relays,
32-fragment ceiling, freshness, buffers, memory/flash and deadline bounds. Only
the profile identity, service recovery enum, and selective probe/status counters
differ. No runtime switch or rebranding a RADIO-1 association is permitted.

At 64 ms per superframe, each direction reserves a complete forward path and two
return control paths. The return window is 42 ms; each path has a 20 ms delivery
bound plus 1 ms origin transmission. This deliberately conservative model
includes authentication in delivery delay. The injector must honor the per-hop
arrival/duplicate bounds, and admission must reject reservations that cannot fit.
It is not a prediction of LoRa, ESP-NOW, BLE or UART performance.

| Parameter | Direct | Both radio families |
|---|---:|---:|
| Message / chunk bytes | 1024 / 64 | 1024 / 32 |
| Maximum application fragments | 16 | 32 |
| Maximum bootstrap fragments (60-byte chunks) | 2 | 2 |
| Core MTU / encoded capacity bytes | 256 / 263 | 256 / 256 |
| Burst span / response wait ms | 1024 / 1280 | 2048 / 2304 |
| Three burst starts ms | 0, 2304, 4608 | 0, 4352, 8704 |
| Absolute send horizon ms | 5632 | 10752 |
| Result deadline / correlation ms | 12000 / 12288 | 22000 / 23040 |

Radio selective response floor is `2*20+2048+4+110+20 = 2222 ms`.
Retry-all retains the same 2304 ms wait despite its lower required floor.
The final new-command admission bound is `100 + 64 + 10752 + 20 + 10 = 10946 ms`
after grant issue, strictly below the 12000 ms lease. The final 10 ms covers
pre-acceptance application processing. Relayed receipts use a 110 ms gap from
the previous ACK's local terminal outcome.
These allowances reserve worst-case full repair bursts, not optimistic masks.

Both modes use the same conservative 20-second attempt / 41-second two-attempt
episode, 1856 ms cached-flight retry and 512 ms confirmation slot. NNpsk0 reserves
14 establishment frames and 11804 ms; XX reserves 22 and 15516 ms, including
cached flight-3 retries while awaiting READY. Separate episode/work/wire/ingress
caps remain mandatory. Expiry and reservation rejection still permit bounded
failure; these parameters do not promise delivery under arbitrary faults.

## Resource decisions and evidence

All numbers below are **portable host development design reserves** rather than
small/medium/large MCU product ceilings. The `128 KiB` endpoint and `64 KiB`
relay limits bound host capacity accounting explicitly; tighter target-specific
budgets require measured library layouts and an explicit profile revision rather
than silently dropping resource charges.

| Per-device template | RAM reserved / limit (bytes) | Linked flash reserved / limit (bytes) |
|---|---:|---:|
| Direct endpoint (`direct-nnpsk0` / `direct-xx` / `direct-none`) | 82,614 / 78,720 / 44,549 of 131,072 | 262,144 / 524,288 |
| Radio endpoint (`radio-nnpsk0` / `radio-xx` / `radio-none`) | 89,616 / 83,584 / 50,196 of 131,072 | 262,144 / 524,288 |
| Mixed TCP Stream R / packet endpoint (`test-mixed-*`) | 91,285 / 131,072 | 262,144 / 524,288 |
| Minimal direct SEC-1 (`test-direct-minimal-128` / `-256`) | 60,292 / 62,084 of 131,072 | 262,144 / 524,288 |
| Multi-peer host endpoint (`test-direct-multi-peer-nnpsk0`) | 228,276 / 262,144 | 262,144 / 524,288 |
| Five-peer NONE host endpoint (`test-direct-none-five-peers`) | 74,495 / 98,304 | 262,144 / 524,288 |
| Each relay (SEC-1 / `radio-none`) | 29,441 / 28,161 of 65,536 | 65,536 / 131,072 |

Endpoint reserves apply to each endpoint separately; relay reserves apply to each
of the two relays and are never pooled across devices. The `RAM` region promises
no specific address, DMA capability, external memory, or MCU placement. Flash
covers the attributable library plus selected provider/backend; SDK and board
firmware are accounted separately in target builds.

### Charge units and measured footprint

Auxiliary sizing documents are pinned by LF-normalized SHA-256 in
`resource-inputs.json` so Git newline checkout settings do not break host checks;
`PROFILE_HASH` itself always hashes exact original manifest bytes:

- **Security and stack reserves (`SEC-1`):** `provider_retained` charges
  `3 × 12,288 = 36,864 B` across pending/active/draining accounting slots
  (derived from the `32,768 B` Noise arena, `2,112 B` host allocator metadata,
  `143 B` backend globals, and `1,841 B` margin), plus `4,096 B` crypto scratch,
  `3 × 512 B` association records, and `12,288 B` task stack. The `262,144 B`
  flash reserve includes the `38,856 B` provider link baseline with headroom.
- **Endpoint protocol pools:** `1,536 B` per sender, assembly, result, and
  application-queue slot (`1,024 B` payload + `512 B` metadata); `512 B` per
  bootstrap, control, and adapter slot; `128 B` per history/correlation record;
  `64 B` per freshness record; and `16 × 48 B` per-peer assembly expiry
  tombstones (never evicted until context retirement).
- **Relay pools:** `192 × 96 B` forwarding cache (exceeding the `186`-record
  worst-case `XX` selective envelope `4*(32+2)+3+3+22*2`), four `512 B` control
  and adapter slots, `4,096 B` stack, and `256 B` per remaining module (`1 B`
  placeholder for unused endpoint-only `assembly_tombstone`).

Manifest charges are conservative host design ceilings, not raw `sizeof` outputs;
actual C11 layouts, static pool footprints, and linked MCU sizes are substantially
smaller and are documented in [dev/DMP_Footprint_Report.md](../../dev/DMP_Footprint_Report.md).
No heap fallback or hidden pool sharing is permitted.

## Validation and traceability

```text
python tools/validate_profile.py profiles/deployments/radio-xx.json
python -m unittest discover -s tests/profiles -p "test_*.py" -v
```

Use `--expect-sha256` with the corresponding `digests.json` value when checking
provisioning agreement. The [case ledger](../../dev/DMP_Normative_Cases.md)
tracks normative test mappings, and the [footprint report](../../dev/DMP_Footprint_Report.md)
records measured host, Cortex-M4, and ESP32-S3/ESP32-C3 RAM and Flash usage
against these design envelopes.
