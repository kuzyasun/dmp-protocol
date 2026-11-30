# Portable implementation sources

Portable C11 implementation of DMP v2 (`v2.0.0-alpha.1`), compiled without OS, RTOS, SDK, or dynamic hot-path allocation dependencies.

## Library targets

- `libdmp` (`dmp::dmp`): full portable protocol archive including SEC-1 handshake/transport, Noise provider port, replay window, endpoint state machine, reliability, fixed-stride reassembly, SELECTIVE-32 recovery, static-unicast/bounded-flood mesh relay, identity/profile admission, Stream L/R framing, and CRC32C.
- `libdmp_none` (`dmp::dmp_none`): crypto-free composition compiled from the same core, framing, identity, reliability, reassembly, mesh, and endpoint sources with SEC-1 compiled out (`DMP_ENDPOINT_NONE_ONLY=1`).
- `libdmp_sample1` / `libdmp_sample1_none` (`dmp::sample1` / `dmp::sample1_none`): reference SAMPLE-1/4 producer/consumer application layer, monotonic sample-epoch owner, and durable epoch store/NVS anchor adapters layered over the payload-agnostic endpoint API.

```mermaid
%%{init: {'flowchart': {'nodeSpacing': 55, 'rankSpacing': 58}}}%%
flowchart TD
    APP["src/application (SAMPLE-1)"] --> EP["src/endpoint (dmp_endpoint)"]

    EP --> REL["src/reliability"]
    EP --> REASM["src/reassembly"]
    EP -.->|"libdmp only"| SEC["src/security (SEC-1)"]

    REL --> ID["src/identity (Contexts & Admission)"]
    REASM --> ID
    SEC --> ID

    ID --> BASE["src/core + src/stream + src/integrity"]
    MESH["src/mesh (Transparent Relay)"] --> BASE
```

## Directory layout

| Directory | Responsibility |
|---|---|
| `src/core/` | Checked byte spans, monotonic deadlines, generations, canonical ULEB, structural frame/extension codec, and role validation (`base.c`, `codec.c`) |
| `src/integrity/` | Castagnoli CRC32C (`crc32c.c`) |
| `src/stream/` | Canonical COBS and bounded Stream L / Stream R framing (`cobs.c`, `stream.c`) |
| `src/identity/` | Full/compact message identity, generation-fenced peer contexts, and typed manifest profile admission (`identity.c`, `profile_admit.c`) |
| `src/reliability/` | Stop-and-wait exchange state, receipt/result retention, result validation hooks, unified DATA delivery, and SELECTIVE-32 sender repairs/probes (`reliability.c`) |
| `src/reassembly/` | Fixed-stride slice collection, SELECTIVE-32 missing-mask snapshots, completion fences, and expiry tombstones (`reassembly.c`) |
| `src/security/` | SEC-1 abort-first bootstrap, confirmation, AEAD/AAD framing, 1024-bit replay window, shared/inline admission registries, and Noise provider adapter (`handshake.c`, `handshake_transport.c`, `replay_window.c`, `provider_adapter.c`) |
| `src/mesh/` | Transparent static-unicast and bounded-flood forwarding with cooldown, count, and TTL enforcement (`relay.c`) |
| `src/endpoint/` | Unified multi-peer endpoint state machine, Stream R and Packet bindings, ACL/freshness enforcement, and fair poll scheduling (`endpoint.c`) |
| `src/application/` | Optional SAMPLE-1/4 reference service, epoch transition owner, and NVS epoch anchor (`sample1_*.c`) |

Public headers live under `include/dmp/`. Platform clocks, entropy, persistence, and physical transport drivers remain outside `src/` behind explicit caller-owned ports.
