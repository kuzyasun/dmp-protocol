# DMP test manifest format 1.2

**Scope:** every current deployment profile uses this single manifest format.
The format supports direct, routed, host-bound, mixed-binding and shared-endpoint
multi-peer test profiles. There is no older format to migrate or preserve.
This selects a bounded subset of main document 12, optional SEC-1 revision 6,
SELECTIVE-32 revision 2 and SAMPLE-1 revision 4. The marker is exactly
`DMP-test-manifest/1.2`. The single [JSON Schema](../profiles/schema/manifest-v1.schema.json) supplies exact
field names, types, required fields, enums and numerical bounds. This document
supplies semantics and cross-field constraints. Neither part alone is sufficient.
Complete deployment instances and their SHA-256 digests are frozen under [profiles/deployments/](../profiles/deployments/README.md).

## Bytes, parsing and digest

Input is one UTF-8 JSON object, at most 262144 bytes, without a BOM. Whitespace
and object member order are permitted and significant to the digest. Duplicate
members, including escape-equivalent names, unknown members at any depth,
unpaired Unicode surrogates, floating-point/exponent numbers, NaN, Infinity,
trailing values and non-JSON syntax are rejected. Integers use JSON integer
syntax and at most 20 digits; booleans are not integers. Maximum nesting is 24
containers. No comments, defaults, environment substitutions or secret values.
Arrays are ordered; uniqueness constraints below apply after parsing.

`PROFILE_HASH = SHA256(all original file bytes)`, including any trailing newline.
No canonicalization, newline conversion, field exclusion or embedded digest.
The manifest contains no PSK/private key. Provisioning supplies credentials
separately. The offline tool prints the digest and derived bounds; an optional
expected digest must match exactly. Passing without an expected digest validates
the configuration only; it does not prove provisioning agreement. Peers receive
the same original bytes, schema and this document, and independently implement
parsing/interpretation. Sharing the primary validator implementation is excluded.

Generate the role-specific endpoint input as one unit from successfully
validated original bytes. The digest and all effective DATA modes, byte caps,
schema checks, ACL maxima, role/context mappings, binding, security, timing,
geometry and quotas have the same source. A hand-authored test input must be
compared field for field with the effective generated input. The portable
endpoint accepts typed, bounded inputs and does not parse or hash JSON. SEC-1
checks digest agreement during bootstrap and before enabling the association,
and retains the association's immutable effective policy and maximum grants.
Every runtime grant update must fit those maxima, including after the first
successful bind. NONE uses the configured role policy and context mapping for
both directions without a SEC-1 grant update or bootstrap.

```mermaid
%%{init: {'flowchart': {'nodeSpacing': 45, 'rankSpacing': 55}}}%%
flowchart TD
    M["Frozen Manifest Bytes (.json)"]
    M --> H["SHA-256 (PROFILE_HASH)"]
    M --> V1["Offline Tool & dmp_config_admit"]
    M --> V2["Independent Peer Validator"]

    H --> S["SEC-1 Bootstrap Binding"]
    V1 --> E1["C Endpoint Quotas & ACLs"]
    V2 --> E2["Peer Quotas & ACLs"]
```

## Selected model and units

All durations are integer **milliseconds** on a monotonic clock. All lengths and
memory charges are **bytes**; counts are integral finite admission caps. Zero is
allowed only where the schema says so. Arithmetic in this contract is exact,
without machine-integer wrap. A runtime must reject unrepresentable values.

The contract admits two application services, 1 and 2. Each endpoint instance
selects exactly one explicit security mode: NONE or SEC-1. All profiles except
the shared-endpoint fixture admit exactly one peer pair. That fixture admits
one endpoint with caller-provisioned peer capacity; SEC-1 remains capped at four
authenticated peers, while NONE is bounded by its finite supplied storage and
explicit resource quotas. Node IDs are distinct ULEB32 values; the namespace is ULEB32. Node order determines
only stable configuration order. Exactly one node is the SAMPLE-1 producer.
SEC-1 supplies association epochs; restart discards volatile traffic state and
requires a fresh handshake. NONE supplies one random u64 boot epoch per endpoint
instance, uses a shared origin SEQ space across its peers, and installs remote
epochs only from explicit application contexts. SAMPLE-1 separately persists
its never-reused u64 sample epoch. No state is restored from old traffic counters.

The format supports the direct, radio, retry, asynchronous, minimal-resource,
two-attempt SAMPLE-1, TCP Stream R, mixed TCP/packet, and shared-endpoint
multi-peer profiles listed in the schema and deployment catalog. Each profile
has its own fixed semantic constraints; none selects another manifest format.
DIRECT uses `DMP-test/SIM-STREAM-R/1`, no ROUTE, association context, TTL=0 and
no relays. Radio uses `DMP-test/SIM-PACKET/1`, static unicast TO_NODE and
origin-supplied CONTEXT even when no relay is present. TTL covers every relay,
at most four. There is no lower segmentation, dynamic routing, identity/security
termination or automatic MTU adaptation. Route/MTU failure terminates an affected
transfer with its possibly unknown application outcome. TCP and mixed bindings
are defined below as host-test profiles; this does not claim physical transport
qualification.

The maximum logical message is 1024 bytes for the single-peer profiles. The
shared-endpoint multi-peer host fixture is the only profile with a 4096-byte
message ceiling. A wider schema bound permits that fixture; profile validation
enforces the applicable ceiling for every manifest.

These simulated bindings supply one core frame per packet or the exact main
section 15 Stream R envelope. `forward_mtu`/`return_mtu` are minimum core-frame
capacities over every hop, in each direction; they are not physical packet sizes.
`encoded_mtu` bounds one encoded binding frame. `frame_tx_ms` bounds one complete
origin transmission at either MTU. Bootstrap selects core CRC32C in both bindings.
Protected traffic uses only SEC-1's full 16-byte tag; Stream R always adds its
independent envelope CRC. No core CRC is combined with SECURITY.

SIM-STREAM-R/1 fixes its partial-candidate timeout to
`frame_tx_ms + max(forward_delay_ms,return_delay_ms) + record_margin_ms`.
This is an absolute timer from the first nonzero candidate byte, never renewed
by later bytes. Already-available bytes, including a delimiter, are processed
before expiry at the same timestamp. Expiry discards the candidate and ignores
input through the next delimiter, as do oversized/invalid candidates. This
derived bound covers a complete admitted frame traversal plus positive margin;
it is not the application reassembly timer. Empty delimiters start no timer.

On coordinated open/reset the receiver is ready before the sender emits its
initial empty synchronization delimiter. This binding does not prefix every
frame or signal an independent receive reset to the peer. An independently
reset receiver discards through a delimiter and may lose the in-flight or next
frame. Reliable traffic can recover only within its existing finite retry
envelope; best-effort loss is accepted. Reset never renews a transfer deadline.

The simulator uses a **single serialized burst gate across the pair**, including
both services, directions and bootstrap. Competing bursts are queued only if their
declared reservations/deadlines remain possible, otherwise refused. Each static
superframe of `return_slot_period_ms` reserves one complete source-to-endpoint
path traversal followed by two complete reverse control traversals. Let
`L=max(forward_delay,return_delay)` and `T=frame_tx_ms+L`. Require return width
`W>=2T` and `period-W>=T`; this covers relay transmissions and endpoint work, not
just origin airtime. Source frame starts are on period boundaries; a burst of N
frames reserves N periods. This conservative half-duplex schedule admits at most
one data frame per period. The initial source slot is time zero of the transfer;
source burst starts and handshake retry intervals are whole periods. Queue bound
covers at least one period for alignment. Return period+width is bounded by both
feedback and receipt delay. These are admitted reservations for this pair,
including control fairness, with no unbounded other transmitters. Directional delivery
delays include all downstream queues, relays, reconstruction and authenticated
validation. Binding implementations must meet these promises; the offline tool
cannot measure or prove a physical delay. Borrowed TX storage is immutable until
one generation-tagged terminal event; cancel/disconnect must settle submissions.
Rejected submission retains caller ownership. Copy mode must finish the copy
before returning. Synchronous completion is explicitly configured.

## Services and security

The endpoint-level security mode is explicit and required. Every service repeats
the same mode; the validator rejects any disagreement. NONE requires no Noise
mode, credentials, handshake fields, CID, PN, replay/rotation policy or security
reservations. SEC-1 retains the current pairwise mode 1/2, cipher, association,
handshake and replay limits unchanged. Recovery is fixed in both directions:
DIRECT and the separately identified test retry-all family use `retry-all`;
RADIO-1 uses `selective-32`. All reliable results/feedback use the request's
service. Default service 1 is omitted, service 2 explicit. PAYLOAD_DESC is omitted
because the schema is fixed by the manifest. Security service 0 remains explicit
and independent, and is not an application service entry.

Each application service has a required `data` object with `modes` (an array
drawn, in order and without duplication, from `best-effort`, `acknowledged`),
`max_bytes` (the inclusive plaintext cap in bytes), and
`best_effort_fragmentation` (boolean). An empty mode set requires a zero cap
and no best-effort fragmentation. A nonempty mode set can admit an empty DATA
payload if its schema permits it. A service can permit best-effort fragmentation
only with best effort enabled and a path whose configured chunk, count, MTU,
collection timing and storage can carry its declared maximum. Acknowledged DATA
uses the service's admitted reliable geometry and recovery. Best effort without
fragmentation must fit the effective one-frame path in both directions using
the worst applicable header. Where DATA requires S7, its sole mode is
`acknowledged`. The offline validator and typed admission reject inconsistent
policy or resource combinations. A receiver checks the actual packet and the
advertised total, fragment count and exact configured chunk/slice lengths
before granting message state. The sender uses one frame when the complete
payload fits with the worst admitted no-FRAG header, and the admitted chunk
size when it must fragment. The receiver uses the same direction-specific Core
MTU and worst admitted header rule. Reject FRAG when the total fits the
equivalent one-frame form. Use the same logical fields with FRAG removed and
size permitted variable-width counters at their admitted maximum. A reference
deployment is not widened by editing its modes.

Service 1 is SAMPLE-1/4: producer ACL `[data,result]`, consumer
`[read,status]`; READ/STATUS requests at most 1 byte, results at most 17 bytes,
best-effort one-frame DATA exactly 16 bytes (`sample.data_bytes`). The cap is
16 and fixed lengths/status in `sample` are assertions.
The consumer starts unsynchronized and uses only a correlated current-generation
READ result; telemetry cannot establish an application sample epoch. In NONE,
the source is the explicitly installed context and has no cryptographic source
guarantee. Initialization attempts, retry interval and absolute deadline are
finite. Service 1 does not require freshness.

Service 2 is test-only `DMP-test/OPAQUE-1/1`: configured participants have
`[req,data,result]` ACL for the existing exchange workloads;
reliable DATA/REQ carry arbitrary opaque fixture bytes, RSP returns opaque fixture
bytes within the configured request/result maxima. Its handler only records a
test acceptance/result, has no external side effect and is idempotent. It adds no
production opcode. The reference inputs permit acknowledged DATA only for this
service, with `max_bytes` equal to its request cap. The two explicit positive
test deployments enable both DATA modes and best-effort fragmentation on service
2 in NONE and SEC-1, with S7 disabled on that service. A separate SEC-1 test
grant may remove `req` from one principal while keeping `data` and service-0
`control` to exercise DATA-only lease eligibility.

The source grant is checked for the sender's local role on submission and for
the origin role at the receiver. `data` authorizes only DATA. `req` authorizes
the opaque fixture's REQ and its existing EVENT permission, with no DATA right.
`read` and `status` authorize the corresponding SAMPLE-1 REQ operation;
`result` authorizes correlated RSP and terminal application ERR. Receipt ACKs
and recovery feedback are authorized by their exact correlation and existing
rules. `freshness.grant_nodes` gives a principal the service-0 right to request
a lease. Correlated control replies and receipts use the existing reliable
control checks. Grant issuance also requires a permitted
action on an enabled S7-required reliable service. The producer has no
service-1 request right and the consumer has no service-1 publication or result
right. Role mappings apply equally in NONE, using configured identities.

When SEC-1 is selected, NNpsk0 selects individually provisioned pairwise PSK; XX selects authenticated
OOB verification. No secrets or unauthenticated trust fallback are represented.
Pin/ACL changes require owner authority and atomic commit. Pending, active and
draining limits are **per pair**, not a combined ambiguous total. Crypto slots
are independent and do not exceed pending slots. Full capacity rejects new state;
a restarted peer never implicitly evicts live state. Drain fits within the
original finite association lifetime; encryption, plaintext and failed-AEAD caps
are cumulative per direction and never raised by success/retry/rotation policy.
Replay window is a supported power of two from 64 through 1024.

Bootstrap preauth slots/bytes cover each admitted incomplete 120-byte flight.
Attempt deadline, pairing timeout, episode attempts/deadline, crypto and traffic
budgets, restart backoff, later-episode and ingress rate windows are independent
admission bounds. Episode budget must cover the configured attempts, including
backoffs; it is never refreshed by an attempt. A later episode consumes the global
window budget. Remote orphan capacity still follows the remote attempt deadline;
this contract promises no successful establishment while it is occupied.

`flight_attempts` includes the first send of each cached bootstrap flight;
`flight_retry_ms` is its start-to-start interval. Duplicate-triggered responses
consume `duplicate_responses_per_attempt` and use the same serialized flight
slots, never an immediate unbudgeted response. `confirmation_attempts` includes
initial FINISH/READY, with `confirmation_timeout_ms` as the reserved roundtrip
interval. All use the common binding gate but **separate establishment counters**.
Let `V=bootstrap_N*period`, `L=max(F,R)`, and `K` be 2 flights for NNpsk0 or 3
for XX. Require `flight_retry >= 2(V+L)+crypto_per_attempt+pairing_timeout` and
`confirmation_timeout >= 2(period+L)+receipt_delay`, both multiples of period.
For XX, add `V+L` to that confirmation bound and reserve one extra complete
cached flight-3 copy in every confirmation slot, including the initial one.
Conservatively reserve each of the `K*flight_attempts+duplicate_responses` full
flight slots, then `confirmation_attempts` complete confirmation intervals,
plus pairing timeout and crypto work, within `attempt_ms`.

Attempt wire budget covers
`((K*flight_attempts+duplicate_responses+X)*bootstrap_N+2*confirmation_attempts)`
where X=confirmation_attempts for XX and zero for NNpsk0. Response count likewise
includes X extra flight responses; the XX confirmation interval reserves their
transmission time. This conservative extra initial copy is budget, not a command
to transmit a redundant copy after success. The expression counts
frames at the maximum encoded-frame capacity (both origins combined). Episode
traffic covers all episode attempts. `response_window_ms <= attempt_ms`, with
responses/bytes per window sufficient for the whole selected attempt schedule;
these are ingress/global response caps, not reset by a new attempt. Ingress packet
budget admits at least that complete frame envelope. Actual emitted work still
consumes every per-attempt, episode and global/rate counter; no counter grants a
budget bypass.

## Derived constraints

The validator reports stable error categories below; it may stop at the first
error. The invalid corpus avoids relying on order when multiple categories fail.

| Code | Required check |
|---|---|
| `encoding` / `json` / `schema` | Byte, syntax and closed structural contract above |
| `digest` | Supplied expected SHA256 equals exact original bytes |
| `profile` | Exact family/revision/binding/topology/recovery combination |
| `identity` / `service` | Distinct nodes/relays, exact service identities, canonical service addressing, same-service replies, ACL and SAMPLE semantics |
| `security` | Mode/credential match, crypto/pending admission, association/drain limits, finite establishment and global budgets |
| `geometry` | `0 < chunk < message`; `N=ceil(message/chunk)` within family/manifest ceiling; separate bootstrap `ceil(120/bootstrap_chunk)` within its own quota |
| `mtu` | Complete worst headers/trailers/payloads fit both path directions and HDR_LEN <=255; return control and bootstrap fit too |
| `schedule` | Burst, source reservations, return slots and total traffic/airtime fit finite caps |
| `timing` | Response, assembly, all history/result/correlation lifetimes and freshness feasibility below |
| `relay` | Each relay's arrival interval, cooldown, duplicate, count, expiry and airtime constraints below |
| `resources` | Finite role/region/component totals and admitted per-pool capacities below |

### Frame bound

Use maximum SEQ and receive CID widths (5 bytes each), **PN width 4**, and actual
configured identity/service ULEB widths. Base protected header is
`2 + OPTIONS(1) + SEQ(5) + cipher(1) + CID(5) + PN(4)`.
Routed headers add `1+width(source)+width(destination)` and a CONTEXT TLV
`2+width(namespace)+8`. Each extension in this subset has one-byte tag and length.
For a conservative application bound add REPLY_TO `(2+5)`, STATUS `(2+5)`,
nondefault SERVICE `(2+width(service))`, and FRESHNESS `(2+16)` when enabled.
These simultaneous reserves may exceed any single emitted message's needs;
they never authorize forbidden extension combinations.
FRAG adds `width(N-1)+width(chunk)+width(message)`. Payload bound is chunk,
tag 16. Check unfragmented SAMPLE-1 and security control (up to 21 bytes),
protected status (4 bytes, REPLY_TO and service but no STATUS/FRESHNESS), ACK,
FINISH/READY, and bootstrap separately. Bootstrap header has SEQ width 1,
CONTEXT, ROUTE or ORIGIN_ID, its own FRAG, CRC32C descriptor 1 and trailer 4.
Do not use application fragment quota for bootstrap.

For Stream R, let `n=maximum_core_frame+4`; maximum encoded size is
`n+floor(n/254)+2`, including the canonical final code block and delimiter.
For packet, encoded size equals the core size. Check the full declared core MTU,
not just the currently exercised payload. Runtime codecs still emit minimal
canonical integers and check actual outgoing sizes.

### Timing and history

Write `B=burst_span`, `F=forward_delay`, `R=return_delay`, `G=feedback_guard`,
`D=feedback_delay`, `H=send_horizon`, `M=record_margin`, `Q=queue`, all in ms.
The symmetric two-way workload uses the **larger** of F and R as `L` for its
ordinary receipt/retention/freshness checks. SELECTIVE-32 response timeout is at
least `max(2F+B+G+D+R, 2R+B+G+D+F, F+receipt_delay+R)`.
Retry-all still meets the final-receipt expression. Available valid terminal or
feedback events are processed before an equal timeout. Each source reservation
starts no earlier than prior start+B+response_timeout+jitter. Initial start is
zero; count equals max_bursts and final start+B <= H. Unused slots are not extra
bursts. A probe consumes one burst; max_probes <= max_bursts-1; max_status covers
one opportunity per burst. Retry-all declares zero probes/status.

`B >= max(N,bootstrap_N)*return_slot_period_ms`; receipt count covers every burst, and
origin/receiver airtime budget covers both application and worst complete
bootstrap bursts plus status and receipts. Bootstrap count allowance is
conservative; bootstrap still uses its own establishment retry/budget engine.
`collect >= H+L`; `assembly >= max(H+L,collect)+M`, inactivity disabled.
The manifest also requires a per-peer expiry-tombstone count and a
matching endpoint `assembly_tombstone` resource charge. The admitted count is
bounded by that charge. A new assembly reserves its future tombstone before
the first accepted slice; expiry preserves the message/context key until the
identity context is retired. Tombstones are not evicted to admit later work.
Dedup/rejection/tombstone durations, from first admission/decision, are at least
`H+Q+F+R+M`. This deliberately covers R4's first-admission expiry bound as well
as delayed duplicates; no eviction or renewal is permitted within that bound.

The reference test inputs set `timing.data_local_lifetime_ms = Q+B` for
best-effort DATA from logical admission, and `limits.data_local_attempts = 2`
per slice, including its first adapter submission and any retryable local
backpressure/unsent attempt. Expiry uses a strict latest-submission boundary.
The adapter guarantees settlement within `timing.data_settle_ms`, set to
`Q+frame_tx_ms+L+M` for the reference test bindings. Measure it from the first
cancellation request, disconnect or submission deadline applying to that
token. Accepted terminal callbacks are settled even if late. These bounds
limit work and do not promise that every locally retried slice can start. The
one-frame-only profiles have zero `timing.data_completion_ms` and zero
`limits.data_completions_per_peer`. A profile admitting best-effort fragments
sets `data_completion_ms >= data_local_lifetime_ms + L + M`, measured from
complete acceptance, with a positive per-peer completion cap. Its sender rate
and minimum burst span must fit the cap over any completion window, including
one more in-progress transfer where applicable. The completion cap is a
subquota of the pre-reserved assembly fence capacity, which still includes
active, rejected and expired-incomplete identities. Terminal incomplete and
rejected fences stay until context retirement; successful best-effort fences
do not renew on late arrivals. Sweep expired successes before new reservations.
Pressure refuses new assemblies. Recovery after terminal-fence pressure uses
explicit NONE context retirement with a fresh remote epoch, or normal SEC-1
retirement/re-establishment. Retaining the same remote origin and epoch
retains its fences. A new inbound packet cannot replace a context or discard
retained state.

`result_deadline >= Q+H+L+max_processing+Q+H+L+receipt_delay`, measured from
local request admission. `result_cache >= H+Q+F+R+M` from result creation;
`correlation >= result_deadline+late_result+M` from local request admission.
`tombstone >= correlation` conservatively retains terminal correlation too.
Association lifetime covers the complete correlation interval plus initial
queueing; admission near association expiry must still check remaining life.
SAMPLE init deadline covers all attempt result deadlines plus intervening retry
intervals. These conservative bounds are test-profile choices, not new universal
timer equations or proof of delivery in arbitrary loss.

Late-result policy is fixed: retain correlation until its absolute deadline;
authenticate/validate and ACK a matching reliable late result without reopening
the request or invoking the application result callback again. Emit a diagnostic
late-result event without payload. After correlation/tombstone expiry drop an
unmatched result; never deliver it as an unsolicited new result.

If freshness is enabled, `0 < lease <=60000` and every eligible service satisfies
`grant_delivery_age+Q+H+L+processing_ms < lease`. The service's processing bound
covers its complete pre-acceptance validation. This provides time through
**final new-command admission** under the admitted schedule; accepted
duplicates may still obtain receipts afterward. If disabled, lease and
grant age are zero. Sender must verify the actual granted remaining lifetime,
not assume the maximum requested grant. Partial-message reception is no pass.

When enabled in the reference two-node cases, both endpoint node IDs appear
exactly once in `grant_nodes`. Each control grantee must have a permitted
acknowledged DATA or reliable REQ action on a qualifying S7-required service.
Reserve `grant_requests_per_pair` before accepting a grant
request; require `0 < grant_requests <= tokens_per_association <= tokens_per_principal`.
Enforce both token quotas across live/draining associations without eviction.
`token_record_ms >= lease_ms` from issuance; `grant_result_ms >= H+Q+F+R+M` from
grant-result creation. Grant result/correlation/accepted-rejected history follows
the same reliable control lifetime rules, independently of application slots.
Tokens are opaque 16-byte values bound to association/principal/service and never
renewed by duplicate traffic. Expiry/association teardown removes their authority.
Disabled freshness has empty grant_nodes and all its numeric fields zero.

### Relay reservation envelope

Relays appear in forward order and reverse order on the return path; no other
routes are admitted. An arrival offset is measured from the corresponding
origin frame's **transmission completion**, with min/max bounds. Each relay
transmits within its `frame_tx_ms`. At each hop reserve serial transmission
of every admitted lower-binding copy
after the last possible arrival. Its end is `arrival_max+duplicate_tail+
(1+lower_duplicates)*frame_tx`. The next hop's minimum follows that end and the
last hop end must fit the endpoint delivery bound. Duplicate bounds include all
copies arriving at that hop (including inherited copies); the test injector must
respect them. This is
a deliberately conservative, serial reserved schedule.

For every potential fragment/key in every reserved burst, arrival interval is
`[start+arrival_min, start+B+arrival_max]` (the lower bound conservatively also
covers a zero-duration origin transmission). Each key may have at most
`lower_duplicates` extra lower-binding copies per burst, no later than
`duplicate_tail_ms` after the upper arrival bound. Those copies may consume
forwarding slots. Cooldown starts at **last forward completion** in this model.
For every consecutive source reservation and each relay/direction require
`next_start+min >= prev_start+B+max+duplicate_tail+(1+lower_duplicates)*frame_tx+cooldown`.
This uses each relay's interval, not just source spacing.

Reserve `max_bursts*(1+lower_duplicates)` forwards per application-fragment key,
and expiry from first key admission through last possible arrival/duplicate and
forward completion (positive record margin included). Count covers the initial
burst exactly once. Treat every repair as potentially containing every fragment;
this over-approximation also covers probes. Newly identified feedback has its
own keys. A repeated receipt uses the original ACK key and therefore shares
that key's relay limits. The test profiles with relays declare
`timing.receipt_repeat_gap_ms = receipt_delay_ms`; direct profiles set zero.
For each repeated ACK, defer eligibility until the previous ACK has its local
terminal outcome and the declared gap has elapsed from that completion. Before
then, duplicate admission neither emits another ACK nor spends its receipt
budget. The gap must meet, for every hop on either possible ACK path,
`gap >= (arrival_max-arrival_min)+duplicate_tail+(1+lower_duplicates)*frame_tx+cooldown`.
The relay's per-key count must cover `receipt_limit*(1+lower_duplicates)`.
Using `L=max(F,R)`, require expiry of at least
`Q+H+L+receipt_delay+arrival_max+duplicate_tail+(1+lower_duplicates)*frame_tx+M`
to cover the source retry schedule, delivery, receipt scheduling, and the final
return-path forwarding opportunity. These reservations are independent of the
sender-burst cooldown checks above. Per-origin and global relay budgets reserve
the complete two-direction transfer envelope, including status, receipt and
bootstrap traffic, multiplied by duplicate copies and admitted service
concurrency. Traffic outside that envelope can exhaust forwarding budgets.

Also check cached-bootstrap retries and confirmation intervals at each relay:
the same cooldown inequality uses their respective full-flight/one-period spans.
Per-key count covers the greater of application bursts, flight attempts plus all
duplicate responses plus X, and confirmation attempts. XX confirmation cooldown
uses a whole cached-flight span. Relay expiry covers the complete
establishment duration plus arrival uncertainty/copies/margin. Airtime reserves
the full establishment frame envelope for every episode attempt in addition to
both-direction application schedules; cache capacity includes those identities.

Public PN filtering is selected explicitly per relay: reject PN>=2^24, or forward
a structurally valid descriptor. This does not alter mandatory endpoint rejection,
authenticate the origin or create trusted replay/association state.

### Resource envelope

Each role has a finite linked-flash ceiling/reservation and named RAM regions.
There must be exactly one endpoint resource template (applied independently to
both endpoints), and one relay template iff relays exist (applied to each relay).
Each charge identifies component, region, slot count and bytes per slot. Sum all
`count*bytes_each` per region, without hidden sharing, against its limit. Every
listed component must occur exactly once per role. No subtraction for mutually
exclusive paths: application, bootstrap, rotation, queues, control, stacks and
adapter/DMA allocations are charged simultaneously. Flash reservation cannot
exceed the role limit. Unimplemented modules use explicit nonzero design reserves;
they are not measured allocations. Region names and target names identify these
declared budgets, not proof of MCU placement or memory capabilities.

Counts must cover: provider/association slots for pending+active+draining;
scratch for crypto slots; bootstrap for preauth slots; let `O=2*service_count`
(both directions), `G=grant_requests_per_pair`. Sender slots >=O,
result/correlation slots >=O+G, history slots >=2(O+G). Reserve one whole
application assembly and separate control slots >=feedback_buffers+G+1,
including one receipt authentication slot, plus application
queue slots and adapter slots. History count reserves every admission permitted
by its retention interval; this contract enforces capacity admission and refuses
new work until records expire rather than claiming an unbounded throughput.
Sender/assembly/result/application queue slots reserve a whole max message;
when grants are enabled every result slot also reserves at least 21 bytes for
the retained security-control grant RSP.
bootstrap slots >=120 bytes; control/adapter slots >=maximum encoded frame.
Freshness-token slots >=tokens_per_principal, each >=16 bytes when enabled.
All components keep at least one nonzero design reserve even when disabled.
For relay roles the endpoint-only component minimum is one slot/byte; control
and adapter still hold a complete encoded frame. Relay cache count is at least
`O*(N+bootstrap_N)+max_status+receipt_limit+establishment_frames*episode_attempts`.
These are capacity ceilings with refusal on exhaustion, not a sustained traffic
rate guarantee across repeated admitted episodes.
Other state-slot sizes are positive design reserves reconciled
against actual library layouts in the [footprint report](../dev/DMP_Footprint_Report.md).
Per-pool runtime exhaustion rejects admission and cannot evict protected
history or borrow the only receipt/control resource.

## Tool and corpus

`python tools/validate_profile.py FILE [--expect-sha256 HEX]` prints a JSON object
with `valid`, exact `sha256`, and conservative derived bounds, or `valid:false`
with an error code/path/message and nonzero exit status. No files are rewritten.
The library entry point is `validate_bytes(raw, expected_sha256=None)`; it returns
that success object or raises `ProfileError` carrying `code`, `path`, `message`.
`tests/profiles/` owns examples, independently stated expected interpretations,
and invalid mutations/raw encodings. These are test-corpus inputs, not physical
product manifests; runtime startup admission (`dmp_config_admit`) independently
enforces typed parity.

## TCP Stream R and mixed host simulation

These binding fields are part of manifest format 1.2. The selected profile
determines which fields are required; every profile is validated directly
against the same closed schema.

The format admits two DMP-test profiles for these bindings:

- `DMP-test/PEER-TCP-STREAM-R/1` selects binding
  `DMP-test/TCP-STREAM-R/1` between the two peer processes.
- `DMP-test/MIXED-TCP-STREAM-R-SIM-PACKET/1` composes that TCP/Stream R segment
  with the existing `DMP-test/SIM-PACKET/1` path. The packet binding keeps its
  existing identity and contract; the new profile identity describes the
  composition.

Both manifests carry a required `tcp_binding` object. `bind_address` is exactly
`127.0.0.1` and `port_assignment` is `ephemeral`. The listener and connector
nodes are explicitly identified, and they must match the selected direct or
mixed topology. The stream carries exactly one canonical section-15 Stream R
envelope per complete core frame:

```text
COBS(CORE_FRAME || CRC32C_LE(CORE_FRAME)) || 00
```

The TCP direction is an ordered byte stream; reads may split or coalesce any
number of envelopes. The core cap is 256 bytes and the encoded cap is 263 bytes,
including the independent envelope CRC, canonical COBS expansion and delimiter.
Reject oversized core frames or encoded candidates before allocation beyond the
declared adapter slots. Each direction serializes writes so envelopes cannot
interleave. On coordinated open/reset the receiver is ready before the initial
empty synchronization delimiter. An independent receiver reset discards input
through the next delimiter.

TCP ownership is copy-on-accepted-submit. A rejected submit retains caller
ownership; after acceptance, the binding owns the copied envelope. Its deadline
capability is `strict_latest_start`: immediately before each first nonblocking
socket write, compare the same process-local monotonic `not_after_ms`; a zero-byte
write has not started and is retried only after another check. Start is valid
only if the first positive write occurs strictly before the deadline. After a
positive write, finish that envelope in byte order or close the connection and
report the uncertain outcome. A terminal `transmitted` event means every encoded
byte was accepted by the local socket only; it never means remote receipt or
application delivery. Accepted generation-tagged work settles exactly once on
completion, cancellation, deadline expiry, or disconnect. Reconnect increments
the generation, discards old partial receive candidates, and requires a fresh
SEC-1 association. No deadline is serialized or compared between processes.

The direct profile has two endpoint nodes and no relays. Its generic `binding`
identifies TCP Stream R and repeats the 256/256 core and 263 encoded byte caps;
`tcp_binding` fixes placement, loopback address, node roles, deadline semantics,
startup/reset behavior and the derived absolute candidate timeout. The timeout
is `frame_tx_ms + max(forward_delay_ms,return_delay_ms) + record_margin_ms`,
measured from the first nonzero candidate byte. Bytes already available at the
expiry instant, including a delimiter, are processed first. Expiry and
oversized/invalid candidates discard the candidate and ignore input through the
next delimiter. Empty delimiters start no timer.

The direct TCP profile keeps the reference direct workload bounds: 1024-byte
maximum message, 64-byte chunks, 16 application fragments, 2 bootstrap
fragments, 256-byte core capacity, 263-byte Stream R capacity, and a 26 ms
partial-candidate timeout (`1+20+5`). Its no-relay `retry-all` policy is a
separately identified test profile; it does not relabel `DIRECT-1/6` or
`SIM-STREAM-R/1`.

### Mixed profile topology and protected forwarding

The mixed profile keeps the packet path's two endpoint identities, ROUTE,
origin-supplied CONTEXT, TTL, packet MTUs, relay timing model, service limits and
resource charges. Its one TCP connector is the first endpoint; its TCP listener
is the first forward relay (the bridge). The other endpoint remains the packet
endpoint. `mixed_path.forward_relays` exactly matches the manifest's relay order;
`return_relays` is that order reversed. The bridge node is the first forward
relay. Thus forward traffic enters the bridge over TCP/Stream R and leaves over
SIM-PACKET; reverse traffic reaches the bridge over SIM-PACKET and leaves over
the same TCP stream. The route and CONTEXT are created by the origin before
SEC-1 protection, in either direction.

The bridge is transparent. It preserves protected core bytes except for the
ROUTE hop field whose mutation the protocol permits. It cannot insert missing
ROUTE or CONTEXT, rewrite a wrong CONTEXT, re-fragment, truncate, decrypt,
re-encrypt, or translate `selective-32` recovery. Missing and wrong CONTEXT
rejects are checked separately in both directions. Egress-MTU failure is also
checked separately in both directions; a failed transfer retains its possibly
unknown application outcome.

The mixed profile fixes `selective-32` for both services. A single serialized
schedule covers both directions, services 1/2 and bootstrap, including reserved
ACK/feedback opportunities. It uses the static half-duplex rules and
finite queue/refusal semantics. The bridge and packet interfaces share one
namespace mapping and one duplicate, cooldown, forwarding-count and airtime
budget. Switching an incoming logical fragment between TCP and packet ingress
cannot create fresh state, reset TTL or renew an admission budget.

The selected mixed manifest is a host simulation envelope, with these finite
values:

| Bound | Value |
| --- | ---: |
| Maximum message / chunk / fragments | 1024 bytes / 32 bytes / 32 |
| TCP Stream R core / encoded cap | 256 / 263 bytes |
| SIM-PACKET core cap, both directions | 256 bytes |
| Relays, forward / return | 2 / 2 |
| TTL / per-frame transmit bound / directional delay | 2 / 1 ms / 20 ms |
| Superframe period / return width / queue | 64 / 42 / 64 ms |
| Partial Stream R candidate timeout | 26 ms (`1+20+5`) |
| Selective response floor / configured timeout | 2222 / 2304 ms |
| Burst span / starts / send horizon | 2048 ms / 0, 4352, 8704 ms / 10752 ms |
| Freshness final-admission bound / lease | 10946 / 12000 ms |
| Result deadline / correlation | 22000 / 23040 ms |
| Endpoint RAM charge sum / limit | 91285 / 131072 bytes |
| Relay RAM reserve / limit | 29441 / 65536 bytes |

The schedule checks are `42 >= 2*(1+20)`, `64-42 >= 1+20`, and
`64+42 <= min(110,110)` for return/receipt and feedback opportunities. Each
burst has 32 application frames and reserves up to two bootstrap fragments;
the existing selective recovery and relay arithmetic additionally reserve
status, receipts, cached bootstrap retries, duplicates, cooldown, forwarding
count and airtime. Endpoint control and adapter resources reserve 512-byte
slots, including five adapter slots, so the 263-byte encoded TCP cap fits. The
endpoint value is the sum of the manifest's declared region charges; the relay
value is its declared relay cache and component reserve. These are host design
reserves, not measured use or MCU qualification. The 256-byte packet MTU is a
simulation frame cap, not a radio or production link claim.

Each profile digest is SHA-256 of the original complete manifest bytes,
including its final newline, recorded in
`profiles/deployments/digests.json`. The
independent peer parser uses this schema and corpus while maintaining its own parser
and cross-field checks. Host loopback and simulated mixed-path results do not
by themselves qualify MCU runtime RAM budgets or physical radio transports.

## One endpoint with four authenticated peers

The multi-peer profile selects one Stream R endpoint (`endpoint_node`)
with four distinct authenticated peer identities. `identity.nodes` is exactly
that endpoint plus the four peers, each once; the endpoint is the SAMPLE-1
producer. The binding topology is `shared-endpoint-multi-peer`, and each peer
uses a generation-fenced handle and its own association state. Cross-peer
receive, reply, retry, status, completion, or stale-callback routing is rejected.
The four peers share endpoint reliability, identity/admission ownership,
transport slots, and bounded application storage.

The manifest keeps `security.pending_per_pair`, `active_per_pair`, and
`draining_per_pair` as per-peer ceilings of one. `multi_peer.per_peer` must match
those values. `multi_peer.shared_endpoint` states the derived total of four
pending attempts, four active associations, and four draining associations,
plus the four shared sender slots, two services, and four application
operations. `security.crypto_slots` is the single endpoint-wide configured
maximum (two); it is not multiplied by peers. Each `four_serial` run caps it at
one and each `four_parallel` run uses two. A failed reservation rejects the
new attempt; existing peers and accepted work are not evicted.

`multi_peer.sensitivity_rows` repeats the exact fields and values from
`tests/provider/experiment_manifest.json` for both named rows. Validation
requires exact field equality with those declared experiment values, including
four peers, both association lifecycle counts, pending attempts, services,
application operations, crypto slots, MTU, message ceiling, and return
schedule. The runtime acceptance tests must execute both rows on the same
logical endpoint and real library sources. A provider-only stress test, four
separate endpoints, or a manifest declaration alone does not prove either row.

The profile uses a 256-byte decoded DMP Core frame MTU and a 263-byte
maximum encoded Stream R frame, including the COBS delimiter. The initial
synchronization delimiter is a separate open/reset action. The message ceiling
is 4096 bytes with 128-byte chunks and up to 32 fragments; this payload size
does not increase the decoded frame MTU. The binding schedule is 1000 ms per
period with a 250 ms return window.

The shared endpoint poller uses one round-robin cursor across reliable sends,
sync, fragment status, endpoint fragments, and telemetry. For each selected
peer it offers one reliable frame first, then that peer's endpoint-owned output
classes. It admits at most one accepted peer transmission per poll call,
including when the transport completes synchronously. If P live peers each
have an eligible transmission and the transport accepts submissions, each peer
gets one accepted service opportunity within P accepted poll submissions.
BUSY, disconnect, terminal peer state, or an expired transfer can defer or
cancel an opportunity; they do not advance the cursor on an unaccepted
submission. This is a bounded progress rule under the stated availability
conditions, not a wall-clock latency guarantee.

The resource table charges endpoint metadata once, peer state and stream
decoder storage once per peer, identity contexts for every admitted pending,
active, and draining association, shared admission ownership, provider retained
state, one scratch reserve per endpoint crypto slot, and all message, result,
history, control, queue, stack, and adapter buffers. Every charge is summed;
there is no exclusion for scratch or control. The manifest's 256 KiB region is
named `host-multipeer-sizing-only.v1` and is a host-only reservation for this
fixture. It does not change the 16/32/64 KiB per-target envelopes in the provider
experiment manifest and does not qualify any MCU. Measured host, Cortex-M4, and
ESP32-S3/ESP32-C3 footprints are reported separately in
[dev/DMP_Footprint_Report.md](../dev/DMP_Footprint_Report.md).
