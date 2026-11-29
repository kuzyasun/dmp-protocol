/* Private P13 bootstrap, enrollment, and candidate-key owner.
 * Not a public libdmp header: do not install it and do not include it
 * from include/dmp/. Noise objects stay inside the P01B provider adapter.
 *
 * This module calls dmp_provider_* for handshake open/read/write/split/hash
 * and for the remote static public key. It does not open a second Noise
 * stack, choose a cipher, or export a test-only scheduler.
 *
 * Protected FINISH/READY uses the P01B cipher with S5 AAD and an explicit PN.
 * The S6 window rejects a replay or a PN that has fallen at least W behind
 * the highest authenticated PN. W is a power of two in
 * [64, DMP_REPLAY_WINDOW_MAX]; zero selects the specified default 1024.
 * The protocol maximum is 65536. The compilable bitmap ceiling is a power
 * of two in [1024, 65536] because the default W must fit, and this build
 * defaults that ceiling to 1024. A larger W is rejected. Candidate keys and a
 * committed pin do not activate an association. Application send is refused
 * until the S4 confirmation transition.
 *
 * S3.1 allows any jitter. This build uses zero until a deployment defines a
 * distribution. Attempt, time, and load limits stay. There is no random source.
 * ACL, freshness leases, rotation, and endpoint S10 cases are outside this
 * owner.
 *
 * The caller serializes each attempt. Ingress payload pointers are borrowed
 * only for the duration of dmp_hs_offer; partial input and input held for
 * acceptance are copied into owner storage before return. The pointers
 * returned by dmp_hs_cached_flight and dmp_hs_protected_frame are read-only
 * borrows into the owner, valid until that attempt's corresponding output is
 * replaced/invalidated or the owner is cleaned up. After AEAD the window is
 * rechecked and marked in that same call; this module does not take a lock.
 * The attempt retains the last sealed frame until the next seal. Protected
 * receive uses bounded storage without allocating. The dedicated capture test
 * also retains the last accepted plaintext until the next accept.
 * SEC-1 requires a nonzero locally unique receive CID and does not define
 * the allocator; this module uses a caller-configured counter that skips
 * 0 and values already retained. A work unit is one charged ingress or
 * Noise event from the S3.1 table, not a CPU-cycle measurement.
 */
#ifndef DMP_HANDSHAKE_H
#define DMP_HANDSHAKE_H

#include "provider_port.h"

#include "dmp/core.h"

#include <stddef.h>
#include <stdint.h>

/* The dedicated handshake capture test opts in explicitly. */
#ifndef DMP_ENABLE_TEST_APIS
#define DMP_ENABLE_TEST_APIS 0
#endif
#ifndef DMP_HS_SHARED_ADMISSION_ONLY
#define DMP_HS_SHARED_ADMISSION_ONLY 0
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define DMP_HS_ATTEMPT_MAX 4u
#define DMP_HS_ASSOCIATION_MAX 4u
#define DMP_HS_PAYLOAD_MAX 120u
/* Maximum application plaintext accepted by the protected-record seal APIs.
 * This is not a promise that every endpoint frame can carry 240 bytes in one
 * packet: ROUTE, CONTEXT, REPLY_TO, SERVICE, STATUS and FRAG consume header
 * space. The endpoint probes the exact encoded header against its admitted
 * MTU and fragments when needed; the protected-record encoder also enforces
 * the caller's actual output capacity. */
#define DMP_HS_APP_PLAIN_MAX 240u

typedef enum dmp_hs_status {
    DMP_HS_OK = 0,
    DMP_HS_DROPPED = 1,
    DMP_HS_ABORTED = 2,
    DMP_HS_AWAITING = 3,
    DMP_HS_REFUSED = 4,
    DMP_HS_UNSUPPORTED = 5,
    DMP_HS_STALE = 6,
    DMP_HS_NOT_ACTIVE = 7,
    DMP_HS_NO_TRUST = 8,
    DMP_HS_CANDIDATE = 9,
    DMP_HS_COMMITTED = 10,
    DMP_HS_INVALID = 11,
    DMP_HS_EXPIRED = 12,
    DMP_HS_SERIAL = 13
} dmp_hs_status;

typedef enum dmp_hs_view {
    DMP_HS_VIEW_IDLE = 0,
    DMP_HS_VIEW_PAIRING_ALLOWED = 1,
    DMP_HS_VIEW_CANDIDATE = 2,
    DMP_HS_VIEW_AWAITING_VERIFICATION = 3,
    DMP_HS_VIEW_ENROLLED = 4,
    DMP_HS_VIEW_EXPIRED = 5,
    DMP_HS_VIEW_REJECTED = 6,
    DMP_HS_VIEW_ACTIVE = 7
} dmp_hs_view;

typedef struct dmp_hs_budget {
    uint32_t max_pending; /* Non-active in-progress handshakes; active associations are separate. */
    uint32_t max_scratch;
    uint32_t episode_attempts;
    uint64_t episode_deadline_ms;
    uint32_t episode_work;
    uint32_t episode_traffic;
    uint32_t restart_backoff_ms;
    uint32_t attempt_deadline_ms;
    uint32_t cached_responses;
    uint32_t global_work;
    uint32_t ingress_work;
    uint32_t later_episodes;
    uint32_t admit_burst;
    uint32_t admit_window_ms;
    uint32_t provisional_bytes;
    /* Zero selects the specified default 1024. Otherwise a power of two in
     * [64, DMP_REPLAY_WINDOW_MAX]. The default ceiling is 1024. A value above
     * that build ceiling is rejected even though SEC-1 allows up to 65536. */
    uint32_t replay_window;
    /* Zero selects the specified hard ceiling 65536. A larger value is rejected. */
    uint32_t failed_aead_limit;
    /* Zero selects the specified 24-hour lifetime. A shorter value is a local policy. */
    uint32_t association_lifetime_ms;
    /* No numeric default. Confirmation is refused until both are positive. */
    uint32_t confirmation_timeout_ms;
    uint32_t confirmation_attempts;
} dmp_hs_budget;

typedef struct dmp_hs_config {
    uint32_t namespace_id;
    uint32_t local_id;
    uint32_t peer_id;
    uint8_t profile_hash[32];
    uint8_t mode;
    uint8_t cipher;
    uint32_t key_hint;
    uint8_t psk[32];
    int has_psk;
    uint8_t local_static[32];
    int has_static;
    uint8_t pinned_remote[32];
    int has_pin;
    uint32_t permissions;
    int pairing_allowed;
    uint32_t next_rx_cid;
    /* Zero keeps FINISH/READY direct. A nonzero origin TTL emits routed
     * ROUTE=TO_NODE plus this endpoint's CONTEXT on those confirmations. */
    uint8_t confirmation_route_ttl;
    dmp_hs_budget budget;
} dmp_hs_config;

typedef struct dmp_hs_pin_record {
    uint32_t namespace_id;
    uint32_t local_id;
    uint32_t peer_id;
    uint8_t profile_hash[32];
    uint8_t remote_public[32];
    uint8_t handshake_hash[32];
    uint32_t permissions;
    uint8_t mode;
    uint8_t cipher;
} dmp_hs_pin_record;

typedef struct dmp_hs_ports {
    uint64_t (*now_ms)(void *ctx);
    /* Nonzero means the bytes must not be used. No fallback key is substituted. */
    int (*entropy)(void *ctx, uint8_t *bytes, size_t size);
    /* Nonzero means the pin was not stored. Does not activate an association. */
    int (*commit_pin)(void *ctx, const dmp_hs_pin_record *record);
    void *ctx;
} dmp_hs_ports;

typedef struct dmp_hs_ingress {
    const uint8_t *payload;
    size_t payload_len;
    uint32_t origin_id;
    uint32_t destination_id;
    uint32_t namespace_id;
    uint64_t context_epoch;
    uint32_t seq;
    int route_to_root;
    int route_broadcast;
    int partial;
} dmp_hs_ingress;

/* One deferred inbound flight within one attempt generation. */
typedef struct dmp_hs_completion {
    uint32_t attempt_index;
    uint8_t flight;
    uint64_t generation;
} dmp_hs_completion;

typedef struct dmp_hs_approval {
    uint64_t generation;
    uint8_t attempt_id[16];
    uint32_t initiator_id;
    uint32_t responder_id;
    uint8_t hash[32];
    int accept;
} dmp_hs_approval;

typedef struct dmp_hs_retained {
    uint32_t namespace_id;
    uint32_t origin_id;
    uint64_t epoch;
    uint32_t rx_cid;
    int draining;
} dmp_hs_retained;

/* Full protected core frame. Direct identity is resolved from these fields. */
typedef struct dmp_hs_protected {
    const uint8_t *frame;
    size_t frame_len;
    uint32_t origin_id;
    uint32_t destination_id;
    uint32_t namespace_id;
    uint64_t context_epoch;
} dmp_hs_protected;

typedef struct dmp_hs dmp_hs;
typedef struct dmp_hs_admission dmp_hs_admission;

/* Shared endpoint-owned SEC-1 admission limits. Zero limits are invalid. */
typedef struct dmp_hs_admission_limits {
    uint32_t max_pending;
    uint32_t max_scratch;
    uint32_t global_work;
    uint32_t ingress_work;
} dmp_hs_admission_limits;

/* Opaque token: callers may copy it, but only the exact live generation can
 * retain or release the resource it names. Calls are serialized by the owner. */
typedef struct dmp_hs_admission_token {
    uint32_t slot;
    uint64_t generation;
} dmp_hs_admission_token;

#define DMP_HS_TX_RESERVATION_MAX 4u
#define DMP_HS_CACHED_FRAGMENT_MAX 256u
typedef struct dmp_hs_tx_reservation {
    uint32_t count;
    dmp_hs_admission_token tokens[DMP_HS_TX_RESERVATION_MAX];
} dmp_hs_tx_reservation;

typedef struct dmp_hs_bootstrap_context {
    uint32_t namespace_id;
    uint32_t origin_id;
    uint32_t destination_id;
    uint64_t provisional_epoch;
    uint8_t route_ttl;
} dmp_hs_bootstrap_context;

/* The returned size includes fixed metadata and bounded token storage. The
 * caller supplies that many bytes aligned to alignof(max_align_t). */
size_t dmp_hs_admission_size(void);
dmp_hs_status dmp_hs_admission_init(dmp_hs_admission *admission,
                                    const dmp_hs_admission_limits *limits);
/* Retain creates a distinct releasable token for endpoint-owned records.
 * Release accepts only such retained tokens; dmp_hs owns its original token. */
dmp_hs_status dmp_hs_admission_retain(dmp_hs_admission *admission,
                                      dmp_hs_admission_token token,
                                      dmp_hs_admission_token *retained_token);
dmp_hs_status dmp_hs_admission_release(dmp_hs_admission *admission,
                                       dmp_hs_admission_token token);
/* Retain pending/CID/key admission resources before async transport use.
 * Release the returned set only after the transport's terminal callback. */
dmp_hs_status dmp_hs_retain_tx_reservation(const dmp_hs *hs,
                                           uint32_t attempt_index,
                                           dmp_hs_tx_reservation *reservation);
dmp_hs_status dmp_hs_release_tx_reservation(dmp_hs *hs,
                                            dmp_hs_tx_reservation *reservation);
/* Retain the active association's CID and both directional epoch keys until
 * its endpoint identity context and all retained work have retired. */
dmp_hs_status dmp_hs_retain_association_reservation(
    const dmp_hs *hs, uint32_t attempt_index,
    dmp_hs_tx_reservation *reservation);

/* Allocate the size returned by the linked variant, aligned to max_align_t. */
size_t dmp_hs_size(void);
size_t dmp_hs_attempt_size(void);
uint32_t dmp_hs_replay_width(const dmp_hs *hs);
uint32_t dmp_hs_remote_rx_cid(const dmp_hs *hs, uint32_t attempt_index);
/* Shared-admission-only builds return DMP_HS_UNSUPPORTED without mutation. */
dmp_hs_status dmp_hs_init(dmp_hs *hs, dmp_provider *provider,
                          const dmp_hs_config *config, const dmp_hs_ports *ports);
/* Multi-peer endpoints must pass the same initialized owner to every peer.
 * The caller keeps it initialized until all peers are cleaned up and all
 * retained reservations are released. */
dmp_hs_status dmp_hs_init_shared(dmp_hs *hs, dmp_provider *provider,
                                 const dmp_hs_config *config, const dmp_hs_ports *ports,
                                 dmp_hs_admission *admission);
int dmp_hs_uses_admission(const dmp_hs *hs, const dmp_hs_admission *admission);
void dmp_hs_cleanup(dmp_hs *hs);
/* Draw cryptographic randomness from the same configured entropy port used by
 * SEC-1 handshakes. Failure wipes the requested output and never substitutes a
 * fallback source. */
dmp_hs_status dmp_hs_entropy(dmp_hs *hs, uint8_t *bytes, size_t size);

dmp_hs_status dmp_hs_begin_episode(dmp_hs *hs);
dmp_hs_status dmp_hs_schedule(dmp_hs *hs, uint32_t *attempt_index);
dmp_hs_status dmp_hs_offer(dmp_hs *hs, const dmp_hs_ingress *ingress,
                           dmp_hs_completion *completion);
/* Only the currently awaited flight's completion can advance the attempt. */
dmp_hs_status dmp_hs_accept(dmp_hs *hs, const dmp_hs_completion *completion);
dmp_hs_status dmp_hs_cancel(dmp_hs *hs, uint32_t attempt_index);
dmp_hs_status dmp_hs_poll(dmp_hs *hs, uint32_t *attempt_index);
dmp_hs_status dmp_hs_retransmit(dmp_hs *hs, uint32_t attempt_index);
/* A cached flight has one handshake-owned send permit per initial flight or
 * successful retransmit request. All fragments share that permit. A pre-accept
 * binding rejection can return an unused retransmit permit; accepted traffic
 * consumes it even when its terminal result is uncertain. */
dmp_hs_status dmp_hs_cached_flight_tx_check(dmp_hs *hs, uint32_t attempt_index,
                                             uint32_t fragment_count,
                                             uint32_t fragment_index);
dmp_hs_status dmp_hs_cached_flight_tx_accept(dmp_hs *hs, uint32_t attempt_index,
                                              uint32_t fragment_count,
                                              uint32_t fragment_index);
dmp_hs_status dmp_hs_cached_flight_tx_reject(dmp_hs *hs, uint32_t attempt_index);
dmp_hs_status dmp_hs_approve(dmp_hs *hs, uint32_t attempt_index,
                             const dmp_hs_approval *approval);
dmp_hs_status dmp_hs_send_application(const dmp_hs *hs, uint32_t attempt_index);
dmp_hs_status dmp_hs_confirm(dmp_hs *hs, uint32_t attempt_index);
dmp_hs_status dmp_hs_offer_protected(dmp_hs *hs, const dmp_hs_protected *frame);
dmp_hs_status dmp_hs_emit_application(dmp_hs *hs, uint32_t attempt_index, const uint8_t *plain,
                                      size_t plain_len);
/* Same P14 cipher, AAD, PN and replay window as FINISH/READY. Caller owns
 * the output. Does not allocate and does not hash an epoch. Inactive
 * associations are refused. Plaintext above the P14 record bound is refused. */
dmp_hs_status dmp_hs_seal_logical(dmp_hs *hs, uint32_t attempt_index, const dmp_frame_spec *logical,
                                  uint8_t *out, size_t cap, size_t *written);
/* Decrypt one record for the named attempt. A bad tag does not mark the PN.
 * Cross-attempt and inactive frames are not accepted. Does not allocate. */
dmp_hs_status dmp_hs_open_logical(dmp_hs *hs, uint32_t attempt_index, const dmp_hs_protected *incoming,
                                  uint8_t *plain, size_t plain_cap, size_t *plain_len,
                                  dmp_frame_view *view);
/* Endpoint fast path. view must be the result of successful dmp_core_parse
 * on incoming's exact immutable bytes. On success the payload points to plain. */
dmp_hs_status dmp_hs_open_logical_view(dmp_hs *hs, uint32_t attempt_index,
                                       const dmp_hs_protected *incoming, uint8_t *plain,
                                       size_t plain_cap, size_t *plain_len, dmp_frame_view *view);
int dmp_hs_traffic_identity(const dmp_hs *hs, uint32_t attempt_index, uint32_t *namespace_id,
                            uint32_t *local_id, uint32_t *peer_id, uint64_t *local_epoch,
                            uint64_t *peer_epoch);
dmp_hs_status dmp_hs_retain_association(dmp_hs *hs, const dmp_hs_retained *retained);
/* Return borrowed owner tokens. Endpoint records must call retain() for their
 * own releasable reference before keeping a token across owner cleanup. */
dmp_hs_status dmp_hs_association_tokens(const dmp_hs *hs, uint32_t attempt_index,
                                         dmp_hs_admission_token *cid,
                                         dmp_hs_admission_token *initiator_key,
                                         dmp_hs_admission_token *responder_key);

int dmp_hs_association_active(const dmp_hs *hs);
dmp_hs_view dmp_hs_view_of(const dmp_hs *hs, uint32_t attempt_index);
uint64_t dmp_hs_generation(const dmp_hs *hs, uint32_t attempt_index);
uint64_t dmp_hs_deadline(const dmp_hs *hs, uint32_t attempt_index);
uint32_t dmp_hs_noise_writes(const dmp_hs *hs, uint32_t attempt_index);
uint32_t dmp_hs_noise_reads(const dmp_hs *hs, uint32_t attempt_index);
uint32_t dmp_hs_total_reads(const dmp_hs *hs);
uint32_t dmp_hs_global_work(const dmp_hs *hs);
uint32_t dmp_hs_episode_attempts_used(const dmp_hs *hs);
uint32_t dmp_hs_episode_work(const dmp_hs *hs);
uint32_t dmp_hs_rx_cid(const dmp_hs *hs, uint32_t attempt_index);
uint32_t dmp_hs_retransmits(const dmp_hs *hs, uint32_t attempt_index);
int dmp_hs_enrolled(const dmp_hs *hs, uint32_t attempt_index);
int dmp_hs_candidate(const dmp_hs *hs, uint32_t attempt_index);
int dmp_hs_terminal(const dmp_hs *hs, uint32_t attempt_index);
int dmp_hs_secrets_wiped(const dmp_hs *hs, uint32_t attempt_index);
int dmp_hs_retained_alive(const dmp_hs *hs, uint32_t index);
const uint8_t *dmp_hs_cached_flight(const dmp_hs *hs, uint32_t attempt_index,
                                    size_t *length);
const uint8_t *dmp_hs_protected_frame(const dmp_hs *hs, uint32_t attempt_index, size_t *length);
#if DMP_ENABLE_TEST_APIS
int dmp_hs_copy_accepted(const dmp_hs *hs, uint32_t attempt_index, uint8_t *out, size_t cap,
                         size_t *length);
#endif
uint32_t dmp_hs_failed_aead(const dmp_hs *hs, uint32_t attempt_index);
uint64_t dmp_hs_next_pn(const dmp_hs *hs, uint32_t attempt_index);
int dmp_hs_copy_attempt_id(const dmp_hs *hs, uint32_t attempt_index, uint8_t id[16]);
int dmp_hs_copy_hash(const dmp_hs *hs, uint32_t attempt_index, uint8_t hash[32]);
bool dmp_hs_profile_matches(const dmp_hs *hs, uint32_t attempt_index, const uint8_t digest[32]);
bool dmp_hs_awaiting_ready(const dmp_hs *hs, uint32_t attempt_index);
/* Only the endpoint calls this after open_logical and profile preflight. */
dmp_hs_status dmp_hs_accept_implicit_ready(dmp_hs *hs, uint32_t attempt_index);
int dmp_hs_epochs(const dmp_hs *hs, uint32_t attempt_index, uint64_t *initiator_epoch,
                  uint64_t *responder_epoch);
uint64_t dmp_hs_boot_epoch(const dmp_hs *hs, uint32_t attempt_index);
int dmp_hs_bootstrap_context_of(const dmp_hs *hs, uint32_t attempt_index,
                               dmp_hs_bootstrap_context *context);
uint8_t dmp_hs_expect_flight(const dmp_hs *hs, uint32_t attempt_index);
int dmp_hs_copy_partial(const dmp_hs *hs, uint8_t *out, size_t cap, size_t *length);
/* Current non-active handshake count used against budget.max_pending. */
uint32_t dmp_hs_pending(const dmp_hs *hs);

#ifdef __cplusplus
}
#endif

#endif
