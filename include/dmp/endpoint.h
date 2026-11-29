#ifndef DMP_ENDPOINT_H
#define DMP_ENDPOINT_H

#include "dmp/reassembly.h"
#include "dmp/reliability.h"
#include "dmp/stream.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Direct endpoint. Composes the identity, reliability, reassembly and Stream R
 * engines in src/. Payload bytes stay opaque. SAMPLE-1 layout is an application
 * codec outside libdmp. No heap and no JSON parsing.
 *
 * security == 0 is the plaintext path. security == 1 delivers application
 * traffic only after dmp_endpoint_bind and association activation. Protection
 * is the existing P14 record path; this module does not open a second
 * handshake, cipher, or KDF. Receive does not allocate for epoch hashing.
 * A secured principal may send only the actions in the installed grant table.
 * Service 0 control permission does not grant an application service.
 * Rotation keeps one draining association and admits new messages only on an
 * activated replacement. An in-flight message stays on the association that
 * admitted it. The object must not be moved after a successful init. Calls
 * are serialized. */

struct dmp_hs;
struct dmp_hs_admission;

typedef enum {
    DMP_ENDPOINT_REQUEST = 1,
    DMP_ENDPOINT_RESULT = 2, /* Terminal RSP, including application-defined STATUS. */
    DMP_ENDPOINT_ASSEMBLED = 4,
    /* Local reliable REQ ended without a result. possibly-sent is unknown. */
    DMP_ENDPOINT_UNKNOWN = 5,
    /* Local reliable REQ ended before any byte of any attempt could have
     * reached the peer. Empty body. Carries that request's own key. Makes
     * no claim about remote cancellation. */
    DMP_ENDPOINT_LOCAL_UNSENT = 6,
    /* Locally accepted complete DATA, regardless of geometry or ACK mode. */
    DMP_ENDPOINT_DATA = 7,
    /* Peer receipt for locally submitted acknowledged DATA. */
    DMP_ENDPOINT_DATA_DELIVERED = 8,
    DMP_ENDPOINT_DATA_UNKNOWN = 9,
    DMP_ENDPOINT_DATA_LOCAL_UNSENT = 10,
    DMP_ENDPOINT_DATA_RELEASED = 11,
    DMP_ENDPOINT_DATA_CREDIT = 12,
    /* A best-effort DATA submission exceeded its adapter settlement bound.
     * Identifies the original transfer. The adapter still owns the frame. */
    DMP_ENDPOINT_DATA_SETTLEMENT_OVERDUE = 13,
    DMP_ENDPOINT_APPLICATION_ERROR = 14, /* Terminal application ERR, STATUS >= 64. */
    DMP_ENDPOINT_REJECTED = 15           /* Protocol rejection ERR, STATUS 1..7. */
} dmp_endpoint_event;

typedef enum {
    DMP_DATA_LOCAL_COMPLETE = 0,
    DMP_DATA_LOCAL_UNSENT,
    DMP_DATA_LOCAL_UNCERTAIN
} dmp_data_local_outcome;

typedef struct {
    dmp_endpoint_event event;
    dmp_peer_handle peer;
    dmp_identity_handle association;
    dmp_reliability_handle request;
    uint32_t service_id;
    uint32_t wire_status;
    dmp_data_local_outcome data_local_outcome;
    /* Peer source for REQUEST, RESULT, APPLICATION_ERROR and DATA. Own
     * request key for REJECTED, UNKNOWN and LOCAL_UNSENT. */
    dmp_message_key source;
    /* Borrows the input packet, decoder, opened plaintext or assembly
     * until this callback returns. Copy the bytes here to retain them. */
    dmp_bytes payload;
} dmp_endpoint_notice;

/* Synchronous, serialized, and must not reenter the endpoint. */
typedef void (*dmp_endpoint_notice_fn)(void *user, const dmp_endpoint_notice *notice);

/* Optional application policy for authenticated, unfragmented requests and
 * complete reassembled requests. Return 0 to accept or STATUS 1..7 to retain
 * a protocol rejection before reliability accepts the request. The frame is
 * the logical request view and plaintext borrows endpoint storage until the
 * callback returns. This callback must be deterministic and must not reenter
 * the endpoint. */
typedef uint32_t (*dmp_endpoint_request_validate_fn)(void *user,
                                                     const dmp_frame_view *frame,
                                                     uint32_t service_id,
                                                     dmp_bytes plaintext);

/* Optional schema check for the first correlated application result on a
 * non-control service: reliable RSP or reliable ERR with STATUS >=64. Run
 * after integrity/authentication, authorization and complete reassembly, before
 * accepting the result or sending its receipt. Zero silently drops the result
 * and leaves a pending request active. A first late result can also reach this
 * callback after UNKNOWN while its correlation is retained. Keep any schema
 * information needed to validate that result if it should receive a receipt.
 * Protocol rejections and accepted result duplicates bypass this check.
 * The frame view and plaintext are borrowed for
 * the call. The view's fields and payload describe the complete logical result;
 * its raw frame spans can still refer to the completing fragment. This callback
 * shares validate_request_user and must be deterministic, side-effect-free
 * and non-reentrant. */
typedef int (*dmp_endpoint_result_validate_fn)(void *user, const dmp_frame_view *frame,
                                               uint32_t service_id, dmp_bytes plaintext);

/* Serialized pre-acceptance DATA validation. Return true for the complete
 * payload. It borrows the bytes for this call and must not reenter. */
typedef bool (*dmp_endpoint_data_validate_fn)(void *user, uint32_t service_id,
                                              dmp_message_key source, dmp_bytes plaintext);
typedef dmp_time_ms (*dmp_endpoint_now_fn)(void *user);

typedef enum {
    /* Zero preserves existing callers and the Stream R byte-stream binding. */
    DMP_ENDPOINT_FRAMING_STREAM_R = 0,
    /* The transport carries exactly one complete decoded DMP Core frame. */
    DMP_ENDPOINT_FRAMING_PACKET = 1
} dmp_endpoint_framing_mode;

/* Every buffer and peer-state slot is caller-owned for the whole endpoint
 * lifetime. peer_state_capacity must cover profile.peers; the endpoint
 * revalidates the profile before initializing those slots. Other slot counts
 * must cover the admitted profile. The endpoint uses two identity slots per
 * admitted peer. It initializes and accesses only the admitted prefix of each
 * slot array. Extra backing bytes do not raise quotas.
 * fragment_message holds one maximum admitted best-effort DATA payload per
 * peer. fragment_frame holds one decoded Core frame whenever any service
 * admits best-effort DATA or uses SELECTIVE-32. In Stream R mode, stream_tx
 * holds one encoded frame (encoded_mtu), stream_rx holds one encoded candidate
 * per peer, and the one-byte open delimiter is submitted once per peer before
 * its first DMP frame. Packet mode sends decoded Core frames directly and does
 * not require either stream buffer. */
typedef struct {
    const dmp_admitted_profile *profile;
    /* Immutable generated authority for a separately supplied typed input.
     * Omit when profile itself points to the validated generated input. */
    const dmp_config *profile_authority;
    dmp_endpoint_framing_mode framing_mode;
    struct dmp_endpoint_peer_state *peer_states;
    size_t peer_state_capacity;
    dmp_identity_slot *identity_slots;
    size_t identity_capacity;
    dmp_identity_context_config context;
    dmp_transport *transport;
    dmp_endpoint_notice_fn notice;
    void *notice_user;
    dmp_endpoint_request_validate_fn validate_request;
    void *validate_request_user;
    dmp_endpoint_result_validate_fn validate_result;
    dmp_endpoint_data_validate_fn validate_data;
    void *validate_data_user;
    dmp_endpoint_now_fn read_time;
    void *read_time_user;
    /* Immutable role-specific deployment maximum, valid for the endpoint
     * lifetime. SEC-1 live grants are checked against this table. NONE uses
     * the table directly for its configured peers. */
    const struct dmp_endpoint_grant *maximum_grants;
    size_t maximum_grant_count;
    /* Caller-owned, writable storage from malloc or an equivalent allocator.
     * Dedicate it to one endpoint and keep it alive while the endpoint or
     * any borrowing handshake manager uses it. Required for SEC-1 multi-peer
     * endpoints and optional for a single SEC-1 peer. Use
     * dmp_endpoint_handshake_admission_size() for the minimum capacity in
     * bytes and dmp_endpoint_handshake_admission_alignment() for the required
     * alignment. Before writing to the arena, init rejects insufficient
     * capacity or misalignment with DMP_UNSUPPORTED when required and
     * DMP_INVALID_ARGUMENT when optional. On a secured multi-peer endpoint,
     * all handshakes must use the shared owner. */
    void *handshake_admission;
    size_t handshake_admission_capacity;
    uint32_t handshake_max_pending;
    uint32_t handshake_max_scratch;
    uint32_t handshake_global_work;
    uint32_t handshake_ingress_work;
    dmp_reliability_sender_slot *senders;
    size_t sender_capacity;
    uint8_t *sender_payload;
    size_t sender_payload_capacity;
    dmp_reliability_result_slot *results;
    size_t result_capacity;
    uint8_t *result_payload;
    size_t result_payload_capacity;
    dmp_reliability_history_slot *history;
    size_t history_capacity;
    dmp_reliability_correlation_slot *correlations;
    size_t correlation_capacity;
    uint8_t *history_metadata;
    size_t history_metadata_capacity;
    uint8_t *correlation_metadata;
    size_t correlation_metadata_capacity;
    dmp_reliability_adapter_slot *adapters;
    size_t adapter_capacity;
    uint8_t *frames;
    size_t frame_capacity;
    dmp_reassembly_slot *assemblies;
    size_t assembly_capacity;
    dmp_reassembly_tombstone *tombstones;
    size_t tombstone_capacity;
    dmp_reassembly_completion *data_completions;
    size_t data_completion_capacity;
    struct dmp_endpoint_freshness_slot *freshness_slots;
    size_t freshness_capacity;
    uint8_t *assembly_payload;
    size_t assembly_payload_capacity;
    uint8_t *assembly_metadata;
    size_t assembly_metadata_capacity;
    uint8_t *fragment_message;
    size_t fragment_message_capacity;
    uint8_t *fragment_frame;
    size_t fragment_frame_capacity;
    uint8_t *stream_tx;
    size_t stream_tx_capacity;
    uint8_t *stream_rx;
    size_t stream_rx_capacity;
} dmp_endpoint_storage;

enum {
    DMP_ENDPOINT_GRANT_MAX = 8,
    /* Agreed service actions. A control bit on service 0 does not imply these. */
    DMP_ENDPOINT_PERMIT_REQ = 1u,
    DMP_ENDPOINT_PERMIT_RESULT = 2u,
    DMP_ENDPOINT_PERMIT_DATA = 4u,
    DMP_ENDPOINT_PERMIT_CONTROL = 8u
};

/* principal is the configured node id, authenticated when using SEC-1.
 * permit is the action mask above.
 * The same table is the send policy for the local id and the receive policy
 * for the peer id. Payload bytes are not inspected. */
typedef struct dmp_endpoint_grant {
    uint32_t principal;
    uint32_t service_id;
    uint32_t permit;
} dmp_endpoint_grant;

typedef struct dmp_endpoint_freshness_slot {
    dmp_peer_handle peer;
    uint8_t token[16];
    dmp_time_ms expires_at;
    dmp_time_ms record_until;
    uint64_t peer_epoch;
    uint64_t result_generation;
    uint32_t principal;
    uint32_t attempt;
    uint32_t bound_seq;
    uint32_t service_id;
    uint32_t result_slot;
    uint32_t granted_lifetime_ms;
    uint32_t grant_request_seq;
    uint32_t grant_request_lifetime_ms;
    uint8_t state;
    uint8_t grant_request_live;
} dmp_endpoint_freshness_slot;

typedef struct {
    dmp_message_key source;
    dmp_identity_handle context;
    uint64_t generation;
    dmp_time_ms deadline;
    dmp_time_ms retry_at;
    uint32_t service;
    uint32_t length;
    uint32_t count;
    uint32_t index;
    uint32_t attempts;
    bool live;
    bool tx_live;
    bool stop;
    bool possibly_sent;
} dmp_endpoint_unack_data;

enum {
    DMP_ENDPOINT_FRESHNESS_EMPTY = 0,
    DMP_ENDPOINT_FRESHNESS_RESERVED = 1,
    DMP_ENDPOINT_FRESHNESS_ISSUED = 2,
    DMP_ENDPOINT_FRESHNESS_BOUND = 3,
    DMP_ENDPOINT_FRESHNESS_CONSUMED = 4
};

/* Peer-owned state within one shared endpoint. Reliability, reassembly,
 * identity, adapter and outer transport arenas remain endpoint-wide. */
typedef struct dmp_endpoint_peer_state {
    dmp_peer_handle handle;
    dmp_identity_handle context;
    struct dmp_hs *association;
    dmp_stream_decoder decoder;
    dmp_reliability_handle pending_grant_request;
    dmp_message_key prepared_grant_key;
    dmp_endpoint_unack_data data;
    dmp_message_origin retired_none_peer;
    dmp_identity_handle drain_context;
    uint64_t drain_not_after;
    uint64_t drain_local_epoch;
    uint64_t drain_peer_epoch;
    uint32_t association_attempt;
    uint32_t drain_attempt;
    uint32_t drain_ms;
    uint32_t pending_grant_slot;
    uint32_t association_reservation_slots[3];
    uint64_t association_reservation_generations[3];
    uint32_t drain_reservation_slots[3];
    uint64_t drain_reservation_generations[3];
    uint8_t encode_freshness_token[16];
    dmp_endpoint_grant grants[DMP_ENDPOINT_GRANT_MAX];
    uint8_t encode_freshness_live;
    uint8_t association_bound;
    uint8_t grants_set;
    uint8_t grant_count;
    uint8_t revoked;
    uint8_t drain_live;
    uint8_t prepared_grant_live;
    uint8_t pending_grant_live;
    uint8_t sync_pending;
    uint8_t sync_tx;
    uint8_t context_owned;
    uint8_t association_reservation_live;
    uint8_t drain_reservation_live;
    uint8_t live;
    uint8_t retirement_requested;
} dmp_endpoint_peer_state;

typedef struct {
    uint8_t kind;
    uint8_t context_retained;
    bool data_settlement_reported;
    dmp_peer_handle peer;
    dmp_identity_handle context;
    dmp_tx_token outer_token;
    dmp_tx_token inner_token;
    union {
        struct {
            dmp_tx_complete_fn complete;
            void *owner;
        } reliability;
        dmp_time_ms data_settle_by;
    } completion;
} dmp_endpoint_tx;

typedef struct {
    dmp_reliability reliability;
    dmp_reassembly reassembly;
    dmp_identity_table identity;
    struct dmp_hs_admission *handshake_admission;
    dmp_admitted_profile profile;
    dmp_transport outer;
    dmp_transport inner;
    dmp_endpoint_notice_fn notice;
    void *notice_user;
    dmp_endpoint_request_validate_fn validate_request;
    void *validate_request_user;
    dmp_endpoint_result_validate_fn validate_result;
    dmp_endpoint_storage mem;
    dmp_endpoint_peer_state *peers;
    uint32_t active_peer_slot;
    uint32_t peer_count;
    dmp_endpoint_tx tx;
    uint64_t tx_generation;
    uint64_t accepted_tx_generation;
    size_t stream_rx_stride;
    size_t data_best_effort_stride;
    uint32_t poll_peer_cursor;
    uint8_t wire_busy;
    bool data_credit_pending;
    uint8_t initialized;
    uint8_t ext_scratch[DMP_MAX_HEADER_BYTES];
} dmp_endpoint;

/* Byte size and alignment required for caller-owned SEC-1 handshake admission
 * storage in this build. Both return zero in a NONE-only build. */
size_t dmp_endpoint_handshake_admission_size(void);
size_t dmp_endpoint_handshake_admission_alignment(void);

/* In Stream R mode, profile.frame_tx_ms and profile.record_margin_ms must be
 * nonzero. The endpoint derives each decoder's fixed partial-candidate timeout
 * as frame_tx_ms + max(forward_delay_ms, return_delay_ms) + record_margin_ms;
 * collect_ms remains the independent application collection bound. `now` is
 * the first monotonic time the decoder may observe. Failure leaves *endpoint
 * uninitialized only when the caller zeros it before retry; a context may
 * already be open in the caller table. */
dmp_status dmp_endpoint_init(dmp_endpoint *endpoint, const dmp_endpoint_storage *storage,
                             dmp_time_ms now);

/* Convenience APIs with an explicitly peer-addressed counterpart always
 * address the initial peer handle (slot 0, generation 1). After a NONE peer
 * replacement, use the returned handle with the peer-addressed APIs. Bind
 * queued receive bytes and delayed work to the generation that owns them. */

/* Attach one real handshake attempt. Requires security == 1 and a hashed
 * attempt whose namespace and node ids match the open context. Activation is
 * separate: application send and receive fail until that attempt is active. */
dmp_status dmp_endpoint_bind(dmp_endpoint *endpoint, struct dmp_hs *handshake,
                             uint32_t attempt_index);
/* Add an explicitly addressed peer context. SEC-1 can authenticate its remote
 * principal; NONE records configured identity only. The context must use the
 * profile namespace and one of its local endpoint node IDs. */
dmp_status dmp_endpoint_add_peer(dmp_endpoint *endpoint,
                                 const dmp_identity_context_config *context,
                                 dmp_time_ms now, dmp_peer_handle *out);
/* Explicitly replace a NONE peer's configured identity. The call revokes the
 * old generation and cancels unresolved operations using the normal endpoint
 * ownership rules. If retained work occupies every usable identity slot,
 * DMP_BUSY leaves the current peer active. Poll until a slot can be reused,
 * then retry with the same handle and replacement context. If an accepted
 * transport send delays retirement after revocation starts, the call also
 * returns DMP_BUSY. In that case retry after its terminal callback. On
 * success, out receives the new handle.
 * This never adopts an epoch from received traffic and is unavailable to SEC-1. */
dmp_status dmp_endpoint_replace_none_peer_context(
    dmp_endpoint *endpoint, dmp_peer_handle peer,
    const dmp_identity_context_config *context, dmp_time_ms now,
    dmp_peer_handle *out);
struct dmp_hs_admission *dmp_endpoint_handshake_admission(dmp_endpoint *endpoint);
dmp_status dmp_endpoint_bind_peer(dmp_endpoint *endpoint, dmp_peer_handle peer,
                                  struct dmp_hs *handshake, uint32_t attempt_index);

/* Replace any previous table. count 0 installs an empty policy. A secured
 * endpoint with no table admits no application action. Plaintext ignores it.
 * More than DMP_ENDPOINT_GRANT_MAX grants are refused and the previous table
 * is left unchanged. */
dmp_status dmp_endpoint_set_grants(dmp_endpoint *endpoint, const dmp_endpoint_grant *grants,
                                   size_t count);
dmp_status dmp_endpoint_set_peer_grants(dmp_endpoint *endpoint, dmp_peer_handle peer,
                                         const dmp_endpoint_grant *grants, size_t count);

/* Explicit drain bound from the deployment. Zero expires the old association
 * at the rotation instant. The original send and result deadlines are not
 * moved. An operation whose deadline passes this bound is canceled locally. */
dmp_status dmp_endpoint_set_drain_ms(dmp_endpoint *endpoint, uint32_t drain_ms);
dmp_status dmp_endpoint_set_peer_drain_ms(dmp_endpoint *endpoint, dmp_peer_handle peer,
                                          uint32_t drain_ms);

/* Move new messages to attempt_index only after that attempt is active.
 * The previous association drains until min(now + drain_ms, its own seal
 * lifetime). A second identity slot is required; a full table refuses the
 * switch and leaves the current association in place. An inactive attempt
 * does not become the send association. */
dmp_status dmp_endpoint_rotate(dmp_endpoint *endpoint, uint32_t attempt_index, dmp_time_ms now);
dmp_status dmp_endpoint_rotate_peer(dmp_endpoint *endpoint, dmp_peer_handle peer,
                                    uint32_t attempt_index, dmp_time_ms now);

/* Local revocation. Destroys the bound and draining associations and reports
 * unresolved outbound requests/data with their unknown or locally-unsent
 * outcomes. No received frame calls this. */
dmp_status dmp_endpoint_revoke(dmp_endpoint *endpoint, dmp_time_ms now);
dmp_status dmp_endpoint_revoke_peer(dmp_endpoint *endpoint, dmp_peer_handle peer,
                                    dmp_time_ms now);
/* Returns the active context handle for SEC-1 only after handshake activation;
 * for NONE it returns the explicitly configured context identity and asserts
 * no cryptographic authentication. */
dmp_status dmp_endpoint_peer_association(dmp_endpoint *endpoint, dmp_peer_handle peer,
                                         dmp_identity_handle *association);
/* After revocation, returns DMP_BUSY while an accepted outer transport send for this
 * generation still awaits its terminal callback. DMP_OK means no such send can emit later;
 * completed replay/cache references may still retain the peer slot. DMP_STALE_HANDLE means
 * the generation has already been retired. */
dmp_status dmp_endpoint_peer_fence_status(dmp_endpoint *endpoint, dmp_peer_handle peer);
/* Accepts a live current or draining association for a local identity. Any
 * application-level epochs and policy are owned by the application adapter. */
dmp_status dmp_endpoint_validate_association(const dmp_endpoint *endpoint,
                                             dmp_identity_handle association,
                                             uint32_t namespace_id, uint32_t origin_id);

/* Submit a reliable REQ with a payload that fits the admitted frame or fragment
 * geometry. DMP_OK copies the payload and assigns a handle. Each admitted REQ
 * produces one terminal notice with that handle, peer generation and service:
 * RESULT, APPLICATION_ERROR, REJECTED, UNKNOWN or LOCAL_UNSENT. Remote outcomes
 * preserve wire_status. RESULT and APPLICATION_ERROR borrow the result body;
 * the other outcomes have an empty payload. ACK receipts and late results
 * do not produce a terminal notice. Local outcomes may wait for a pending
 * transport completion. A failed submit creates no request or notice. */
dmp_status dmp_endpoint_submit_req(dmp_endpoint *endpoint, uint32_t service_id,
                                   dmp_bytes payload, dmp_time_ms now,
                                   dmp_reliability_handle *out);
dmp_status dmp_endpoint_submit_req_to(dmp_endpoint *endpoint, dmp_peer_handle peer,
                                      uint32_t service_id, dmp_bytes payload,
                                      dmp_time_ms now, dmp_reliability_handle *out);
/* Freshness-bearing variant of the same reliable REQ. token must be 16 bytes. */
dmp_status dmp_endpoint_submit_req_fresh(dmp_endpoint *endpoint, uint32_t service_id,
                                         dmp_bytes payload, dmp_bytes token,
                                         dmp_time_ms now,
                                         dmp_reliability_handle *out);
dmp_status dmp_endpoint_submit_req_fresh_to(dmp_endpoint *endpoint, dmp_peer_handle peer,
                                            uint32_t service_id, dmp_bytes payload,
                                            dmp_bytes token, dmp_time_ms now,
                                            dmp_reliability_handle *out);
/* Unified DATA delivery. The whole payload is copied only on acceptance.
 * A terminal DATA_RELEASED notice returns the transfer's credit. The token is
 * empty unless the service requires S7 (16 bytes, acknowledged DATA only). */
dmp_status dmp_endpoint_submit_data(dmp_endpoint *endpoint, uint32_t service_id,
                                    bool acknowledged, dmp_bytes payload, dmp_bytes token,
                                    dmp_time_ms now,
                                    dmp_reliability_handle *out);
dmp_status dmp_endpoint_submit_data_to(dmp_endpoint *endpoint, dmp_peer_handle peer,
                                       uint32_t service_id, bool acknowledged, dmp_bytes payload,
                                       dmp_bytes token, dmp_time_ms now,
                                       dmp_reliability_handle *out);
/* Read-only availability of this peer's best-effort DATA staging credit. */
bool dmp_endpoint_best_effort_available(const dmp_endpoint *endpoint, dmp_peer_handle peer);
dmp_status dmp_endpoint_submit_event(dmp_endpoint *endpoint, uint32_t service_id,
                                     dmp_bytes payload, dmp_bytes token,
                                     dmp_time_ms now,
                                     dmp_reliability_handle *out);
dmp_status dmp_endpoint_submit_event_to(dmp_endpoint *endpoint, dmp_peer_handle peer,
                                        uint32_t service_id, dmp_bytes payload,
                                        dmp_bytes token, dmp_time_ms now,
                                        dmp_reliability_handle *out);

/* RSP, or terminal application ERR when application_err is true and
 * wire_status >= 64. Payload is copied on success. */
dmp_status dmp_endpoint_complete(dmp_endpoint *endpoint, dmp_reliability_handle request,
                                 bool application_err, uint32_t wire_status,
                                 dmp_bytes payload, dmp_time_ms now);
/* Discard an app-held request after its peer association has closed or expired.
 * No wire result is sent; active or still-draining requests return DMP_BUSY. */
dmp_status dmp_endpoint_abandon_request(dmp_endpoint *endpoint,
                                        dmp_reliability_handle request,
                                        dmp_time_ms now);

dmp_status dmp_endpoint_poll(dmp_endpoint *endpoint, dmp_time_ms now);

/* One direction of a Stream R byte stream. Complete candidates are processed
 * in order, including after a discarded envelope or rejected Core record.
 * The return value is the first such error in this call, otherwise the last
 * complete Core record's status (DMP_OK, DMP_INCOMPLETE or DMP_DUPLICATE), or
 * DMP_OK when no complete record or error was seen. A terminal decoder error
 * stops processing and takes precedence. A route error takes precedence if
 * the addressed peer cannot be selected initially or while input remains.
 * Callbacks for accepted records may already have run when an error is
 * returned. Keep input readable and unchanged until return. After a recoverable
 * record error, advance to new stream bytes as after success.
 * A full reassembly quota refuses a new assembly without
 * evicting an existing one. A DATA terminal fence can outlive its payload slot. */
dmp_status dmp_endpoint_rx(dmp_endpoint *endpoint, dmp_bytes input, dmp_time_ms now);
dmp_status dmp_endpoint_rx_from(dmp_endpoint *endpoint, dmp_peer_handle peer,
                                 dmp_bytes input, dmp_time_ms now);
/* One complete decoded DMP Core frame from a packet transport. This API and
 * rx_packet_from are available only when framing_mode is PACKET. Keep the
 * packet readable and unchanged until the call returns. */
dmp_status dmp_endpoint_rx_packet(dmp_endpoint *endpoint, dmp_bytes frame,
                                  dmp_time_ms now);
dmp_status dmp_endpoint_rx_packet_from(dmp_endpoint *endpoint, dmp_peer_handle peer,
                                       dmp_bytes frame, dmp_time_ms now);

#ifdef __cplusplus
}
#endif
#endif
