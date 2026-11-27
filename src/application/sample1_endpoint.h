#ifndef DMP_APPLICATION_SAMPLE1_ENDPOINT_H
#define DMP_APPLICATION_SAMPLE1_ENDPOINT_H

#include "dmp/endpoint.h"
#include "sample1_epoch_owner.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    void *user;
    bool (*try_enter)(void *user);
    void (*leave)(void *user);
    dmp_sample1_port_result (*reserve_next)(void *user,
                                            dmp_sample1_principal principal,
                                            bool *has_previous,
                                            uint64_t *previous_epoch,
                                            uint64_t *reserved_epoch);
    /* Optional coalescible wake-up. Schedule a later serialized flush; this
     * hook can run in an endpoint notice and must not reenter either owner. */
    void (*schedule_flush)(void *user);
} dmp_sample1_endpoint_hooks;

typedef struct {
    dmp_peer_handle peer;
    dmp_identity_handle active_association;
    dmp_identity_handle draining_association;
    uint64_t active_epoch;
    uint64_t draining_epoch;
    uint64_t publication_generation;
    uint32_t publication_slot;
    uint32_t last_admitted_index;
    uint8_t live;
    uint8_t release_pending;
    uint8_t retry_unsent;
    uint8_t release_unsent;
} dmp_sample1_peer_epoch;

typedef struct {
    dmp_reliability_handle request_handle;
    dmp_identity_handle association;
    dmp_message_key request;
    uint64_t sample_epoch;
    uint32_t wire_status;
    uint8_t payload[DMP_SAMPLE1_READ_BYTES];
    uint8_t payload_len;
    uint8_t live;
} dmp_sample1_queued_result;

enum {
    DMP_SAMPLE1_ENDPOINT_RESULT_SLOTS = 4U
};

typedef struct {
    dmp_sample1_epoch_owner owner;
    dmp_sample1_endpoint_hooks hooks;
    dmp_endpoint *endpoint;
    dmp_sample1_peer_epoch *peers;
    size_t peer_capacity;
    dmp_sample1_queued_result *results;
    size_t result_capacity;
    dmp_sample1_peer_epoch default_peers[DMP_PROFILE_MAX_PEERS];
    dmp_sample1_queued_result default_results[DMP_SAMPLE1_ENDPOINT_RESULT_SLOTS];
    uint8_t initialized;
} dmp_sample1_endpoint;

/* Compose the reusable SAMPLE-1 epoch owner with a real libdmp endpoint.
 * Durable reservation, locking and loop wake-up are application ports.
 * Association activation, notices and flush run on the serialized endpoint
 * owner. The gate also protects the authoritative sample from concurrent READ
 * and commit. Calls that can fence an epoch must own the endpoint loop. */
dmp_sample1_owner_result dmp_sample1_endpoint_init(
    dmp_sample1_endpoint *sample, dmp_endpoint *endpoint,
    dmp_sample1_principal principal, const dmp_sample1_endpoint_hooks *hooks);
/* The convenience initializer uses the embedded four-entry peer and result
 * tables. Larger NONE deployments must use init_with_storage with caller-owned
 * peer and result tables sized for their endpoint quotas. */
dmp_sample1_owner_result dmp_sample1_endpoint_init_with_peer_storage(
    dmp_sample1_endpoint *sample, dmp_endpoint *endpoint,
    dmp_sample1_principal principal, const dmp_sample1_endpoint_hooks *hooks,
    dmp_sample1_peer_epoch *peer_storage, size_t peer_capacity);
/* Provide result storage sized for the endpoint's per-peer operation quota
 * (peers * operations_per_service); the convenience initializer retains the
 * embedded four-entry queue for small profiles. */
dmp_sample1_owner_result dmp_sample1_endpoint_init_with_storage(
    dmp_sample1_endpoint *sample, dmp_endpoint *endpoint,
    dmp_sample1_principal principal, const dmp_sample1_endpoint_hooks *hooks,
    dmp_sample1_peer_epoch *peer_storage, size_t peer_capacity,
    dmp_sample1_queued_result *result_storage, size_t result_capacity);

dmp_sample1_owner_result dmp_sample1_endpoint_begin_epoch(dmp_sample1_endpoint *sample,
                                                          dmp_time_ms now);
dmp_sample1_owner_result dmp_sample1_endpoint_activate_peer(
    dmp_sample1_endpoint *sample, dmp_peer_handle peer);
/* REQUEST queues a copied result. DATA_RELEASED records a terminal outcome
 * for later flush, and DATA_CREDIT wakes waiters. Flush submits work outside
 * the endpoint callback. */
dmp_sample1_owner_result dmp_sample1_endpoint_handle_notice(
    dmp_sample1_endpoint *sample, const dmp_endpoint_notice *notice, dmp_time_ms now);
dmp_sample1_owner_result dmp_sample1_endpoint_flush(dmp_sample1_endpoint *sample,
                                                    dmp_time_ms now);
/* Commit the authoritative snapshot and request a later flush. */
dmp_sample1_owner_result dmp_sample1_endpoint_publish(
    dmp_sample1_endpoint *sample, uint32_t value, dmp_time_ms now);

/* dmp_endpoint_data_validate_fn for the fixed SAMPLE-1 service-1 payload. */
bool dmp_sample1_validate_data(void *user, uint32_t service_id,
                              dmp_message_key source, dmp_bytes plaintext);

/* Validate a correlated SAMPLE-1 result against the caller's request opcode. */
bool dmp_sample1_result_valid(uint8_t request_opcode, const dmp_frame_view *frame,
                              dmp_bytes plaintext);

#ifdef __cplusplus
}
#endif

#endif
