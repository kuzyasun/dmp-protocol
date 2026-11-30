#ifndef DMP_RAM_ENDPOINT_BUNDLE_H
#define DMP_RAM_ENDPOINT_BUNDLE_H

#include "dmp/endpoint.h"

/* Exact allocation used by the one-peer lifecycle runner and both ABI probes. */
typedef struct endpoint_bundle {
    dmp_endpoint endpoint;
    dmp_admitted_profile admitted;
    dmp_endpoint_peer_state *peer_states;
    dmp_transport transport;
    dmp_identity_slot *identities;
    dmp_reliability_sender_slot *senders;
    uint8_t *sender_payload;
    dmp_reliability_result_slot *results;
    uint8_t *result_payload;
    dmp_reliability_history_slot *history;
    dmp_reliability_correlation_slot *correlations;
    uint8_t *history_metadata;
    uint8_t *correlation_metadata;
    dmp_reliability_adapter_slot *adapters;
    uint8_t *frames;
    dmp_reassembly_slot *assemblies;
    dmp_reassembly_tombstone *tombstones;
    dmp_endpoint_freshness_slot *freshness_slots;
    uint8_t *assembly_payload;
    uint8_t *assembly_metadata;
    uint8_t *fragment_message;
    dmp_endpoint_grant maximum_grants[6U];
    uint8_t *fragment_frame;
    uint8_t *stream_tx;
    uint8_t *stream_rx;
    size_t bundle_requested, payload_requested;
    size_t message_bytes;
} endpoint_bundle;

#endif
