#include "dmp/endpoint.h"
#include "dmp/identity.h"
#include "dmp/integrity.h"

#include "../core/byte_span.h"
#include "../core/codec_internal.h"
#include "../core/little_endian.h"
#include "../identity/compare.h"
#include "../reassembly/pending_acceptance.h"
#include "../reliability/fragment_plan.h"
#include "../reliability/result_validation.h"
#include "../security/handshake.h"

#include <string.h>

#ifndef DMP_ENABLE_ENDPOINT_STREAM_R
#define DMP_ENABLE_ENDPOINT_STREAM_R 1
#endif
_Static_assert(DMP_ENABLE_ENDPOINT_STREAM_R == 0 || DMP_ENABLE_ENDPOINT_STREAM_R == 1,
               "DMP_ENABLE_ENDPOINT_STREAM_R must be 0 or 1");

#if defined(DMP_ENDPOINT_NONE_ONLY)
/* NONE endpoint builds retain common lifecycle code, but cannot create or bind
 * a handshake. Compile SEC-1 calls out of the NONE image. */
#define dmp_hs_send_application(handshake, attempt) \
    ((void)(handshake), (void)(attempt), DMP_HS_UNSUPPORTED)
#define dmp_hs_terminal(handshake, attempt) ((void)(handshake), (void)(attempt), true)
#define dmp_hs_cancel(handshake, attempt) ((void)(handshake), (void)(attempt), (void)0)
#define dmp_hs_release_tx_reservation(handshake, reservation) \
    ((void)(handshake), (void)(reservation), DMP_HS_UNSUPPORTED)
#define dmp_hs_retain_association_reservation(handshake, attempt, reservation) \
    ((void)(handshake), (void)(attempt), (void)(reservation), DMP_HS_UNSUPPORTED)
#define dmp_hs_entropy(handshake, out, capacity) \
    ((void)(handshake), (void)(out), (void)(capacity), DMP_HS_UNSUPPORTED)
#define dmp_hs_remote_rx_cid(handshake, attempt) \
    ((void)(handshake), (void)(attempt), 0U)
#define dmp_hs_rx_cid(handshake, attempt) ((void)(handshake), (void)(attempt), 0U)
#define dmp_hs_seal_logical(handshake, attempt, spec, out, capacity, written) \
    ((void)(handshake), (void)(attempt), (void)(spec), (void)(out), (void)(capacity), \
     (void)(written), DMP_HS_UNSUPPORTED)
#define dmp_hs_open_logical_view(handshake, attempt, incoming, out, capacity, written, view) \
    ((void)(handshake), (void)(attempt), (void)(incoming), (void)(out), (void)(capacity), \
     (void)(written), (void)(view), DMP_HS_UNSUPPORTED)
#define dmp_hs_awaiting_ready(handshake, attempt) ((void)(handshake), (void)(attempt), false)
#define dmp_hs_accept_implicit_ready(handshake, attempt) \
    ((void)(handshake), (void)(attempt), DMP_HS_UNSUPPORTED)
#endif

#define PEER(endpoint, field) ((endpoint)->peers[(endpoint)->active_peer_slot].field)

static void freshness_consume_key(dmp_endpoint *endpoint, dmp_message_key key,
                                  uint32_t service);
static void freshness_consume_frame(dmp_endpoint *endpoint, const dmp_frame_view *frame,
                                    uint32_t service, dmp_identity_handle context,
                                    dmp_time_ms now);
static void use_context(dmp_endpoint *endpoint, dmp_identity_handle handle);
static int freshness_command(uint8_t type);
static void freshness_maintenance(dmp_endpoint *endpoint, dmp_time_ms now);
static void freshness_clear_attempt(dmp_endpoint *endpoint, dmp_peer_handle peer,
                                    uint32_t attempt);

/* Endpoint codec. Reliability owns unfragmented retry, duplicate
 * suppression, receipts and results. Reassembly owns fixed-stride fragments.
 * SEC-1 records are the P14 seal/open path. RADIO-1 origin_route emits
 * TO_NODE and the sender's own CONTEXT; DIRECT-1 leaves both off.
 * This file does not allocate, parse JSON, or hash epochs on receive. */

enum { KIND_REL, KIND_DATA, KIND_STATUS, KIND_SYNC };

static int ready(const dmp_endpoint *endpoint)
{
    return endpoint != NULL && endpoint->initialized != 0U;
}

static int peer_product_fits_size(uint32_t peers, size_t per_peer)
{
    size_t count = (size_t)peers;
    return (uint32_t)count == peers &&
           (per_peer == 0U || count <= SIZE_MAX / per_peer);
}

static dmp_status select_peer(dmp_endpoint *endpoint, dmp_peer_handle handle)
{
    dmp_endpoint_peer_state *peer;
    if (endpoint == NULL || handle.generation == 0U || handle.slot >= endpoint->profile.peers) {
        return DMP_INVALID_ARGUMENT;
    }
    peer = &endpoint->peers[handle.slot];
    if (peer->live == 0U || peer->handle.slot != handle.slot ||
        peer->handle.generation != handle.generation) {
        return DMP_STALE_HANDLE;
    }
    endpoint->active_peer_slot = handle.slot;
    return DMP_OK;
}

static dmp_status select_active_route(dmp_endpoint *endpoint)
{
    if (PEER(endpoint, live) == 0U) {
        return DMP_STALE_HANDLE;
    }
    return dmp_reliability_select_route(&endpoint->reliability, PEER(endpoint, handle),
                                        PEER(endpoint, context));
}

static dmp_status select_peer_route(dmp_endpoint *endpoint, dmp_peer_handle peer)
{
    dmp_status status = select_peer(endpoint, peer);
    return status == DMP_OK ? select_active_route(endpoint) : status;
}

static int peer_owns_context(const dmp_endpoint_peer_state *peer, dmp_identity_handle context)
{
    return (peer->context.slot == context.slot && peer->context.generation == context.generation) ||
           (peer->drain_live != 0U && peer->drain_context.slot == context.slot &&
            peer->drain_context.generation == context.generation);
}

/* A NONE context is an explicit local identity mapping, not a cryptographic
 * association. Keep it usable by application adapters while requiring the
 * exact active identity generation installed for this live endpoint peer. */
static int peer_owns_active_none_context(const dmp_endpoint *endpoint,
                                        const dmp_endpoint_peer_state *peer,
                                        dmp_identity_handle context)
{
    const dmp_identity_slot *slot;

    if (endpoint == NULL || peer == NULL || endpoint->profile.security_mode !=
            DMP_PROFILE_SECURITY_NONE || peer->live == 0U || peer->revoked != 0U ||
        peer->context.slot != context.slot || peer->context.generation != context.generation ||
        context.generation == 0U || context.slot >= endpoint->identity.capacity) {
        return 0;
    }
    slot = &endpoint->identity.slots[context.slot];
    return slot->generation == context.generation && slot->state == DMP_IDENTITY_SLOT_ACTIVE &&
           slot->security == 0U && slot->local.namespace_id == endpoint->profile.namespace_id &&
           slot->local.origin_id == endpoint->mem.context.local.origin_id &&
           slot->peer.namespace_id == endpoint->profile.namespace_id &&
           slot->peer.origin_id != 0U;
}

static dmp_peer_handle peer_for_context(const dmp_endpoint *endpoint,
                                        dmp_identity_handle context, int *found)
{
    uint32_t i;
    dmp_peer_handle none = {0U, 0U};
    *found = 0;
    for (i = 0U; i < endpoint->profile.peers; i++) {
        if (endpoint->peers[i].live != 0U && peer_owns_context(&endpoint->peers[i], context)) {
            *found = 1;
            return endpoint->peers[i].handle;
        }
    }
    return none;
}

static uint32_t local_core_mtu(const dmp_endpoint *endpoint)
{
    const dmp_endpoint_peer_state *peer = &endpoint->peers[endpoint->active_peer_slot];
    const dmp_identity_slot *slot;
    if (peer->context.slot >= endpoint->identity.capacity) {
        return 0U;
    }
    slot = &endpoint->identity.slots[peer->context.slot];
    if (slot->generation != peer->context.generation) {
        return 0U;
    }
    if (slot->local.origin_id == endpoint->profile.node_id[0]) {
        return endpoint->profile.forward_mtu;
    }
    if (slot->local.origin_id == endpoint->profile.node_id[1]) {
        return endpoint->profile.return_mtu;
    }
    return 0U;
}

static uint32_t receive_core_mtu(const dmp_endpoint *endpoint)
{
    const dmp_endpoint_peer_state *peer = &endpoint->peers[endpoint->active_peer_slot];
    const dmp_identity_slot *slot;
    if (peer->context.slot >= endpoint->identity.capacity) {
        return 0U;
    }
    slot = &endpoint->identity.slots[peer->context.slot];
    if (slot->generation != peer->context.generation) {
        return 0U;
    }
    if (slot->local.origin_id == endpoint->profile.node_id[0]) {
        return endpoint->profile.return_mtu;
    }
    if (slot->local.origin_id == endpoint->profile.node_id[1]) {
        return endpoint->profile.forward_mtu;
    }
    return 0U;
}

static uint32_t max_core_mtu(const dmp_admitted_profile *profile)
{
    return profile->forward_mtu > profile->return_mtu ? profile->forward_mtu
                                                      : profile->return_mtu;
}

#if DMP_ENABLE_ENDPOINT_STREAM_R
static dmp_status stream_partial_timeout(const dmp_admitted_profile *profile,
                                        uint64_t *out)
{
    uint32_t path_delay;
    if (profile == NULL || out == NULL || profile->frame_tx_ms == 0U ||
        profile->record_margin_ms == 0U) {
        return DMP_INVALID_ARGUMENT;
    }
    path_delay = profile->forward_delay_ms > profile->return_delay_ms
                     ? profile->forward_delay_ms
                     : profile->return_delay_ms;
    *out = (uint64_t)profile->frame_tx_ms + path_delay + profile->record_margin_ms;
    return DMP_OK;
}
#endif

static int service_allowed(const dmp_admitted_profile *profile, uint32_t service)
{
    return service == 0U || service == profile->service_id[0] || service == profile->service_id[1];
}

static int freshness_service_index(const dmp_admitted_profile *profile, uint32_t service)
{
    if (service == profile->service_id[0]) {
        return 0;
    }
    if (service == profile->service_id[1]) {
        return 1;
    }
    return -1;
}

static int freshness_required(const dmp_admitted_profile *profile, uint32_t service)
{
    int index = freshness_service_index(profile, service);
    return index >= 0 &&
           (profile->freshness_required_mask & (uint8_t)(1U << (unsigned)index)) != 0U;
}

static int freshness_enabled(const dmp_endpoint *endpoint)
{
    return endpoint->profile.freshness_required_mask != 0U;
}

static dmp_core_limits limits_of(const dmp_endpoint *endpoint)
{
    dmp_core_limits limits;
    limits.max_frame_bytes = local_core_mtu(endpoint);
    limits.max_message_bytes = endpoint->profile.message_bytes;
    limits.max_fragments = endpoint->profile.fragments;
    return limits;
}

/* Receive a structurally valid over-profile REQ far enough to return its
 * authenticated STATUS=3 decision. Reassembly and all non-REQ traffic still
 * enforce the admitted message limit before state changes. */
static dmp_core_limits receive_limits_of(const dmp_endpoint *endpoint)
{
    dmp_core_limits limits = limits_of(endpoint);
    uint32_t core_mtu = receive_core_mtu(endpoint);
    limits.max_frame_bytes = core_mtu;
    if (limits.max_message_bytes < core_mtu) {
        limits.max_message_bytes = core_mtu;
    }
    return limits;
}

static int put_byte(uint8_t *data, size_t *n, size_t cap, uint8_t value)
{
    if (*n >= cap) {
        return 0;
    }
    data[(*n)++] = value;
    return 1;
}

static int put_uleb(uint8_t *data, size_t *n, size_t cap, uint32_t value)
{
    do {
        uint8_t byte = (uint8_t)(value & 0x7fU);
        value >>= 7U;
        if (value != 0U) {
            byte = (uint8_t)(byte | 0x80U);
        }
        if (!put_byte(data, n, cap, byte)) {
            return 0;
        }
    } while (value != 0U);
    return 1;
}

static int put_u64(uint8_t *data, size_t *n, size_t cap, uint64_t value)
{
    unsigned i;
    for (i = 0U; i < 8U; i++) {
        if (!put_byte(data, n, cap, (uint8_t)(value & 0xffU))) {
            return 0;
        }
        value >>= 8U;
    }
    return 1;
}

static int put_tlv(uint8_t *data, size_t *n, size_t cap, uint32_t tag, const uint8_t *value,
                   size_t value_n)
{
    size_t i;
    if (!put_uleb(data, n, cap, tag) || !put_uleb(data, n, cap, (uint32_t)value_n)) {
        return 0;
    }
    for (i = 0U; i < value_n; i++) {
        if (!put_byte(data, n, cap, value[i])) {
            return 0;
        }
    }
    return 1;
}

static int read_uleb32(dmp_bytes in, size_t *at, uint32_t *value)
{
    uint64_t acc = 0U;
    unsigned i;
    for (i = 0U; i < 5U; i++) {
        uint8_t byte;
        uint32_t chunk;
        if (*at >= in.size || in.data == NULL) {
            return 0;
        }
        byte = in.data[(*at)++];
        chunk = (uint32_t)(byte & 0x7fU);
        if (i == 4U && chunk > 0x0fU) {
            return 0;
        }
        acc |= (uint64_t)chunk << (7U * i);
        if ((byte & 0x80U) == 0U) {
            if (acc > 0xFFFFFFFFULL) {
                return 0;
            }
            *value = (uint32_t)acc;
            return 1;
        }
    }
    return 0;
}

static void emit_with_context(dmp_endpoint *endpoint, dmp_endpoint_event event,
                              dmp_reliability_handle request, uint32_t service,
                              uint32_t wire_status, dmp_bytes payload,
                              dmp_message_key source, dmp_identity_handle context)
{
    dmp_endpoint_notice notice;
    if (endpoint->notice == NULL) {
        return;
    }
    memset(&notice, 0, sizeof notice);
    notice.event = event;
    notice.peer = PEER(endpoint, handle);
    notice.association = context;
    notice.request = request;
    notice.service_id = service;
    notice.wire_status = wire_status;
    notice.source = source;
    notice.payload = payload;
    endpoint->notice(endpoint->notice_user, &notice);
}

static int secured(const dmp_endpoint *endpoint)
{
#if defined(DMP_ENDPOINT_NONE_ONLY)
    (void)endpoint;
    return 0;
#else
    return endpoint->mem.context.security == 1U;
#endif
}

static dmp_status from_hs(dmp_hs_status status)
{
    if (status == DMP_HS_OK) {
        return DMP_OK;
    }
    if (status == DMP_HS_EXPIRED) {
        return DMP_DEADLINE_EXPIRED;
    }
    if (status == DMP_HS_UNSUPPORTED) {
        return DMP_UNSUPPORTED;
    }
    if (status == DMP_HS_INVALID) {
        return DMP_INVALID_ARGUMENT;
    }
    if (status == DMP_HS_REFUSED) {
        return DMP_LIMIT_EXHAUSTED;
    }
    return DMP_AUTHENTICATION_FAILURE;
}

static void store_association_reservation(dmp_endpoint_peer_state *peer,
                                          const dmp_hs_tx_reservation *reservation,
                                          int draining)
{
    uint32_t *slots = draining ? peer->drain_reservation_slots
                               : peer->association_reservation_slots;
    uint64_t *generations = draining ? peer->drain_reservation_generations
                                     : peer->association_reservation_generations;
    uint8_t *live = draining ? &peer->drain_reservation_live
                             : &peer->association_reservation_live;
    uint32_t index;

    memset(slots, 0, 3U * sizeof(*slots));
    memset(generations, 0, 3U * sizeof(*generations));
    *live = 0U;
    if (reservation == NULL || reservation->count != 3U) {
        return;
    }
    for (index = 0U; index < reservation->count; index++) {
        slots[index] = reservation->tokens[index].slot;
        generations[index] = reservation->tokens[index].generation;
    }
    *live = 1U;
}

#if !defined(DMP_ENDPOINT_NONE_ONLY)
static void move_active_reservation_to_drain(dmp_endpoint_peer_state *peer)
{
    memcpy(peer->drain_reservation_slots, peer->association_reservation_slots,
           sizeof peer->drain_reservation_slots);
    memcpy(peer->drain_reservation_generations,
           peer->association_reservation_generations,
           sizeof peer->drain_reservation_generations);
    peer->drain_reservation_live = peer->association_reservation_live;
    store_association_reservation(peer, NULL, 0);
}
#endif

static dmp_status release_association_reservation(dmp_endpoint_peer_state *peer,
                                                  int draining)
{
    dmp_hs_tx_reservation reservation = {0};
    const uint32_t *slots;
    const uint64_t *generations;
    uint32_t index;
    dmp_hs_status status;

    if (peer == NULL ||
        (draining ? peer->drain_reservation_live : peer->association_reservation_live) == 0U) {
        return DMP_OK;
    }
    if (peer->association == NULL) {
        return DMP_AUTHENTICATION_FAILURE;
    }
    slots = draining ? peer->drain_reservation_slots : peer->association_reservation_slots;
    generations = draining ? peer->drain_reservation_generations
                           : peer->association_reservation_generations;
    reservation.count = 3U;
    for (index = 0U; index < reservation.count; ++index) {
        reservation.tokens[index].slot = slots[index];
        reservation.tokens[index].generation = generations[index];
    }
    status = dmp_hs_release_tx_reservation(peer->association, &reservation);
    if (status != DMP_HS_OK) {
        return from_hs(status);
    }
    store_association_reservation(peer, NULL, draining);
    return DMP_OK;
}

#if !defined(DMP_ENDPOINT_NONE_ONLY)
static dmp_status install_epochs(dmp_endpoint *endpoint)
{
    dmp_identity_slot *slot;
    uint32_t namespace_id = 0U;
    uint32_t local_id = 0U;
    uint32_t peer_id = 0U;
    uint64_t local_epoch = 0U;
    uint64_t peer_epoch = 0U;

    if (!secured(endpoint)) {
        return DMP_OK;
    }
    if (PEER(endpoint, association_bound) == 0U || PEER(endpoint, association) == NULL) {
        return DMP_AUTHENTICATION_FAILURE;
    }
    if (!dmp_hs_traffic_identity(PEER(endpoint, association), PEER(endpoint, association_attempt), &namespace_id,
                                 &local_id, &peer_id, &local_epoch, &peer_epoch)) {
        return DMP_AUTHENTICATION_FAILURE;
    }
    if (PEER(endpoint, context).slot >= endpoint->identity.capacity) {
        return DMP_STALE_HANDLE;
    }
    slot = &endpoint->identity.slots[PEER(endpoint, context).slot];
    if (slot->generation != PEER(endpoint, context).generation || slot->security != 1U ||
        slot->local.namespace_id != namespace_id || slot->local.origin_id != local_id ||
        slot->peer.origin_id != peer_id) {
        return DMP_AUTHENTICATION_FAILURE;
    }
    /* Traffic epochs exist once the attempt is hashed. They are not activation. */
    if (slot->local.epoch != local_epoch || slot->peer.epoch != peer_epoch) {
        /* FINISH/READY reserve SEQ=0 in each direction. A new association
         * therefore starts application sequence allocation at one. */
        endpoint->identity.slots[PEER(endpoint, context).slot].next_seq = 1U;
        endpoint->identity.slots[PEER(endpoint, context).slot].seq_exhausted = false;
    }
    slot->local.epoch = local_epoch;
    slot->peer.epoch = peer_epoch;
    return DMP_OK;
}
#endif

static dmp_status retain_active_association(dmp_endpoint *endpoint)
{
    dmp_hs_tx_reservation reservation;
    dmp_hs_status hs_status;

    if (!secured(endpoint) || PEER(endpoint, association) == NULL ||
        PEER(endpoint, association_bound) == 0U) {
        return DMP_AUTHENTICATION_FAILURE;
    }
    if (PEER(endpoint, association_reservation_live) != 0U) {
        return DMP_OK;
    }
    hs_status = dmp_hs_send_application(PEER(endpoint, association),
                                        PEER(endpoint, association_attempt));
    if (hs_status == DMP_HS_NOT_ACTIVE &&
        !dmp_hs_terminal(PEER(endpoint, association), PEER(endpoint, association_attempt))) {
        return DMP_BUSY;
    }
    if (hs_status != DMP_HS_OK) {
        return from_hs(hs_status);
    }
    memset(&reservation, 0, sizeof reservation);
    hs_status = dmp_hs_retain_association_reservation(
        PEER(endpoint, association), PEER(endpoint, association_attempt), &reservation);
    if (hs_status != DMP_HS_OK) {
        return from_hs(hs_status);
    }
    store_association_reservation(&endpoint->peers[endpoint->active_peer_slot],
                                  &reservation, 0);
    return DMP_OK;
}

static dmp_status require_attempt(dmp_endpoint *endpoint, uint32_t attempt)
{
    if (!secured(endpoint)) {
        return DMP_OK;
    }
    if (PEER(endpoint, revoked) != 0U || PEER(endpoint, association_bound) == 0U || PEER(endpoint, association) == NULL) {
        return DMP_AUTHENTICATION_FAILURE;
    }
    if (PEER(endpoint, drain_live) != 0U && attempt == PEER(endpoint, drain_attempt)) {
        if (dmp_hs_send_application(PEER(endpoint, association), attempt) != DMP_HS_OK) {
            return DMP_DEADLINE_EXPIRED;
        }
        return DMP_OK;
    }
    if (attempt != PEER(endpoint, association_attempt)) {
        return DMP_AUTHENTICATION_FAILURE;
    }
    {
        dmp_hs_status hs = dmp_hs_send_application(PEER(endpoint, association), attempt);
        if (hs == DMP_HS_OK) {
            return retain_active_association(endpoint);
        }
        /* Not confirmed yet, and the attempt is still alive. Reliability
         * treats DMP_BUSY as non-destructive, so the admitted REQ stays queued
         * until activation. A cancelled or otherwise terminal attempt is not
         * this case. */
        if (hs == DMP_HS_NOT_ACTIVE && !dmp_hs_terminal(PEER(endpoint, association), attempt)) {
            return DMP_BUSY;
        }
    }
    return DMP_AUTHENTICATION_FAILURE;
}

static dmp_status encode_core(dmp_endpoint *endpoint, uint8_t type, uint32_t service, uint32_t seq,
                              int ack_req, int fragmented, uint32_t index, uint32_t chunk,
                              uint32_t total, dmp_bytes payload, int has_reply, dmp_message_key reply,
                              int status_present, uint32_t wire_status, int compact, int protect,
                              uint32_t seal_attempt, dmp_buffer out, size_t *written)
{
    dmp_frame_spec spec;
    dmp_core_limits limits;
    uint8_t value[32];
    size_t value_n;
    size_t ext_n = 0U;
    dmp_hs_status sealed;
    uint8_t crc_trailer[4] = {0U, 0U, 0U, 0U};
    dmp_identity_handle route_context = endpoint->reliability.selected_context;

    memset(&spec, 0, sizeof spec);
    spec.fields.type = type;
    spec.fields.options = DMP_OPT_SEQ;
    spec.fields.seq = seq;
    if (ack_req) {
        spec.fields.options = (uint8_t)(spec.fields.options | DMP_OPT_ACK_REQ);
    }
    if (fragmented) {
        spec.fields.options = (uint8_t)(spec.fields.options | DMP_OPT_FRAG);
        spec.fields.fragment.index = index;
        spec.fields.fragment.chunk_size = chunk;
        spec.fields.fragment.total_size = total;
    }
    if (has_reply) {
        value_n = 0U;
        if (compact) {
            if (!put_uleb(value, &value_n, sizeof value, reply.seq)) {
                return DMP_LIMIT_EXHAUSTED;
            }
        } else if (!put_uleb(value, &value_n, sizeof value, reply.origin.namespace_id) ||
                   !put_uleb(value, &value_n, sizeof value, reply.origin.origin_id) ||
                   !put_u64(value, &value_n, sizeof value, reply.origin.epoch) ||
                   !put_uleb(value, &value_n, sizeof value, reply.seq)) {
            return DMP_LIMIT_EXHAUSTED;
        }
        if (!put_tlv(endpoint->ext_scratch, &ext_n, sizeof endpoint->ext_scratch, 5U, value,
                     value_n)) {
            return DMP_LIMIT_EXHAUSTED;
        }
    }
    if (endpoint->profile.origin_route == 1U) {
        const dmp_identity_slot *slot;
        uint64_t epoch;
        if (route_context.slot >= endpoint->identity.capacity) {
            return DMP_STALE_HANDLE;
        }
        slot = &endpoint->identity.slots[route_context.slot];
        if (slot->generation != route_context.generation) {
            return DMP_STALE_HANDLE;
        }
        epoch = slot->local.epoch;
        if (PEER(endpoint, drain_live) != 0U && seal_attempt == PEER(endpoint, drain_attempt)) {
            epoch = PEER(endpoint, drain_local_epoch);
        }
        spec.fields.options = (uint8_t)(spec.fields.options | DMP_OPT_ROUTE);
        spec.fields.route.mode = 1U;
        spec.fields.route.ttl = endpoint->profile.origin_ttl;
        spec.fields.route.source = slot->local.origin_id;
        spec.fields.route.destination = slot->peer.origin_id;
        value_n = 0U;
        if (!put_uleb(value, &value_n, sizeof value, slot->local.namespace_id) ||
            !put_u64(value, &value_n, sizeof value, epoch) ||
            !put_tlv(endpoint->ext_scratch, &ext_n, sizeof endpoint->ext_scratch, 11U, value,
                     value_n)) {
            return DMP_LIMIT_EXHAUSTED;
        }
    }
    if (endpoint->profile.origin_route == 0U && !protect) {
        const dmp_identity_slot *slot;
        if (route_context.slot >= endpoint->identity.capacity) {
            return DMP_STALE_HANDLE;
        }
        slot = &endpoint->identity.slots[route_context.slot];
        if (slot->generation != route_context.generation) {
            return DMP_STALE_HANDLE;
        }
        value_n = 0U;
        if (!put_uleb(value, &value_n, sizeof value, slot->local.namespace_id) ||
            !put_u64(value, &value_n, sizeof value, slot->local.epoch) ||
            !put_tlv(endpoint->ext_scratch, &ext_n, sizeof endpoint->ext_scratch, 11U, value,
                     value_n)) {
            return DMP_LIMIT_EXHAUSTED;
        }
        value_n = 0U;
        if (!put_uleb(value, &value_n, sizeof value, slot->local.origin_id) ||
            !put_tlv(endpoint->ext_scratch, &ext_n, sizeof endpoint->ext_scratch, 15U, value,
                     value_n)) {
            return DMP_LIMIT_EXHAUSTED;
        }
    }
    if (service != endpoint->profile.default_service) {
        value_n = 0U;
        if (!put_uleb(value, &value_n, sizeof value, service) ||
            !put_tlv(endpoint->ext_scratch, &ext_n, sizeof endpoint->ext_scratch, 17U, value,
                     value_n)) {
            return DMP_LIMIT_EXHAUSTED;
        }
    }
    if (status_present) {
        value_n = 0U;
        if (!put_uleb(value, &value_n, sizeof value, wire_status) ||
            !put_tlv(endpoint->ext_scratch, &ext_n, sizeof endpoint->ext_scratch, 21U, value,
                     value_n)) {
            return DMP_LIMIT_EXHAUSTED;
        }
    }
    if (!protect) {
        spec.fields.options = (uint8_t)(spec.fields.options | DMP_OPT_INTEGRITY);
        spec.fields.integrity = 1U;
        spec.trailer.data = crc_trailer;
        spec.trailer.size = sizeof crc_trailer;
    }
    if (PEER(endpoint, encode_freshness_live) != 0U &&
        !put_tlv(endpoint->ext_scratch, &ext_n, sizeof endpoint->ext_scratch, 25U,
                 PEER(endpoint, encode_freshness_token), sizeof PEER(endpoint, encode_freshness_token))) {
        return DMP_LIMIT_EXHAUSTED;
    }
    if (ext_n != 0U) {
        spec.fields.options = (uint8_t)(spec.fields.options | DMP_OPT_EXT);
        spec.extensions.data = endpoint->ext_scratch;
        spec.extensions.size = ext_n;
    }
    spec.payload = payload;
    /* Dry run: header plus payload plus the 16-byte tag, compared with the
     * directional decoded-core MTU. The outer Stream R envelope is checked
     * against encoded_mtu after encoding. Does not seal or require activation.
     * DMP_HS_APP_PLAIN_MAX remains the protected plaintext buffer ceiling. */
    if (out.data == NULL) {
        dmp_core_limits dry_run_limits;
        size_t header_len = 0U;
        dmp_status status;
        if (written != NULL) {
            *written = 0U;
        }
        if (protect) {
            if (payload.size > DMP_HS_APP_PLAIN_MAX) {
                return DMP_LIMIT_EXHAUSTED;
            }
            spec.fields.options = (uint8_t)(spec.fields.options | DMP_OPT_SECURITY);
            spec.fields.security.cipher = 1U;
            spec.fields.security.receive_cid = 0U;
            spec.fields.security.pn = 0U;
            spec.trailer.size = 16U;
            /* S5 admission and geometry use the largest permitted PN width,
             * regardless of the association's current counter. Protected
             * retries can cross a ULEB boundary while the logical frame and
             * path remain unchanged. */
            spec.fields.security.pn = (UINT64_C(1) << 24) - 1U;
            if (type == DMP_TYPE_DATA) {
                spec.fields.security.receive_cid = UINT32_MAX;
            } else if (PEER(endpoint, association_bound) != 0U && PEER(endpoint, association) != NULL) {
                uint32_t cid = dmp_hs_remote_rx_cid(PEER(endpoint, association), seal_attempt);
                spec.fields.security.receive_cid = cid;
            }
        }
        dry_run_limits = limits_of(endpoint);
        status = dmp_core_measure_header(&spec, &dry_run_limits, &header_len);
        if (status == DMP_OK && written != NULL) {
            *written = header_len;
        }
        return status;
    }
    if (protect) {
        dmp_status ready_status;
        if (payload.size > DMP_HS_APP_PLAIN_MAX) {
            return DMP_LIMIT_EXHAUSTED;
        }
        ready_status = require_attempt(endpoint, seal_attempt);
        if (ready_status != DMP_OK) {
            return ready_status;
        }
        if (out.data == NULL) {
            return DMP_INVALID_ARGUMENT;
        }
        /* One attempt, one PN counter. A refusal is not retried on another association. */
        sealed = dmp_hs_seal_logical(PEER(endpoint, association), seal_attempt, &spec, out.data,
                                     out.capacity, written);
        return from_hs(sealed);
    }
    limits = limits_of(endpoint);
    {
        dmp_bytes crc_input;
        uint32_t crc;
        dmp_status encoded = dmp_core_encode(&spec, &limits, out, written);
        if (encoded != DMP_OK || protect) {
            return encoded;
        }
        if (written == NULL || *written < sizeof crc_trailer) {
            if (written != NULL) {
                *written = 0U;
            }
            return DMP_MALFORMED;
        }
        crc_input.data = out.data;
        crc_input.size = *written - sizeof crc_trailer;
        encoded = dmp_crc32c(crc_input, &crc);
        if (encoded != DMP_OK) {
            *written = 0U;
            return encoded;
        }
        dmp_store_le32(out.data + (*written - 4U), crc);
        return DMP_OK;
    }
}

static dmp_status verify_plain_core_crc(const dmp_frame_view *frame)
{
    uint32_t expected;
    uint32_t actual;
    dmp_bytes covered;
    if (frame == NULL || (frame->fields.options & DMP_OPT_SECURITY) != 0U ||
        (frame->fields.options & DMP_OPT_INTEGRITY) == 0U || frame->fields.integrity != 1U ||
        frame->frame.size < 4U || frame->trailer.size != 4U || frame->trailer.data == NULL) {
        return DMP_MALFORMED;
    }
    covered.data = frame->frame.data;
    covered.size = frame->frame.size - 4U;
    if (dmp_crc32c(covered, &actual) != DMP_OK) {
        return DMP_MALFORMED;
    }
    expected = dmp_load_le32(frame->trailer.data);
    return expected == actual ? DMP_OK : DMP_INTEGRITY_FAILURE;
}

static uint32_t seal_attempt_for(const dmp_endpoint *endpoint, const dmp_reliability_logical *logical)
{
    if (PEER(endpoint, drain_live) != 0U && logical->has_reply_to &&
        logical->reply_to.origin.epoch == PEER(endpoint, drain_peer_epoch)) {
        return PEER(endpoint, drain_attempt);
    }
    if (PEER(endpoint, drain_live) != 0U && logical->own.origin.epoch == PEER(endpoint, drain_local_epoch)) {
        return PEER(endpoint, drain_attempt);
    }
    return PEER(endpoint, association_attempt);
}

static dmp_status encode_logical(void *context, const dmp_reliability_logical *logical, dmp_buffer out,
                                 size_t *written)
{
    dmp_endpoint *endpoint = context;
    int status_present;
    dmp_bytes token;
    dmp_status status;
    if (endpoint == NULL || logical == NULL || written == NULL) {
        return DMP_INVALID_ARGUMENT;
    }
    status = select_peer_route(endpoint, logical->peer);
    if (status != DMP_OK) {
        return DMP_STALE_HANDLE;
    }
    token = logical->freshness_token;
    if (!dmp_bytes_valid(token) || (token.size != 0U && token.size != 16U)) {
        return DMP_INVALID_ARGUMENT;
    }
    PEER(endpoint, encode_freshness_live) = token.size == 16U ? 1U : 0U;
    if (PEER(endpoint, encode_freshness_live) != 0U) {
        memcpy(PEER(endpoint, encode_freshness_token), token.data, sizeof PEER(endpoint, encode_freshness_token));
    }
    use_context(endpoint, logical->context);
    status_present = logical->type == DMP_TYPE_ERR ||
                     (logical->type == DMP_TYPE_RSP && logical->wire_status != 0U);
    status = encode_core(endpoint, (uint8_t)logical->type, logical->service_id, logical->own.seq,
                         logical->ack_req ? 1 : 0, logical->total_size != 0U,
                         logical->fragment_index, logical->chunk_size, logical->total_size,
                         logical->payload, logical->has_reply_to ? 1 : 0, logical->reply_to,
                         status_present, logical->wire_status, secured(endpoint),
                         secured(endpoint), seal_attempt_for(endpoint, logical), out, written);
    PEER(endpoint, encode_freshness_live) = 0U;
    memset(PEER(endpoint, encode_freshness_token), 0, sizeof PEER(endpoint, encode_freshness_token));
    use_context(endpoint, PEER(endpoint, context));
    return status;
}

static void on_reliability_notice(void *user, const dmp_reliability_notice *notice)
{
    dmp_endpoint *endpoint = user;
    dmp_endpoint_event event;
    uint32_t previous_slot;
    dmp_peer_handle previous_peer;
    dmp_identity_handle previous_context;
    int previous_live = 0;
    if (endpoint == NULL || notice == NULL) {
        return;
    }
    if (notice->event == DMP_REL_EVENT_DATA_RELEASED) {
        dmp_endpoint_notice released = {0};
        endpoint->data_credit_pending = true;
        released.event = DMP_ENDPOINT_DATA_RELEASED;
        released.peer = notice->peer;
        released.request = notice->handle;
        released.association = notice->context;
        released.source = notice->key;
        released.service_id = notice->service_id;
        released.data_local_outcome = (dmp_data_local_outcome)notice->data_local_outcome;
        endpoint->notice(endpoint->notice_user, &released);
        return;
    }
    if (notice->event == DMP_REL_EVENT_UNKNOWN || notice->event == DMP_REL_EVENT_LOCAL_UNSENT) {
        /* A revoked peer may retire before its recorded TX completion settles.
         * The request's own retained route still identifies the outcome. */
        const dmp_endpoint_notice settled = {
            .event = notice->event == DMP_REL_EVENT_UNKNOWN ? DMP_ENDPOINT_UNKNOWN
                                                            : DMP_ENDPOINT_LOCAL_UNSENT,
            .peer = notice->peer,
            .association = notice->context,
            .request = notice->handle,
            .service_id = notice->service_id,
            .source = notice->key
        };
        endpoint->notice(endpoint->notice_user, &settled);
        return;
    }
    previous_slot = endpoint->active_peer_slot;
    previous_context = endpoint->reliability.selected_context;
    memset(&previous_peer, 0, sizeof previous_peer);
    if (previous_slot < endpoint->profile.peers &&
        endpoint->peers[previous_slot].live != 0U) {
        previous_peer = endpoint->peers[previous_slot].handle;
        previous_live = 1;
    }
    if (select_peer(endpoint, notice->peer) != DMP_OK) {
        goto restore_route;
    }
    if (notice->event == DMP_REL_EVENT_REQUEST_ACCEPTED) {
        if (notice->service_id == 0U) {
            if (PEER(endpoint, prepared_grant_live) != 0U &&
                dmp_message_key_equal(PEER(endpoint, prepared_grant_key), notice->key)) {
                PEER(endpoint, pending_grant_request) = notice->handle;
                PEER(endpoint, pending_grant_live) = 1U;
            }
            goto restore_route;
        }
        freshness_consume_key(endpoint, notice->key, notice->service_id);
        event = DMP_ENDPOINT_REQUEST;
    } else if (notice->event == DMP_REL_EVENT_RESULT) {
        event = DMP_ENDPOINT_RESULT;
    } else if (notice->event == DMP_REL_EVENT_APPLICATION_ERROR) {
        event = DMP_ENDPOINT_APPLICATION_ERROR;
    } else if (notice->event == DMP_REL_EVENT_REJECTED) {
        event = DMP_ENDPOINT_REJECTED;
    } else if (notice->event == DMP_REL_EVENT_DATA_ACCEPTED) {
        freshness_consume_key(endpoint, notice->key, notice->service_id);
        event = DMP_ENDPOINT_DATA;
    } else if (notice->event == DMP_REL_EVENT_DATA_DELIVERED) {
        event = DMP_ENDPOINT_DATA_DELIVERED;
    } else if (notice->event == DMP_REL_EVENT_DATA_UNKNOWN) {
        event = DMP_ENDPOINT_DATA_UNKNOWN;
    } else if (notice->event == DMP_REL_EVENT_DATA_LOCAL_UNSENT) {
        event = DMP_ENDPOINT_DATA_LOCAL_UNSENT;
    } else {
        goto restore_route;
    }
    emit_with_context(endpoint, event, notice->handle, notice->service_id,
                      notice->wire_status, notice->payload, notice->key,
                      notice->context);

restore_route:
    /* Reliability expiry/dispatch can notify a different peer in the middle
     * of another peer's RX. Restore both selectors before that RX consumes its
     * next frame or uses its already selected identity context. */
    if (previous_live != 0 && previous_slot < endpoint->profile.peers &&
        endpoint->peers[previous_slot].live != 0U &&
        dmp_peer_handle_equal(endpoint->peers[previous_slot].handle, previous_peer)) {
        dmp_endpoint_peer_state *previous = &endpoint->peers[previous_slot];
        endpoint->active_peer_slot = previous_slot;
        if (peer_owns_context(previous, previous_context)) {
            (void)dmp_reliability_select_route(&endpoint->reliability, previous_peer,
                                               previous_context);
        } else {
            use_context(endpoint, previous->context);
        }
    } else {
        endpoint->active_peer_slot = previous_slot;
    }
}

static uint8_t *unack_data_payload(const dmp_endpoint *endpoint, uint32_t peer_slot)
{
    return endpoint->data_best_effort_stride == 0U ? NULL :
           endpoint->mem.fragment_message + peer_slot * endpoint->data_best_effort_stride;
}

static dmp_endpoint_notice unack_data_notice(const dmp_endpoint_peer_state *peer,
                                             dmp_endpoint_event event)
{
    const dmp_endpoint_unack_data *data = &peer->data;
    dmp_endpoint_notice notice = {0};
    notice.event = event;
    notice.peer = peer->handle;
    notice.association = data->context;
    notice.request = (dmp_reliability_handle){UINT32_MAX, data->generation, peer->handle};
    notice.service_id = data->service;
    notice.source = data->source;
    return notice;
}

static void release_unack_data(dmp_endpoint *endpoint, dmp_endpoint_peer_state *peer)
{
    dmp_endpoint_unack_data *data = &peer->data;
    dmp_endpoint_notice notice = unack_data_notice(peer, DMP_ENDPOINT_DATA_RELEASED);
    notice.data_local_outcome = data->index == data->count ? DMP_DATA_LOCAL_COMPLETE :
        (data->possibly_sent ? DMP_DATA_LOCAL_UNCERTAIN : DMP_DATA_LOCAL_UNSENT);
    if (data->length != 0U) {
        memset(unack_data_payload(endpoint, peer->handle.slot), 0, data->length);
    }
    (void)dmp_identity_context_release(&endpoint->identity, data->context);
    data->live = false;
    endpoint->data_credit_pending = true;
    endpoint->notice(endpoint->notice_user, &notice);
}

static dmp_time_ms data_settle_by(const dmp_endpoint *endpoint, dmp_time_ms trigger)
{
    dmp_time_ms deadline;
    return dmp_deadline_after(trigger, endpoint->profile.data_settle_ms, &deadline) == DMP_OK
        ? deadline : UINT64_MAX;
}

static void report_data_settlement(dmp_endpoint *endpoint, dmp_endpoint_tx *tx,
                                    const dmp_endpoint_peer_state *peer, dmp_time_ms now)
{
    if (now > tx->completion.data_settle_by && !tx->data_settlement_reported) {
        dmp_endpoint_notice notice =
            unack_data_notice(peer, DMP_ENDPOINT_DATA_SETTLEMENT_OVERDUE);
        tx->data_settlement_reported = true;
        endpoint->notice(endpoint->notice_user, &notice);
    }
}

static void stop_unack_data(dmp_endpoint *endpoint, dmp_endpoint_peer_state *peer,
                            dmp_time_ms now)
{
    dmp_endpoint_unack_data *data = &peer->data;
    dmp_endpoint_tx *tx = &endpoint->tx;
    if (!data->live || data->stop) {
        return;
    }
    data->stop = true;
    if (!data->tx_live) {
        release_unack_data(endpoint, peer);
        return;
    }
    if (endpoint->wire_busy != 0U && tx->kind == KIND_DATA &&
        dmp_peer_handle_equal(tx->peer, peer->handle) &&
        tx->inner_token.generation == data->generation) {
        const dmp_time_ms cancel_settle_by = data_settle_by(endpoint, now);
        if (cancel_settle_by < tx->completion.data_settle_by) {
            tx->completion.data_settle_by = cancel_settle_by;
        }
        if (endpoint->outer.cancel != NULL) {
            (void)endpoint->outer.cancel(endpoint->outer.context, tx->outer_token);
        }
    }
}

static void unack_data_complete(dmp_endpoint *endpoint, dmp_endpoint_peer_state *peer,
                                uint64_t generation, dmp_tx_outcome outcome, dmp_time_ms when)
{
    dmp_endpoint_unack_data *data = &peer->data;
    if (!data->live || !data->tx_live || data->generation != generation) {
        return;
    }
    data->tx_live = false;
    if (outcome == DMP_TX_TRANSMITTED) {
        data->index++;
        data->attempts = 0U;
        data->possibly_sent = true;
        data->retry_at = when;
    } else if (outcome == DMP_TX_POSSIBLY_TRANSMITTED) {
        data->possibly_sent = true;
        data->stop = true;
    } else if (outcome == DMP_TX_CANCELLED_UNSENT) {
        data->stop = true;
    }
    if (data->stop || data->index == data->count ||
        dmp_deadline_reached(when, data->deadline) ||
        data->attempts >= endpoint->profile.data_local_attempts ||
        (outcome != DMP_TX_TRANSMITTED &&
         dmp_deadline_after(when, 1U, &data->retry_at) != DMP_OK)) {
        release_unack_data(endpoint, peer);
    }
}

static void on_wire_complete(void *owner, dmp_tx_token token, dmp_tx_outcome outcome, dmp_time_ms when)
{
    dmp_endpoint *endpoint = owner;
    dmp_endpoint_tx *tx;
    dmp_tx_complete_fn complete = NULL;
    void *complete_owner = NULL;
    dmp_tx_token inner;
    dmp_identity_handle context;
    dmp_endpoint_peer_state *peer;
    uint8_t context_retained;
    uint8_t kind;

    if (endpoint == NULL || endpoint->wire_busy == 0U ||
        endpoint->tx.outer_token.slot != token.slot ||
        endpoint->tx.outer_token.generation != token.generation) {
        return;
    }
    tx = &endpoint->tx;
    kind = tx->kind;
    if (kind == KIND_REL) {
        complete = tx->completion.reliability.complete;
        complete_owner = tx->completion.reliability.owner;
    }
    inner = tx->inner_token;
    context = tx->context;
    context_retained = tx->context_retained;
    /* A cancel can complete inline during another peer's receive path. */
    peer = tx->peer.slot < endpoint->profile.peers ? &endpoint->peers[tx->peer.slot] : NULL;
    if (peer != NULL && (peer->live == 0U || !dmp_peer_handle_equal(peer->handle, tx->peer))) {
        peer = NULL;
    }
    if (kind == KIND_DATA && peer != NULL) {
        report_data_settlement(endpoint, tx, peer, when);
    }
    memset(tx, 0, sizeof *tx);
    endpoint->wire_busy = 0U;
    endpoint->data_credit_pending = true;
    if (context_retained != 0U) {
        (void)dmp_identity_context_release(&endpoint->identity, context);
    }
    if (kind == KIND_REL && complete != NULL) {
        complete(complete_owner, inner, outcome, when);
    } else if (kind == KIND_DATA && peer != NULL) {
        unack_data_complete(endpoint, peer, inner.generation, outcome, when);
#if DMP_ENABLE_ENDPOINT_STREAM_R
    } else if (kind == KIND_SYNC && peer != NULL) {
        peer->sync_tx = 0U;
        if (outcome == DMP_TX_TRANSMITTED) {
            peer->sync_pending = 0U;
        }
#endif
    }
}

static dmp_status submit_wire(dmp_endpoint *endpoint, uint8_t kind, dmp_bytes core,
                              dmp_identity_handle context,
                              dmp_tx_complete_fn complete, void *complete_owner, dmp_tx_token inner,
                              dmp_time_ms not_after)
{
    dmp_tx_submission submission;
    dmp_buffer encoded;
    size_t written = 0U;
    dmp_endpoint_tx *tx = &endpoint->tx;
    dmp_status status;
    if (endpoint->wire_busy != 0U) {
        return DMP_BUSY;
    }
    if (core.size == 0U || core.size > local_core_mtu(endpoint) || core.data == NULL ||
        core.size > endpoint->profile.encoded_mtu) {
        return DMP_LIMIT_EXHAUSTED;
    }
#if DMP_ENABLE_ENDPOINT_STREAM_R
    if (PEER(endpoint, sync_pending) != 0U || PEER(endpoint, sync_tx) != 0U) {
        return DMP_BUSY;
    }
#endif
    if (endpoint->tx_generation == UINT64_MAX) {
        return DMP_QUOTA_EXHAUSTED;
    }
    encoded.data = (uint8_t *)core.data;
    written = core.size;
#if DMP_ENABLE_ENDPOINT_STREAM_R
    if (endpoint->mem.framing_mode == DMP_ENDPOINT_FRAMING_STREAM_R) {
        encoded.data = endpoint->mem.stream_tx;
        encoded.capacity = endpoint->mem.stream_tx_capacity;
        status = dmp_stream_encode(DMP_STREAM_R, core, encoded, &written);
        if (status != DMP_OK) {
            return status;
        }
        if (written > endpoint->profile.encoded_mtu) {
            return DMP_LIMIT_EXHAUSTED;
        }
    }
#endif
    status = dmp_identity_context_retain(&endpoint->identity, context);
    if (status != DMP_OK) {
        return status;
    }
    endpoint->tx_generation++;
    memset(tx, 0, sizeof *tx);
    tx->kind = kind;
    tx->context = context;
    tx->context_retained = 1U;
    tx->peer = PEER(endpoint, handle);
    tx->outer_token.generation = endpoint->tx_generation;
    tx->inner_token = inner;
    if (kind == KIND_DATA) {
        tx->completion.data_settle_by = data_settle_by(endpoint, not_after);
    } else if (kind == KIND_REL) {
        tx->completion.reliability.complete = complete;
        tx->completion.reliability.owner = complete_owner;
    }
    endpoint->wire_busy = 1U;
    memset(&submission, 0, sizeof submission);
    submission.token = tx->outer_token;
    submission.peer = PEER(endpoint, handle);
    submission.frame.data = encoded.data;
    submission.frame.size = written;
    submission.not_after = not_after;
    submission.complete = on_wire_complete;
    submission.owner = endpoint;
    status = endpoint->outer.submit(endpoint->outer.context, &submission);
    if (status != DMP_OK) {
        dmp_status release_status = dmp_identity_context_release(&endpoint->identity, context);
        memset(tx, 0, sizeof *tx);
        endpoint->wire_busy = 0U;
        return release_status == DMP_OK ? status : release_status;
    }
    endpoint->accepted_tx_generation++;
    return DMP_OK;
}

#if DMP_ENABLE_ENDPOINT_STREAM_R
static dmp_status submit_sync(dmp_endpoint *endpoint, dmp_time_ms now)
{
    dmp_tx_submission submission;
    dmp_endpoint_tx *tx = &endpoint->tx;
    dmp_status status;
    if (endpoint->wire_busy != 0U || PEER(endpoint, sync_pending) == 0U ||
        PEER(endpoint, sync_tx) != 0U) {
        return DMP_BUSY;
    }
    if (endpoint->mem.stream_tx_capacity == 0U || endpoint->outer.caps.max_frame_bytes < 1U) {
        return DMP_QUOTA_EXHAUSTED;
    }
    if (endpoint->tx_generation == UINT64_MAX) {
        return DMP_QUOTA_EXHAUSTED;
    }
    endpoint->tx_generation++;
    memset(tx, 0, sizeof *tx);
    tx->kind = KIND_SYNC;
    tx->peer = PEER(endpoint, handle);
    tx->outer_token.generation = endpoint->tx_generation;
    PEER(endpoint, sync_tx) = 1U;
    endpoint->wire_busy = 1U;
    endpoint->mem.stream_tx[0] = 0U;
    memset(&submission, 0, sizeof submission);
    submission.token = tx->outer_token;
    submission.peer = PEER(endpoint, handle);
    submission.frame.data = endpoint->mem.stream_tx;
    submission.frame.size = 1U;
    (void)now;
    submission.not_after = UINT64_MAX;
    submission.complete = on_wire_complete;
    submission.owner = endpoint;
    status = endpoint->outer.submit(endpoint->outer.context, &submission);
    if (status != DMP_OK) {
        memset(tx, 0, sizeof *tx);
        endpoint->wire_busy = 0U;
        PEER(endpoint, sync_tx) = 0U;
        return status;
    }
    endpoint->accepted_tx_generation++;
    return DMP_OK;
}
#endif

static dmp_status inner_submit(void *context, const dmp_tx_submission *submission)
{
    dmp_endpoint *endpoint = context;
    const dmp_reliability_adapter_slot *adapter;
    if (endpoint == NULL || submission == NULL) {
        return DMP_INVALID_ARGUMENT;
    }
    if (select_peer(endpoint, submission->peer) != DMP_OK) {
        return DMP_STALE_HANDLE;
    }
    if (submission->token.slot >= endpoint->reliability.storage.adapter_capacity) {
        return DMP_STALE_HANDLE;
    }
    adapter = &endpoint->reliability.storage.adapters[submission->token.slot];
    if (adapter->live == 0U || adapter->generation != submission->token.generation ||
        !dmp_peer_handle_equal(adapter->peer, submission->peer)) {
        return DMP_STALE_HANDLE;
    }
    return submit_wire(endpoint, KIND_REL, submission->frame, adapter->context,
                       submission->complete, submission->owner, submission->token,
                       submission->not_after);
}

static dmp_status inner_cancel(void *context, dmp_tx_token token)
{
    dmp_endpoint *endpoint = context;
    const dmp_endpoint_tx *tx;
    if (endpoint == NULL || endpoint->outer.cancel == NULL) {
        return DMP_INVALID_ARGUMENT;
    }
    tx = &endpoint->tx;
    if (endpoint->wire_busy != 0U && tx->kind == KIND_REL && tx->inner_token.slot == token.slot &&
        tx->inner_token.generation == token.generation) {
        return endpoint->outer.cancel(endpoint->outer.context, tx->outer_token);
    }
    return DMP_INVALID_ARGUMENT;
}

static void cancel_receipts_after(dmp_endpoint *endpoint, dmp_identity_handle context,
                                   dmp_time_ms bound)
{
    const dmp_endpoint_tx *tx = &endpoint->tx;
    dmp_reliability_adapter_slot *adapter;
    if (endpoint->wire_busy == 0U || tx->kind != KIND_REL ||
        !dmp_identity_handle_equal(tx->context, context) ||
        tx->inner_token.slot >= endpoint->reliability.storage.adapter_capacity) {
        return;
    }
    adapter = &endpoint->reliability.storage.adapters[tx->inner_token.slot];
    if (adapter->live != 0U && adapter->receipt_kind != 0U && !adapter->completion_ready &&
        adapter->generation == tx->inner_token.generation &&
        !adapter->receipt_cancel_requested && adapter->not_after > bound) {
        adapter->receipt_cancel_requested = true;
        (void)endpoint->outer.cancel(endpoint->outer.context, tx->outer_token);
    }
}

static dmp_status require_span(size_t need, const void *data, size_t have)
{
    if (need == 0U) {
        return DMP_OK;
    }
    if (data == NULL || have < need) {
        return DMP_INVALID_ARGUMENT;
    }
    return DMP_OK;
}

size_t dmp_endpoint_handshake_admission_size(void)
{
#if defined(DMP_ENDPOINT_NONE_ONLY)
    return 0U;
#else
    return dmp_hs_admission_size();
#endif
}

size_t dmp_endpoint_handshake_admission_alignment(void)
{
#if defined(DMP_ENDPOINT_NONE_ONLY)
    return 0U;
#else
    return dmp_hs_admission_alignment();
#endif
}

dmp_status dmp_endpoint_init(dmp_endpoint *endpoint, const dmp_endpoint_storage *storage,
                             dmp_time_ms now)
{
    dmp_reliability_storage rel;
    dmp_reassembly_storage assembly;
#if DMP_ENABLE_ENDPOINT_STREAM_R
    dmp_stream_config stream;
    dmp_buffer stream_storage;
    uint64_t stream_timeout_ms = 0U;
#endif
    dmp_admitted_profile admitted_profile;
    const dmp_admitted_profile *profile;
#if !defined(DMP_ENDPOINT_NONE_ONLY)
    dmp_hs_admission_limits hs_limits;
#endif
    size_t stream_bound = 0U;
    size_t stream_rx_need = 0U;
    size_t data_stride = 0U;
    uint64_t required_identities;
    bool needs_fragment_frame = false;
    uint64_t required_freshness = 0U;
    dmp_status status;
    if (endpoint == NULL || storage == NULL || storage->profile == NULL ||
        storage->transport == NULL || storage->notice == NULL || storage->context.security > 1U ||
        (storage->maximum_grant_count != 0U && storage->maximum_grants == NULL)) {
        return DMP_INVALID_ARGUMENT;
    }
    if (storage->profile_authority != NULL &&
        !dmp_config_equal(storage->profile, storage->profile_authority)) {
        return DMP_AUTHENTICATION_FAILURE;
    }
    status = dmp_config_admit(storage->profile, &admitted_profile);
    if (status != DMP_OK) {
        return status;
    }
    profile = &admitted_profile;
    for (size_t i = 0U; i < DMP_PROFILE_SERVICE_COUNT; i++) {
        if (profile->data[i].validate &&
            (storage->validate_data == NULL || storage->read_time == NULL)) {
            return DMP_INVALID_ARGUMENT;
        }
        if (profile->recovery[i] == DMP_PROFILE_RECOVERY_SELECTIVE32) {
            needs_fragment_frame = true;
        }
        if ((profile->data[i].modes & DMP_DATA_BEST_EFFORT) != 0U) {
            needs_fragment_frame = true;
            if (profile->data[i].max_bytes > data_stride) {
                data_stride = profile->data[i].max_bytes;
            }
        }
    }
    /* Each peer can retain an active and a draining identity. */
    required_identities = (uint64_t)profile->peers * 2U;
    if (profile->peers == 0U ||
        storage->peer_states == NULL ||
        storage->peer_state_capacity < profile->peers ||
        !peer_product_fits_size(profile->peers, sizeof *storage->peer_states) ||
        required_identities - 1U > UINT32_MAX ||
        required_identities > SIZE_MAX / sizeof *storage->identity_slots ||
        storage->identity_slots == NULL ||
        storage->identity_capacity < required_identities ||
        ((profile->security_mode == DMP_PROFILE_SECURITY_SEC1) !=
         (storage->context.security == 1U))) {
        return DMP_INVALID_ARGUMENT;
    }
#if defined(DMP_ENDPOINT_NONE_ONLY)
    if (storage->handshake_admission != NULL) {
        return DMP_UNSUPPORTED;
    }
#else
    const bool admission_required = profile->peers > 1U &&
                                    profile->security_mode == DMP_PROFILE_SECURITY_SEC1;
    if (admission_required &&
        (storage->handshake_admission == NULL ||
         storage->handshake_max_pending == 0U || storage->handshake_max_scratch == 0U ||
         storage->handshake_global_work == 0U || storage->handshake_ingress_work == 0U)) {
        return DMP_UNSUPPORTED;
    }
    if (storage->handshake_admission != NULL &&
        (storage->handshake_admission_capacity < dmp_endpoint_handshake_admission_size() ||
         (uintptr_t)storage->handshake_admission %
                 dmp_endpoint_handshake_admission_alignment() != 0U)) {
        return admission_required ? DMP_UNSUPPORTED : DMP_INVALID_ARGUMENT;
    }
#endif
    if (storage->framing_mode == DMP_ENDPOINT_FRAMING_STREAM_R) {
#if DMP_ENABLE_ENDPOINT_STREAM_R
        status = stream_partial_timeout(profile, &stream_timeout_ms);
        if (status != DMP_OK) {
            return status;
        }
        status = dmp_stream_encoded_bound(DMP_STREAM_R, max_core_mtu(profile),
                                          &stream_bound);
        if (status != DMP_OK) {
            return status;
        }
#else
        return DMP_UNSUPPORTED;
#endif
    } else if (storage->framing_mode == DMP_ENDPOINT_FRAMING_PACKET) {
        stream_bound = 0U;
        if (profile->encoded_mtu < max_core_mtu(profile)) {
            return DMP_INVALID_ARGUMENT;
        }
    } else {
        return DMP_INVALID_ARGUMENT;
    }
    if (!peer_product_fits_size(profile->peers, stream_bound)) {
        return DMP_LIMIT_EXHAUSTED;
    }
    stream_rx_need = (size_t)profile->peers * stream_bound;
    if (profile->message_bytes == 0U ||
        !peer_product_fits_size(profile->peers, profile->message_bytes)) {
        return DMP_LIMIT_EXHAUSTED;
    }
    if (storage->transport->submit == NULL || storage->transport->cancel == NULL ||
        (storage->framing_mode == DMP_ENDPOINT_FRAMING_STREAM_R &&
         profile->encoded_mtu < stream_bound) ||
        storage->transport->caps.max_frame_bytes < profile->encoded_mtu ||
        (profile->tx_borrow ? 1 : 0) !=
            (storage->transport->caps.ownership == DMP_TX_BORROW ? 1 : 0) ||
        profile->synchronous_completion != storage->transport->caps.synchronous_completion) {
        return DMP_INVALID_ARGUMENT;
    }
    if (profile->freshness_required_mask != 0U) {
        if (storage->context.security != 1U) {
            return DMP_UNSUPPORTED;
        }
        required_freshness = required_identities * profile->freshness_tokens_per_association;
        if (required_freshness - 1U > UINT32_MAX ||
            required_freshness > SIZE_MAX / sizeof *storage->freshness_slots ||
            storage->freshness_capacity < required_freshness || storage->freshness_slots == NULL) {
            return DMP_INVALID_ARGUMENT;
        }
    }
    if (!peer_product_fits_size(profile->peers, data_stride) ||
        require_span((size_t)profile->peers * data_stride, storage->fragment_message,
                     storage->fragment_message_capacity) != DMP_OK ||
        (needs_fragment_frame && require_span(max_core_mtu(profile), storage->fragment_frame,
                                             storage->fragment_frame_capacity) != DMP_OK) ||
        (storage->framing_mode == DMP_ENDPOINT_FRAMING_STREAM_R &&
         require_span(profile->encoded_mtu, storage->stream_tx,
                      storage->stream_tx_capacity) != DMP_OK) ||
        (storage->framing_mode == DMP_ENDPOINT_FRAMING_STREAM_R &&
         require_span(stream_rx_need, storage->stream_rx, storage->stream_rx_capacity) != DMP_OK) ||
        storage->assembly_capacity < profile->assembly_slots ||
        storage->tombstone_capacity < profile->assembly_tombstone_slots) {
        return DMP_INVALID_ARGUMENT;
    }
    memset(endpoint, 0, sizeof *endpoint);
    endpoint->profile = admitted_profile;
    endpoint->mem = *storage;
    endpoint->mem.freshness_capacity = (size_t)required_freshness;
    endpoint->mem.profile_authority = NULL;
    endpoint->data_best_effort_stride = data_stride;
    endpoint->mem.profile = &endpoint->profile;
    endpoint->peers = storage->peer_states;
    memset(endpoint->peers, 0,
           (size_t)endpoint->profile.peers * sizeof *endpoint->peers);
    endpoint->notice = storage->notice;
    endpoint->notice_user = storage->notice_user;
    endpoint->validate_request = storage->validate_request;
    endpoint->validate_request_user = storage->validate_request_user;
    endpoint->validate_result = storage->validate_result;
    endpoint->outer = *storage->transport;
    endpoint->handshake_admission = storage->handshake_admission;
    endpoint->tx_generation = 1U;
    endpoint->stream_rx_stride = stream_bound;
    endpoint->peers[0].handle.slot = 0U;
    endpoint->peers[0].handle.generation = 1U;
    endpoint->peers[0].live = 1U;
    endpoint->peers[0].sync_pending =
        storage->framing_mode == DMP_ENDPOINT_FRAMING_STREAM_R ? 1U : 0U;
    endpoint->peer_count = 1U;
    endpoint->active_peer_slot = 0U;
    if (required_freshness != 0U) {
        memset(storage->freshness_slots, 0,
               (size_t)required_freshness * sizeof(dmp_endpoint_freshness_slot));
    }
    status = dmp_identity_table_init(&endpoint->identity, storage->identity_slots,
                                     (size_t)required_identities);
    if (status != DMP_OK) {
        return status;
    }
#if !defined(DMP_ENDPOINT_NONE_ONLY)
    if (endpoint->handshake_admission != NULL) {
        hs_limits.max_pending = storage->handshake_max_pending;
        hs_limits.max_scratch = storage->handshake_max_scratch;
        hs_limits.global_work = storage->handshake_global_work;
        hs_limits.ingress_work = storage->handshake_ingress_work;
        status = from_hs(dmp_hs_admission_init(endpoint->handshake_admission, &hs_limits));
        if (status != DMP_OK) {
            return status;
        }
    }
#endif
    status = dmp_identity_context_open(&endpoint->identity, &storage->context, &PEER(endpoint, context));
    if (status != DMP_OK) {
        return status;
    }
    if (endpoint->profile.peers > 1U) {
        status = dmp_identity_context_retain(&endpoint->identity, PEER(endpoint, context));
        if (status != DMP_OK) {
            return status;
        }
        PEER(endpoint, context_owned) = 1U;
    }
    memset(&assembly, 0, sizeof assembly);
    assembly.profile = &endpoint->profile;
    assembly.identity = &endpoint->identity;
    assembly.assemblies = storage->assemblies;
    assembly.assembly_capacity = storage->assembly_capacity;
    assembly.tombstones = storage->tombstones;
    assembly.tombstone_capacity = storage->tombstone_capacity;
    assembly.data_completions = storage->data_completions;
    assembly.data_completion_capacity = storage->data_completion_capacity;
    assembly.payloads = storage->assembly_payload;
    assembly.payload_capacity = storage->assembly_payload_capacity;
    assembly.metadata = storage->assembly_metadata;
    assembly.metadata_capacity = storage->assembly_metadata_capacity;
    /* A profile with fragments == 1 explicitly disables fragmentation. Keep
     * the reassembly engine uninitialized in that case; the parser's matching
     * max_fragments bound rejects every FRAG frame before take_fragment(). */
    if (endpoint->profile.fragments >= 2U) {
        status = dmp_reassembly_init(&endpoint->reassembly, &assembly, &endpoint->profile,
                                     &endpoint->identity);
        if (status != DMP_OK) {
            return status;
        }
    }
    endpoint->inner.context = endpoint;
    endpoint->inner.submit = inner_submit;
    endpoint->inner.cancel = inner_cancel;
    endpoint->inner.caps.max_frame_bytes = max_core_mtu(&endpoint->profile);
    endpoint->inner.caps.ownership = endpoint->profile.tx_borrow ? DMP_TX_BORROW : DMP_TX_COPY;
    endpoint->inner.caps.synchronous_completion = endpoint->profile.synchronous_completion;
    memset(&rel, 0, sizeof rel);
    rel.profile = &endpoint->profile;
    rel.identity = &endpoint->identity;
    rel.context = PEER(endpoint, context);
    rel.transport = &endpoint->inner;
    rel.encode = encode_logical;
    rel.encode_context = endpoint;
    rel.notice = on_reliability_notice;
    rel.notice_user = endpoint;
    rel.senders = storage->senders;
    rel.sender_capacity = storage->sender_capacity;
    rel.sender_payload = storage->sender_payload;
    rel.sender_payload_capacity = storage->sender_payload_capacity;
    rel.results = storage->results;
    rel.result_capacity = storage->result_capacity;
    rel.result_payload = storage->result_payload;
    rel.result_payload_capacity = storage->result_payload_capacity;
    rel.history = storage->history;
    rel.history_capacity = storage->history_capacity;
    rel.correlations = storage->correlations;
    rel.correlation_capacity = storage->correlation_capacity;
    rel.history_metadata = storage->history_metadata;
    rel.history_metadata_capacity = storage->history_metadata_capacity;
    rel.correlation_metadata = storage->correlation_metadata;
    rel.correlation_metadata_capacity = storage->correlation_metadata_capacity;
    rel.adapters = storage->adapters;
    rel.adapter_capacity = storage->adapter_capacity;
    rel.frames = storage->frames;
    rel.frame_capacity = storage->frame_capacity;
    status = dmp_reliability_init(&endpoint->reliability, &rel);
    if (status != DMP_OK) {
        return status;
    }
    status = select_active_route(endpoint);
    if (status != DMP_OK) {
        (void)dmp_reliability_close(&endpoint->reliability, now);
        return status;
    }
#if DMP_ENABLE_ENDPOINT_STREAM_R
    if (endpoint->mem.framing_mode == DMP_ENDPOINT_FRAMING_STREAM_R) {
        memset(&stream, 0, sizeof stream);
        stream.mode = DMP_STREAM_R;
        stream.max_core_bytes = receive_core_mtu(endpoint);
        stream.partial_timeout_ms = stream_timeout_ms;
        stream_storage.data = storage->stream_rx;
        stream_storage.capacity = endpoint->stream_rx_stride;
        status = dmp_stream_init(&PEER(endpoint, decoder), stream, stream_storage, now);
        if (status != DMP_OK) {
            (void)dmp_reliability_close(&endpoint->reliability, now);
            return status;
        }
    }
#endif
    if (!secured(endpoint) && endpoint->profile.peers == 1U) {
        /* The initial NONE peer owns its retain just like a peer added later.
         * Transfer reliability's single-peer retain without changing its count. */
        endpoint->reliability.context_retained = 0U;
        PEER(endpoint, context_owned) = 1U;
    }
    endpoint->initialized = 1U;
    return DMP_OK;
}

dmp_status dmp_endpoint_add_peer(dmp_endpoint *endpoint,
                                 const dmp_identity_context_config *context,
                                 dmp_time_ms now, dmp_peer_handle *out)
{
    dmp_endpoint_peer_state *peer = NULL;
#if DMP_ENABLE_ENDPOINT_STREAM_R
    dmp_stream_config stream;
    dmp_buffer stream_storage;
    uint64_t stream_timeout_ms = 0U;
#endif
    dmp_identity_handle identity;
    uint32_t slot;
    uint64_t generation;
    dmp_status status;
    if (!ready(endpoint) || context == NULL || out == NULL ||
        (endpoint->profile.peers <= 1U &&
         endpoint->profile.security_mode != DMP_PROFILE_SECURITY_NONE) ||
        context->security > 1U || context->security != endpoint->mem.context.security ||
        context->local.namespace_id != endpoint->profile.namespace_id ||
        context->peer.namespace_id != endpoint->profile.namespace_id ||
        context->peer.origin_id == 0U || context->peer.origin_id == context->local.origin_id ||
        context->local.origin_id != endpoint->mem.context.local.origin_id ||
        (context->security == 0U &&
         context->local.epoch != endpoint->mem.context.local.epoch)) {
        return DMP_INVALID_ARGUMENT;
    }
    if (endpoint->peer_count >= endpoint->profile.peers) {
        return DMP_QUOTA_EXHAUSTED;
    }
#if DMP_ENABLE_ENDPOINT_STREAM_R
    if (endpoint->mem.framing_mode == DMP_ENDPOINT_FRAMING_STREAM_R) {
        status = stream_partial_timeout(&endpoint->profile, &stream_timeout_ms);
        if (status != DMP_OK) {
            return status;
        }
    }
#endif
    /* Check every live identity before choosing a reusable slot. Otherwise an
     * early free slot can hide a duplicate principal in a later slot. */
    for (slot = 0U; slot < endpoint->profile.peers; slot++) {
        dmp_endpoint_peer_state *candidate = &endpoint->peers[slot];
        if (context->security == 0U &&
            dmp_message_origin_equal(candidate->retired_none_peer, context->peer)) {
            return DMP_DUPLICATE;
        }
        if (candidate->live != 0U) {
            const dmp_identity_slot *identity_slot =
                candidate->context.slot < endpoint->identity.capacity
                    ? &endpoint->identity.slots[candidate->context.slot]
                    : NULL;
            if (identity_slot != NULL && identity_slot->generation == candidate->context.generation &&
                identity_slot->peer.namespace_id == context->peer.namespace_id &&
                identity_slot->peer.origin_id == context->peer.origin_id) {
                return DMP_DUPLICATE;
            }
        }
    }
    for (slot = 0U; slot < endpoint->profile.peers; slot++) {
        dmp_endpoint_peer_state *candidate = &endpoint->peers[slot];
        if (candidate->live != 0U || candidate->retirement_requested != 0U) {
            continue;
        }
        if (candidate->retirement_requested == 0U && candidate->handle.generation == 0U) {
            peer = candidate;
            break;
        }
        if (candidate->retirement_requested == 0U && candidate->handle.generation != 0U) {
            peer = candidate;
            break;
        }
    }
    if (peer == NULL) {
        return DMP_QUOTA_EXHAUSTED;
    }
    slot = (uint32_t)(peer - endpoint->peers);
    generation = peer->handle.generation == 0U ? 1U : peer->handle.generation;
    status = dmp_identity_context_open(&endpoint->identity, context, &identity);
    if (status != DMP_OK) {
        return status;
    }
    status = dmp_identity_context_retain(&endpoint->identity, identity);
    if (status != DMP_OK) {
        (void)dmp_identity_context_begin_drain(&endpoint->identity, identity, 0U);
        (void)dmp_identity_context_retire(&endpoint->identity, identity, 0U);
        return status;
    }
    memset(peer, 0, sizeof *peer);
    peer->handle.slot = slot;
    peer->handle.generation = generation;
    peer->context = identity;
    peer->context_owned = 1U;
    peer->live = 1U;
    peer->sync_pending =
        endpoint->mem.framing_mode == DMP_ENDPOINT_FRAMING_STREAM_R ? 1U : 0U;
    endpoint->active_peer_slot = slot;
#if DMP_ENABLE_ENDPOINT_STREAM_R
    if (endpoint->mem.framing_mode == DMP_ENDPOINT_FRAMING_STREAM_R) {
        memset(&stream, 0, sizeof stream);
        stream.mode = DMP_STREAM_R;
        stream.max_core_bytes = receive_core_mtu(endpoint);
        stream.partial_timeout_ms = stream_timeout_ms;
        stream_storage.data = endpoint->mem.stream_rx + (size_t)slot * endpoint->stream_rx_stride;
        stream_storage.capacity = endpoint->stream_rx_stride;
        status = dmp_stream_init(&peer->decoder, stream, stream_storage, now);
        if (status != DMP_OK) {
            (void)dmp_identity_context_release(&endpoint->identity, identity);
            (void)dmp_identity_context_begin_drain(&endpoint->identity, identity, 0U);
            (void)dmp_identity_context_retire(&endpoint->identity, identity, 0U);
            memset(peer, 0, sizeof *peer);
            peer->handle.slot = slot;
            peer->handle.generation = generation;
            return status;
        }
    }
#endif
    endpoint->peer_count++;
    status = select_active_route(endpoint);
    if (status != DMP_OK) {
        endpoint->peer_count--;
        (void)dmp_identity_context_release(&endpoint->identity, identity);
        (void)dmp_identity_context_begin_drain(&endpoint->identity, identity, now);
        (void)dmp_identity_context_retire(&endpoint->identity, identity, now);
        memset(peer, 0, sizeof *peer);
        peer->handle.slot = slot;
        peer->handle.generation = generation;
        return status;
    }
    *out = peer->handle;
    return DMP_OK;
}

static bool identity_slot_available(const dmp_identity_table *table)
{
    for (size_t i = 0U; i < table->capacity; i++) {
        const dmp_identity_slot *slot = &table->slots[i];
        if (slot->state == DMP_IDENTITY_SLOT_UNUSED && slot->generation != UINT64_MAX) {
            return true;
        }
    }
    return false;
}

dmp_status dmp_endpoint_replace_none_peer_context(
    dmp_endpoint *endpoint, dmp_peer_handle peer,
    const dmp_identity_context_config *context, dmp_time_ms now,
    dmp_peer_handle *out)
{
    dmp_status status;
    int old_generation_retired = 0;
    uint32_t slot;

    if (!ready(endpoint) || context == NULL || out == NULL || peer.generation == 0U ||
        endpoint->profile.security_mode != DMP_PROFILE_SECURITY_NONE ||
        context->security != 0U || peer.slot >= endpoint->profile.peers ||
        context->local.namespace_id != endpoint->profile.namespace_id ||
        context->peer.namespace_id != endpoint->profile.namespace_id ||
        context->peer.origin_id == 0U ||
        context->peer.origin_id == context->local.origin_id ||
        context->local.origin_id != endpoint->mem.context.local.origin_id ||
        context->local.epoch != endpoint->mem.context.local.epoch) {
        return DMP_INVALID_ARGUMENT;
    }

    /* Duplicate identity admission must be known before revoking this peer.
     * add_peer performs the same check, but only after replacement would have
     * irreversibly retired the current generation. */
    for (slot = 0U; slot < endpoint->profile.peers; slot++) {
        const dmp_endpoint_peer_state *candidate = &endpoint->peers[slot];
        const dmp_identity_slot *identity_slot;
        if (slot == peer.slot || candidate->live == 0U ||
            candidate->context.slot >= endpoint->identity.capacity) {
            continue;
        }
        identity_slot = &endpoint->identity.slots[candidate->context.slot];
        if (identity_slot->generation == candidate->context.generation &&
            identity_slot->peer.namespace_id == context->peer.namespace_id &&
            identity_slot->peer.origin_id == context->peer.origin_id) {
            return DMP_DUPLICATE;
        }
    }

    status = select_peer(endpoint, peer);
    if (status == DMP_OK) {
        const dmp_identity_slot *identity = &endpoint->identity.slots[PEER(endpoint, context).slot];
        if (dmp_message_origin_equal(identity->peer, context->peer)) {
            return DMP_DUPLICATE;
        }
        if (PEER(endpoint, revoked) == 0U) {
            /* An earlier generation can still hold its identity after the peer
             * slot is reused. Keep this route active unless a spare is free or
             * revocation can release this peer's sole retain and reuse its slot. */
            if (!identity_slot_available(&endpoint->identity) &&
                (PEER(endpoint, context_owned) == 0U || identity->retained != 1U ||
                 identity->generation == UINT64_MAX)) {
                return DMP_BUSY;
            }
            status = dmp_endpoint_revoke_peer(endpoint, peer, now);
            if (status != DMP_OK) {
                return status;
            }
        }
        if (endpoint->peers[peer.slot].live != 0U) {
            return DMP_BUSY;
        }
        old_generation_retired = 1;
    } else if (status == DMP_STALE_HANDLE && peer.generation != UINT64_MAX) {
        const dmp_endpoint_peer_state *retired = &endpoint->peers[peer.slot];
        /* A previous call may have revoked this generation but returned BUSY
         * while an accepted outer send was still outstanding. Permit retry
         * only for the immediately retired generation and only while the slot
         * remains free; another owner cannot be displaced by this operation. */
        if (retired->live == 0U && retired->retirement_requested == 0U &&
            retired->handle.generation == peer.generation + 1U) {
            if (dmp_message_origin_equal(retired->retired_none_peer, context->peer)) {
                return DMP_DUPLICATE;
            }
            old_generation_retired = 1;
        }
    }
    if (!old_generation_retired) {
        return status == DMP_OK ? DMP_STALE_HANDLE : status;
    }
    return dmp_endpoint_add_peer(endpoint, context, now, out);
}

struct dmp_hs_admission *dmp_endpoint_handshake_admission(dmp_endpoint *endpoint)
{
    if (!ready(endpoint) || endpoint->handshake_admission == NULL) {
        return NULL;
    }
    return endpoint->handshake_admission;
}

static uint32_t permit_mask(const dmp_endpoint *endpoint, uint32_t principal, uint32_t service)
{
    uint32_t mask = 0U;
    uint8_t index;

    if (PEER(endpoint, grants_set) == 0U) {
        return 0U;
    }
    for (index = 0U; index < PEER(endpoint, grant_count); index++) {
        const dmp_endpoint_grant *grant = &PEER(endpoint, grants)[index];
        if (grant->principal == principal && grant->service_id == service) {
            mask |= grant->permit;
        }
    }
    return mask;
}

static uint32_t policy_mask(const dmp_endpoint *endpoint, uint32_t principal, uint32_t service)
{
    uint32_t mask = 0U;
    size_t index;
    for (index = 0U; index < endpoint->mem.maximum_grant_count; index++) {
        const dmp_endpoint_grant *grant = &endpoint->mem.maximum_grants[index];
        if (grant->principal == principal && grant->service_id == service) {
            mask |= grant->permit;
        }
    }
    return mask;
}

static int action_allowed(const dmp_endpoint *endpoint, uint32_t principal, uint32_t service,
                          uint32_t need)
{
    if (!secured(endpoint)) {
        return (policy_mask(endpoint, principal, service) & need) == need;
    }
    if (PEER(endpoint, revoked) != 0U || PEER(endpoint, grants_set) == 0U || need == 0U) {
        return 0;
    }
    return (permit_mask(endpoint, principal, service) & need) == need;
}

static int local_action(const dmp_endpoint *endpoint, uint32_t service, uint32_t need)
{
    const dmp_identity_slot *slot;

    if (PEER(endpoint, context).slot >= endpoint->identity.capacity) {
        return 0;
    }
    slot = &endpoint->identity.slots[PEER(endpoint, context).slot];
    if (slot->generation != PEER(endpoint, context).generation) {
        return 0;
    }
    if (service == 0U) {
        return action_allowed(endpoint, slot->local.origin_id, 0U, DMP_ENDPOINT_PERMIT_CONTROL);
    }
    return action_allowed(endpoint, slot->local.origin_id, service, need);
}

static int can_request_freshness(const dmp_endpoint *endpoint, uint32_t principal)
{
    size_t index;
    if (!action_allowed(endpoint, principal, 0U, DMP_ENDPOINT_PERMIT_CONTROL)) {
        return 0;
    }
    for (index = 0U; index < DMP_PROFILE_SERVICE_COUNT; index++) {
        uint32_t service = endpoint->profile.service_id[index];
        if (freshness_required(&endpoint->profile, service) &&
            (action_allowed(endpoint, principal, service, DMP_ENDPOINT_PERMIT_REQ) ||
             ((endpoint->profile.data[index].modes & DMP_DATA_ACKNOWLEDGED) != 0U &&
              action_allowed(endpoint, principal, service, DMP_ENDPOINT_PERMIT_DATA)))) {
            return 1;
        }
    }
    return 0;
}

static void freshness_clear_attempt(dmp_endpoint *endpoint, dmp_peer_handle peer,
                                    uint32_t attempt)
{
    size_t i;
    for (i = 0U; i < endpoint->mem.freshness_capacity; i++) {
        dmp_endpoint_freshness_slot *slot = &endpoint->mem.freshness_slots[i];
        if (slot->state != DMP_ENDPOINT_FRESHNESS_EMPTY && dmp_peer_handle_equal(slot->peer, peer) &&
            slot->attempt == attempt) {
            memset(slot, 0, sizeof *slot);
        }
    }
}

static void freshness_consume_key(dmp_endpoint *endpoint, dmp_message_key key, uint32_t service)
{
    size_t i;
    for (i = 0U; i < endpoint->mem.freshness_capacity; i++) {
        dmp_endpoint_freshness_slot *slot = &endpoint->mem.freshness_slots[i];
        if (slot->state == DMP_ENDPOINT_FRESHNESS_BOUND && dmp_peer_handle_equal(slot->peer, PEER(endpoint, handle)) &&
            slot->principal == key.origin.origin_id &&
            slot->peer_epoch == key.origin.epoch && slot->bound_seq == key.seq &&
            slot->service_id == service) {
            slot->state = DMP_ENDPOINT_FRESHNESS_CONSUMED;
        }
    }
}

static void freshness_consume_frame(dmp_endpoint *endpoint, const dmp_frame_view *frame,
                                    uint32_t service, dmp_identity_handle context,
                                    dmp_time_ms now)
{
    dmp_message_key source;
    if (frame != NULL && freshness_required(&endpoint->profile, service) &&
        freshness_command(frame->fields.type) &&
        dmp_identity_source_key(frame, &endpoint->identity, context, now, &source) == DMP_OK) {
        freshness_consume_key(endpoint, source, service);
    }
}

static void freshness_maintenance(dmp_endpoint *endpoint, dmp_time_ms now)
{
    size_t i;
    for (i = 0U; i < endpoint->mem.freshness_capacity; i++) {
        dmp_endpoint_freshness_slot *slot = &endpoint->mem.freshness_slots[i];
        if (slot->state == DMP_ENDPOINT_FRESHNESS_EMPTY ||
            slot->state == DMP_ENDPOINT_FRESHNESS_RESERVED) {
            continue;
        }
        if (slot->state == DMP_ENDPOINT_FRESHNESS_ISSUED &&
            dmp_deadline_reached(now, slot->expires_at)) {
            slot->state = DMP_ENDPOINT_FRESHNESS_CONSUMED;
        }
        if (slot->grant_request_live != 0U &&
            (slot->result_slot >= endpoint->reliability.storage.result_capacity ||
             endpoint->reliability.storage.results[slot->result_slot].live == 0U ||
             endpoint->reliability.storage.results[slot->result_slot].generation != slot->result_generation)) {
            slot->grant_request_live = 0U;
        }
        if (slot->grant_request_live == 0U && dmp_deadline_reached(now, slot->record_until)) {
            memset(slot, 0, sizeof *slot);
        }
    }
}

static int freshness_identity_retained(const dmp_endpoint *endpoint, dmp_message_key key,
                                       uint32_t service, uint8_t type)
{
    size_t i;
    for (i = 0U; i < endpoint->reliability.storage.history_capacity; i++) {
        const dmp_reliability_history_slot *history = &endpoint->reliability.storage.history[i];
        if (history->live != 0U && dmp_peer_handle_equal(history->peer, PEER(endpoint, handle)) &&
            dmp_message_key_equal(history->source, key) &&
            history->service_id == service && history->shape.type == type) {
            return 1;
        }
    }
    for (i = 0U; i < endpoint->reliability.storage.result_capacity; i++) {
        const dmp_reliability_result_slot *result = &endpoint->reliability.storage.results[i];
        if (result->live != 0U && dmp_peer_handle_equal(result->peer, PEER(endpoint, handle)) &&
            dmp_message_key_equal(result->request, key) &&
            result->service_id == service) {
            return 1;
        }
    }
    return 0;
}

static void use_context(dmp_endpoint *endpoint, dmp_identity_handle handle)
{
    (void)dmp_reliability_select_route(&endpoint->reliability, PEER(endpoint, handle), handle);
}

static void cancel_epoch_senders(dmp_endpoint *endpoint, dmp_time_ms now, int only_past_drain)
{
    size_t index;

    for (index = 0U; index < endpoint->reliability.storage.sender_capacity; index++) {
        dmp_reliability_sender_slot *sender = &endpoint->reliability.storage.senders[index];
        dmp_reliability_handle handle;

        if (sender->live == 0U ||
            !dmp_peer_handle_equal(sender->peer, PEER(endpoint, handle)) ||
            (sender->kind != DMP_REL_SENDER_REQUEST && sender->kind != DMP_REL_SENDER_DATA) ||
            sender->phase == DMP_REL_PHASE_TERMINAL) {
            continue;
        }
        if (PEER(endpoint, drain_live) != 0U && sender->own.origin.epoch != PEER(endpoint, drain_local_epoch)) {
            continue;
        }
        if (only_past_drain && PEER(endpoint, drain_live) != 0U &&
            sender->send_deadline <= PEER(endpoint, drain_not_after) &&
            sender->result_deadline <= PEER(endpoint, drain_not_after)) {
            continue;
        }
        handle.slot = (uint32_t)index;
        handle.generation = sender->generation;
        handle.peer = sender->peer;
        (void)dmp_reliability_cancel(&endpoint->reliability, handle, now);
    }
}

static dmp_status retire_identity_context(dmp_endpoint *endpoint, dmp_identity_handle context,
                                          dmp_time_ms now)
{
    dmp_status status = dmp_identity_context_retire(&endpoint->identity, context, now);

    if (endpoint->profile.fragments >= 2U &&
        (status == DMP_OK || status == DMP_STALE_HANDLE) &&
        (size_t)context.slot < endpoint->identity.capacity) {
        const dmp_identity_slot *slot = &endpoint->identity.slots[context.slot];

        /* A stale result can mean an earlier retirement succeeded but its
         * reassembly cleanup had to be retried. Require the same unused
         * generation before clearing any context-scoped tombstones. */
        if (slot->generation == context.generation && slot->state == DMP_IDENTITY_SLOT_UNUSED) {
            dmp_status cleanup = dmp_reassembly_context_retired(&endpoint->reassembly, context);
            if (cleanup != DMP_OK) {
                return cleanup;
            }
        }
    }
    return status;
}

static void end_drain(dmp_endpoint *endpoint, dmp_time_ms now)
{
    dmp_status retired;

    if (PEER(endpoint, drain_live) == 0U) {
        return;
    }
    cancel_epoch_senders(endpoint, now, 0);
    if (PEER(endpoint, data).live &&
        PEER(endpoint, data).source.origin.epoch == PEER(endpoint, drain_local_epoch)) {
        stop_unack_data(endpoint, &endpoint->peers[endpoint->active_peer_slot], now);
    }
    if (PEER(endpoint, association) != NULL) {
        (void)dmp_hs_cancel(PEER(endpoint, association), PEER(endpoint, drain_attempt));
    }
    /* Reassembly may still retain the draining context. Leave the slot and
     * retry on a later poll once that retain drops. */
    retired = retire_identity_context(endpoint, PEER(endpoint, drain_context), now);
    if (retired != DMP_OK && retired != DMP_STALE_HANDLE) {
        return;
    }
    if (release_association_reservation(&endpoint->peers[endpoint->active_peer_slot],
                                        1) != DMP_OK) {
        return;
    }
    freshness_clear_attempt(endpoint, PEER(endpoint, handle), PEER(endpoint, drain_attempt));
    PEER(endpoint, drain_live) = 0U;
}

static void expire_drain(dmp_endpoint *endpoint, dmp_time_ms now)
{
    if (PEER(endpoint, drain_live) != 0U && now >= PEER(endpoint, drain_not_after)) {
        end_drain(endpoint, now);
    }
}

static void clear_peer_freshness(dmp_endpoint *endpoint, dmp_peer_handle peer)
{
    size_t i;
    for (i = 0U; i < endpoint->mem.freshness_capacity; i++) {
        if (endpoint->mem.freshness_slots[i].state != DMP_ENDPOINT_FRESHNESS_EMPTY &&
            dmp_peer_handle_equal(endpoint->mem.freshness_slots[i].peer, peer)) {
            memset(&endpoint->mem.freshness_slots[i], 0,
                   sizeof endpoint->mem.freshness_slots[i]);
        }
    }
}

static int peer_has_outer_tx(const dmp_endpoint *endpoint, dmp_peer_handle peer)
{
    return endpoint->wire_busy != 0U && dmp_peer_handle_equal(endpoint->tx.peer, peer);
}

static void retire_revoked_peers(dmp_endpoint *endpoint, dmp_time_ms now)
{
    uint32_t i;
    for (i = 0U; i < endpoint->profile.peers; i++) {
        dmp_endpoint_peer_state *peer = &endpoint->peers[i];
        dmp_identity_slot *slot;
        dmp_message_origin retired_origin;
        dmp_status status;
        if (peer->live == 0U || peer->retirement_requested == 0U ||
            peer_has_outer_tx(endpoint, peer->handle)) {
            continue;
        }
        endpoint->active_peer_slot = i;
        if (peer->drain_live != 0U) {
            if (peer->drain_context.slot < endpoint->identity.capacity) {
                slot = &endpoint->identity.slots[peer->drain_context.slot];
                if (slot->generation == peer->drain_context.generation &&
                    slot->state == DMP_IDENTITY_SLOT_DRAINING) {
                    slot->not_after = now;
                }
            }
            end_drain(endpoint, now);
            if (peer->drain_live != 0U) {
                continue;
            }
        }
        if (peer->context.slot >= endpoint->identity.capacity) {
            continue;
        }
        slot = &endpoint->identity.slots[peer->context.slot];
        if (slot->generation != peer->context.generation) {
            continue;
        }
        retired_origin = slot->peer;
        if (slot->state == DMP_IDENTITY_SLOT_ACTIVE) {
            (void)dmp_identity_context_begin_drain(&endpoint->identity, peer->context, now);
        }
        if (peer->context_owned != 0U) {
            status = dmp_identity_context_release(&endpoint->identity, peer->context);
            if (status != DMP_OK) {
                continue;
            }
            peer->context_owned = 0U;
        }
        status = retire_identity_context(endpoint, peer->context, now);
        if (status != DMP_OK && status != DMP_STALE_HANDLE &&
            status != DMP_CONTEXT_REQUIRED) {
            continue;
        }
        if (release_association_reservation(peer, 0) != DMP_OK) {
            continue;
        }
        {
            uint64_t generation = peer->handle.generation;
            if (endpoint->peer_count != 0U) {
                endpoint->peer_count--;
            }
            memset(peer, 0, sizeof *peer);
            if (!secured(endpoint)) {
                peer->retired_none_peer = retired_origin;
            }
            peer->handle.slot = i;
            if (generation == UINT64_MAX) {
                peer->handle.generation = UINT64_MAX;
                peer->retirement_requested = 1U;
            } else {
                peer->handle.generation = generation + 1U;
            }
        }
    }
    for (i = 0U; i < endpoint->profile.peers; i++) {
        if (endpoint->peers[i].live != 0U) {
            endpoint->active_peer_slot = i;
            (void)select_active_route(endpoint);
            break;
        }
    }
}

static void retire_expired_identity_contexts(dmp_endpoint *endpoint, dmp_time_ms now)
{
    size_t i;
    for (i = 0U; i < endpoint->identity.capacity; i++) {
        dmp_identity_slot *slot = &endpoint->identity.slots[i];
        dmp_identity_handle context;
        if (slot->state != DMP_IDENTITY_SLOT_DRAINING || slot->retained != 0U ||
            !dmp_deadline_reached(now, slot->not_after)) {
            continue;
        }
        context.slot = (uint32_t)i;
        context.generation = slot->generation;
        (void)retire_identity_context(endpoint, context, now);
    }
}

dmp_status dmp_endpoint_set_peer_grants(dmp_endpoint *endpoint, dmp_peer_handle peer,
                                        const dmp_endpoint_grant *grants, size_t count)
{
    size_t index;

    if (!ready(endpoint) || count > DMP_ENDPOINT_GRANT_MAX || (count != 0U && grants == NULL)) {
        return DMP_INVALID_ARGUMENT;
    }
    if (select_peer(endpoint, peer) != DMP_OK) {
        return DMP_STALE_HANDLE;
    }
    if (!secured(endpoint)) {
        return DMP_UNSUPPORTED;
    }
    for (index = 0U; index < count; index++) {
        const dmp_endpoint_grant *grant = &grants[index];
        if ((grant->permit & ~policy_mask(endpoint, grant->principal, grant->service_id)) != 0U) {
            return DMP_AUTHENTICATION_FAILURE;
        }
    }
    for (index = 0U; index < count; index++) {
        PEER(endpoint, grants)[index] = grants[index];
    }
    PEER(endpoint, grant_count) = (uint8_t)count;
    PEER(endpoint, grants_set) = 1U;
    return DMP_OK;
}

dmp_status dmp_endpoint_set_grants(dmp_endpoint *endpoint, const dmp_endpoint_grant *grants,
                                   size_t count)
{
    dmp_peer_handle peer = {0U, 1U};
    if (endpoint == NULL || endpoint->profile.peers != 1U) {
        return DMP_INVALID_ARGUMENT;
    }
    return dmp_endpoint_set_peer_grants(endpoint, peer, grants, count);
}

dmp_status dmp_endpoint_set_peer_drain_ms(dmp_endpoint *endpoint, dmp_peer_handle peer,
                                          uint32_t drain_ms)
{
    if (!ready(endpoint)) {
        return DMP_INVALID_ARGUMENT;
    }
    if (select_peer(endpoint, peer) != DMP_OK) {
        return DMP_STALE_HANDLE;
    }
    PEER(endpoint, drain_ms) = drain_ms;
    return DMP_OK;
}

dmp_status dmp_endpoint_set_drain_ms(dmp_endpoint *endpoint, uint32_t drain_ms)
{
    dmp_peer_handle peer = {0U, 1U};
    if (endpoint == NULL || endpoint->profile.peers != 1U) {
        return DMP_INVALID_ARGUMENT;
    }
    return dmp_endpoint_set_peer_drain_ms(endpoint, peer, drain_ms);
}

dmp_status dmp_endpoint_rotate_peer(dmp_endpoint *endpoint, dmp_peer_handle peer,
                                    uint32_t attempt_index, dmp_time_ms now)
{
#if defined(DMP_ENDPOINT_NONE_ONLY)
    (void)endpoint;
    (void)peer;
    (void)attempt_index;
    (void)now;
    return DMP_UNSUPPORTED;
#else
    dmp_identity_context_config config;
    dmp_identity_handle fresh;
    dmp_identity_handle old_context;
    dmp_hs_tx_reservation reservation;
    dmp_identity_slot *slot;
    uint32_t namespace_id = 0U;
    uint32_t local_id = 0U;
    uint32_t peer_id = 0U;
    uint64_t local_epoch = 0U;
    uint64_t peer_epoch = 0U;
    uint64_t bound;
    dmp_status status;

    memset(&reservation, 0, sizeof reservation);

    if (!ready(endpoint)) {
        return DMP_INVALID_ARGUMENT;
    }
    status = select_peer_route(endpoint, peer);
    if (status != DMP_OK) return status;
    if (PEER(endpoint, revoked) != 0U || PEER(endpoint, association_bound) == 0U || PEER(endpoint, association) == NULL) {
        return DMP_AUTHENTICATION_FAILURE;
    }
    if (PEER(endpoint, drain_live) != 0U || attempt_index == PEER(endpoint, association_attempt)) {
        return DMP_BUSY;
    }
    if (dmp_hs_send_application(PEER(endpoint, association), attempt_index) != DMP_HS_OK) {
        return DMP_AUTHENTICATION_FAILURE;
    }
    if (!dmp_hs_traffic_identity(PEER(endpoint, association), attempt_index, &namespace_id, &local_id,
                                 &peer_id, &local_epoch, &peer_epoch)) {
        return DMP_INVALID_ARGUMENT;
    }
    if (local_id != endpoint->mem.context.local.origin_id) {
        return DMP_AUTHENTICATION_FAILURE;
    }
    if (PEER(endpoint, context).slot >= endpoint->identity.capacity) {
        return DMP_STALE_HANDLE;
    }
    slot = &endpoint->identity.slots[PEER(endpoint, context).slot];
    if (slot->generation != PEER(endpoint, context).generation || slot->local.namespace_id != namespace_id ||
        slot->local.origin_id != local_id || slot->peer.origin_id != peer_id) {
        return DMP_INVALID_ARGUMENT;
    }
    memset(&config, 0, sizeof config);
    config.local = slot->local;
    config.peer = slot->peer;
    config.local.epoch = local_epoch;
    config.peer.epoch = peer_epoch;
    config.security = 1U;
    status = dmp_identity_context_open(&endpoint->identity, &config, &fresh);
    if (status != DMP_OK) {
        return status;
    }
    if (endpoint->profile.peers > 1U) {
        status = dmp_identity_context_retain(&endpoint->identity, fresh);
        if (status != DMP_OK) {
            (void)dmp_identity_context_begin_drain(&endpoint->identity, fresh, now);
            (void)dmp_identity_context_retire(&endpoint->identity, fresh, now);
            return status;
        }
    }
    old_context = PEER(endpoint, context);
    bound = (uint64_t)PEER(endpoint, drain_ms) > UINT64_MAX - now ? UINT64_MAX
                                                           : now + (uint64_t)PEER(endpoint, drain_ms);
    if (secured(endpoint)) {
        dmp_hs_status retain_status = dmp_hs_retain_association_reservation(
            PEER(endpoint, association), attempt_index, &reservation);
        if (retain_status != DMP_HS_OK) {
            if (endpoint->profile.peers > 1U) {
                (void)dmp_identity_context_release(&endpoint->identity, fresh);
            }
            (void)dmp_identity_context_begin_drain(&endpoint->identity, fresh, now);
            (void)dmp_identity_context_retire(&endpoint->identity, fresh, now);
            return from_hs(retain_status);
        }
    }
    status = dmp_identity_context_begin_drain(&endpoint->identity, old_context, bound);
    if (status != DMP_OK) {
        if (endpoint->profile.peers > 1U) {
            (void)dmp_identity_context_release(&endpoint->identity, fresh);
        }
        (void)dmp_identity_context_begin_drain(&endpoint->identity, fresh, now);
        (void)dmp_identity_context_retire(&endpoint->identity, fresh, now);
        if (reservation.count != 0U) {
            (void)dmp_hs_release_tx_reservation(PEER(endpoint, association), &reservation);
        }
        return status;
    }
    move_active_reservation_to_drain(&endpoint->peers[endpoint->active_peer_slot]);
    if (reservation.count != 0U) {
        store_association_reservation(&endpoint->peers[endpoint->active_peer_slot],
                                      &reservation, 0);
    }
    PEER(endpoint, drain_context) = old_context;
    PEER(endpoint, drain_attempt) = PEER(endpoint, association_attempt);
    PEER(endpoint, drain_local_epoch) = slot->local.epoch;
    PEER(endpoint, drain_peer_epoch) = slot->peer.epoch;
    PEER(endpoint, drain_not_after) = bound;
    PEER(endpoint, drain_live) = 1U;
    cancel_receipts_after(endpoint, old_context, bound);
    if (PEER(endpoint, data).live && PEER(endpoint, data).deadline > bound) {
        PEER(endpoint, data).deadline = bound;
        if (PEER(endpoint, data).tx_live) {
            stop_unack_data(endpoint, &endpoint->peers[endpoint->active_peer_slot], now);
        }
    }
    PEER(endpoint, context) = fresh;
    PEER(endpoint, association_attempt) = attempt_index;
    status = dmp_reliability_select_route(&endpoint->reliability, PEER(endpoint, handle), fresh);
    if (status == DMP_OK && endpoint->profile.peers > 1U) {
        status = dmp_identity_context_release(&endpoint->identity, old_context);
    }
    if (status != DMP_OK) {
        /* The route has already moved and the old context is recorded as a
         * drain. A failed release is an ownership fault; revoke both sides. */
        (void)dmp_endpoint_revoke_peer(endpoint, PEER(endpoint, handle), now);
        return status;
    }
    /* Original deadlines stay. Work that runs past the drain bound is not moved. */
    cancel_epoch_senders(endpoint, now, 1);
    if (now >= bound) {
        end_drain(endpoint, now);
    }
    return DMP_OK;
#endif
}

dmp_status dmp_endpoint_rotate(dmp_endpoint *endpoint, uint32_t attempt_index, dmp_time_ms now)
{
    dmp_peer_handle peer = {0U, 1U};
    if (endpoint == NULL || endpoint->profile.peers != 1U) {
        return DMP_INVALID_ARGUMENT;
    }
    return dmp_endpoint_rotate_peer(endpoint, peer, attempt_index, now);
}

dmp_status dmp_endpoint_revoke_peer(dmp_endpoint *endpoint, dmp_peer_handle peer,
                                    dmp_time_ms now)
{
    size_t index;
    uint32_t attempt;
    dmp_status status;

    if (!ready(endpoint)) {
        return DMP_INVALID_ARGUMENT;
    }
    status = select_peer(endpoint, peer);
    if (status != DMP_OK) {
        return status;
    }
    (void)select_active_route(endpoint);
    PEER(endpoint, revoked) = 1U;
    PEER(endpoint, retirement_requested) = 1U;
    clear_peer_freshness(endpoint, peer);
    cancel_receipts_after(endpoint, PEER(endpoint, context), now);
    if (PEER(endpoint, drain_live) != 0U) {
        cancel_receipts_after(endpoint, PEER(endpoint, drain_context), now);
    }
    stop_unack_data(endpoint, &endpoint->peers[endpoint->active_peer_slot], now);
    for (index = 0U; index < endpoint->reliability.storage.sender_capacity; index++) {
        dmp_reliability_sender_slot *sender = &endpoint->reliability.storage.senders[index];
        dmp_reliability_handle handle;

        if (sender->live == 0U ||
            !dmp_peer_handle_equal(sender->peer, peer) ||
            (sender->kind != DMP_REL_SENDER_REQUEST && sender->kind != DMP_REL_SENDER_DATA) ||
            sender->phase == DMP_REL_PHASE_TERMINAL) {
            continue;
        }
        handle.slot = (uint32_t)index;
        handle.generation = sender->generation;
        handle.peer = sender->peer;
        (void)dmp_reliability_cancel(&endpoint->reliability, handle, now);
    }
    if (PEER(endpoint, association) != NULL) {
        for (attempt = 0U; attempt < DMP_HS_ATTEMPT_MAX; attempt++) {
            if (!dmp_hs_terminal(PEER(endpoint, association), attempt)) {
                (void)dmp_hs_cancel(PEER(endpoint, association), attempt);
            }
        }
    }
    end_drain(endpoint, now);
    retire_revoked_peers(endpoint, now);
    retire_expired_identity_contexts(endpoint, now);
    return DMP_OK;
}

dmp_status dmp_endpoint_peer_association(dmp_endpoint *endpoint, dmp_peer_handle peer,
                                         dmp_identity_handle *association)
{
    dmp_status status;
    if (!ready(endpoint) || association == NULL) {
        return DMP_INVALID_ARGUMENT;
    }
    status = select_peer(endpoint, peer);
    if (status != DMP_OK) {
        return status;
    }
    if (endpoint->profile.security_mode == DMP_PROFILE_SECURITY_NONE) {
        if (!peer_owns_active_none_context(endpoint, &endpoint->peers[peer.slot],
                                           PEER(endpoint, context))) {
            return DMP_AUTHENTICATION_FAILURE;
        }
        *association = PEER(endpoint, context);
        return DMP_OK;
    }
    if (PEER(endpoint, revoked) != 0U || PEER(endpoint, association_bound) == 0U ||
        PEER(endpoint, association) == NULL ||
        dmp_hs_send_application(PEER(endpoint, association), PEER(endpoint, association_attempt)) !=
            DMP_HS_OK) {
        return DMP_AUTHENTICATION_FAILURE;
    }
    *association = PEER(endpoint, context);
    return DMP_OK;
}

dmp_status dmp_endpoint_peer_fence_status(dmp_endpoint *endpoint, dmp_peer_handle peer)
{
    dmp_status status;
    if (!ready(endpoint) || peer.generation == 0U) {
        return DMP_INVALID_ARGUMENT;
    }
    status = select_peer(endpoint, peer);
    if (status != DMP_OK) {
        return status;
    }
    if (PEER(endpoint, revoked) == 0U || PEER(endpoint, retirement_requested) == 0U) {
        return DMP_INVALID_ARGUMENT;
    }
    return peer_has_outer_tx(endpoint, peer) ? DMP_BUSY : DMP_OK;
}

dmp_status dmp_endpoint_validate_association(const dmp_endpoint *endpoint,
                                             dmp_identity_handle association,
                                             uint32_t namespace_id, uint32_t origin_id)
{
    uint32_t index;
    if (!ready(endpoint) || association.generation == 0U ||
        namespace_id != endpoint->profile.namespace_id ||
        origin_id != endpoint->mem.context.local.origin_id) {
        return DMP_INVALID_ARGUMENT;
    }
    if (endpoint->profile.security_mode == DMP_PROFILE_SECURITY_NONE) {
        for (index = 0U; index < endpoint->profile.peers; index++) {
            if (peer_owns_active_none_context(endpoint, &endpoint->peers[index], association)) {
                return DMP_OK;
            }
        }
        return DMP_AUTHENTICATION_FAILURE;
    }
    for (index = 0U; index < endpoint->profile.peers; index++) {
        const dmp_endpoint_peer_state *peer = &endpoint->peers[index];
        dmp_identity_handle route_context;
        uint32_t attempt;
        const dmp_identity_slot *slot;
        int current;
        if (peer->live == 0U || peer->revoked != 0U || peer->association_bound == 0U ||
            peer->association == NULL) {
            continue;
        }
        current = peer->context.slot == association.slot &&
                  peer->context.generation == association.generation;
        if (current) {
            route_context = peer->context;
            attempt = peer->association_attempt;
        } else if (peer->drain_live != 0U &&
                   peer->drain_context.slot == association.slot &&
                   peer->drain_context.generation == association.generation) {
            route_context = peer->drain_context;
            attempt = peer->drain_attempt;
        } else {
            continue;
        }
        if (route_context.slot >= endpoint->identity.capacity) {
            continue;
        }
        slot = &endpoint->identity.slots[route_context.slot];
        if (slot->generation == association.generation && slot->state == DMP_IDENTITY_SLOT_ACTIVE &&
            current &&
            slot->local.namespace_id == namespace_id && slot->local.origin_id == origin_id &&
            dmp_hs_send_application(peer->association, attempt) == DMP_HS_OK) {
            return DMP_OK;
        }
        if (!current && slot->generation == association.generation &&
            slot->state == DMP_IDENTITY_SLOT_DRAINING &&
            slot->local.namespace_id == namespace_id && slot->local.origin_id == origin_id &&
            dmp_hs_send_application(peer->association, attempt) == DMP_HS_OK) {
            return DMP_OK;
        }
    }
    return DMP_AUTHENTICATION_FAILURE;
}

dmp_status dmp_endpoint_revoke(dmp_endpoint *endpoint, dmp_time_ms now)
{
    dmp_peer_handle peer = {0U, 1U};
    if (endpoint == NULL || endpoint->profile.peers != 1U) {
        return DMP_INVALID_ARGUMENT;
    }
    return dmp_endpoint_revoke_peer(endpoint, peer, now);
}

dmp_status dmp_endpoint_bind_peer(dmp_endpoint *endpoint, dmp_peer_handle peer,
                                  struct dmp_hs *handshake, uint32_t attempt_index)
{
#if defined(DMP_ENDPOINT_NONE_ONLY)
    (void)endpoint;
    (void)peer;
    (void)handshake;
    (void)attempt_index;
    return DMP_UNSUPPORTED;
#else
    dmp_hs_tx_reservation reservation;
    dmp_hs_status retain_status;
    dmp_identity_slot *slot;
    uint32_t namespace_id = 0U;
    uint32_t local_id = 0U;
    uint32_t peer_id = 0U;
    uint64_t local_epoch = 0U;
    uint64_t peer_epoch = 0U;

    if (!ready(endpoint) || handshake == NULL) {
        return DMP_INVALID_ARGUMENT;
    }
    if (endpoint->profile.peers > 1U &&
        !dmp_hs_uses_admission(handshake, endpoint->handshake_admission)) {
        return DMP_AUTHENTICATION_FAILURE;
    }
    {
        dmp_status status = select_peer_route(endpoint, peer);
        if (status != DMP_OK) return status;
    }
    if (PEER(endpoint, association_bound) != 0U) {
        if (handshake != PEER(endpoint, association) ||
            attempt_index != PEER(endpoint, association_attempt)) {
            return DMP_BUSY;
        }
        return install_epochs(endpoint);
    }
    if (PEER(endpoint, revoked) != 0U) {
        return DMP_AUTHENTICATION_FAILURE;
    }
    if (PEER(endpoint, context).slot >= endpoint->identity.capacity) {
        return DMP_STALE_HANDLE;
    }
    slot = &endpoint->identity.slots[PEER(endpoint, context).slot];
    if (slot->generation != PEER(endpoint, context).generation || slot->security != 1U) {
        return DMP_INVALID_ARGUMENT;
    }
    if (!dmp_hs_profile_matches(handshake, attempt_index, endpoint->profile.sha256)) {
        return DMP_AUTHENTICATION_FAILURE;
    }
    if (!dmp_hs_traffic_identity(handshake, attempt_index, &namespace_id, &local_id, &peer_id,
                                 &local_epoch, &peer_epoch)) {
        return DMP_INVALID_ARGUMENT;
    }
    if (slot->local.namespace_id != namespace_id || slot->local.origin_id != local_id ||
        slot->peer.namespace_id != namespace_id || slot->peer.origin_id != peer_id) {
        return DMP_INVALID_ARGUMENT;
    }
    if (local_id != endpoint->mem.context.local.origin_id) {
        return DMP_AUTHENTICATION_FAILURE;
    }
    (void)peer_epoch;
    memset(&reservation, 0, sizeof reservation);
    if (secured(endpoint)) {
        retain_status = dmp_hs_send_application(handshake, attempt_index);
        if (retain_status == DMP_HS_OK) {
            retain_status = dmp_hs_retain_association_reservation(handshake, attempt_index,
                                                                  &reservation);
            if (retain_status != DMP_HS_OK) {
                return from_hs(retain_status);
            }
        } else if (retain_status != DMP_HS_NOT_ACTIVE ||
                   dmp_hs_terminal(handshake, attempt_index)) {
            return from_hs(retain_status);
        }
    }
    PEER(endpoint, association) = handshake;
    PEER(endpoint, association_attempt) = attempt_index;
    PEER(endpoint, association_bound) = 1U;
    {
        dmp_status status = install_epochs(endpoint);
        if (status != DMP_OK) {
            PEER(endpoint, association) = NULL;
            PEER(endpoint, association_bound) = 0U;
            if (reservation.count != 0U) {
                (void)dmp_hs_release_tx_reservation(handshake, &reservation);
            }
            return status;
        }
    }
    if (reservation.count != 0U) {
        store_association_reservation(&endpoint->peers[endpoint->active_peer_slot],
                                      &reservation, 0);
    }
    return DMP_OK;
#endif
}

dmp_status dmp_endpoint_bind(dmp_endpoint *endpoint, struct dmp_hs *handshake, uint32_t attempt_index)
{
    dmp_peer_handle peer = {0U, 1U};
    if (endpoint == NULL || endpoint->profile.peers != 1U) {
        return DMP_INVALID_ARGUMENT;
    }
    return dmp_endpoint_bind_peer(endpoint, peer, handshake, attempt_index);
}

/* Called after a successful Core probe, so the complete frame length fits. */
static bool fragment_probe_overlaps_payload(const dmp_endpoint *endpoint,
                                            size_t header_size, dmp_bytes payload)
{
    return !secured(endpoint) &&
           dmp_ranges_overlap(endpoint->mem.fragment_frame,
                              header_size + payload.size + 4U, payload.data, payload.size);
}

static dmp_status probe_reliable_payload(dmp_endpoint *endpoint, uint8_t type,
                                         uint32_t service_id, dmp_bytes payload,
                                         dmp_bytes token)
{
    dmp_buffer probe = {NULL, local_core_mtu(endpoint)};
    size_t written = 0U;
    dmp_status status;

    PEER(endpoint, encode_freshness_live) = token.size == 16U ? 1U : 0U;
    if (PEER(endpoint, encode_freshness_live) != 0U) {
        memcpy(PEER(endpoint, encode_freshness_token), token.data,
               sizeof PEER(endpoint, encode_freshness_token));
    }
    status = encode_core(endpoint, type, service_id, 0U, 1, 0, 0U, 0U, 0U, payload, 0,
                         (dmp_message_key){0}, 0, 0U, secured(endpoint), secured(endpoint),
                         PEER(endpoint, association_attempt), probe, &written);
    PEER(endpoint, encode_freshness_live) = 0U;
    memset(PEER(endpoint, encode_freshness_token), 0, sizeof PEER(endpoint, encode_freshness_token));
    if (status == DMP_OK && type != DMP_TYPE_REQ &&
        fragment_probe_overlaps_payload(endpoint, written, payload)) {
        return DMP_INVALID_ARGUMENT;
    }
    /* Reliability probes the first full slice before queuing. An endpoint
     * size miss can proceed only with admitted fragment geometry. */
    if (status == DMP_LIMIT_EXHAUSTED && endpoint->profile.chunk_bytes != 0U &&
        payload.size > endpoint->profile.chunk_bytes) {
        uint32_t count = 1U + ((uint32_t)payload.size - 1U) / endpoint->profile.chunk_bytes;
        if (count >= 2U && count <= 32U && count <= endpoint->profile.fragments) {
            return DMP_OK;
        }
    }
    return status;
}

static dmp_status submit_req_with_token(dmp_endpoint *endpoint, uint32_t service_id,
                                        dmp_bytes payload, dmp_bytes token, dmp_time_ms now,
                                        dmp_reliability_handle *out)
{
    dmp_status status;
    if (!ready(endpoint) || out == NULL || !dmp_bytes_valid(payload) || !dmp_bytes_valid(token) ||
        (token.size != 0U && token.size != 16U)) {
        return DMP_INVALID_ARGUMENT;
    }
    if (PEER(endpoint, revoked) != 0U) {
        return DMP_AUTHENTICATION_FAILURE;
    }
    if (service_id == 0U) {
        if (!secured(endpoint) || token.size != 0U) {
            return DMP_UNSUPPORTED;
        }
    } else if (!service_allowed(&endpoint->profile, service_id) ||
               (freshness_required(&endpoint->profile, service_id) != (token.size == 16U))) {
        return DMP_UNSUPPORTED;
    }
    if (!local_action(endpoint, service_id, DMP_ENDPOINT_PERMIT_REQ)) {
        return DMP_UNSUPPORTED;
    }
    status = probe_reliable_payload(endpoint, (uint8_t)DMP_TYPE_REQ, service_id, payload, token);
    if (status != DMP_OK) {
        return status;
    }
    return token.size == 16U
               ? dmp_reliability_submit_req_fresh(&endpoint->reliability, service_id, payload,
                                                  token, now, 0U, out)
               : dmp_reliability_submit_req(&endpoint->reliability, service_id, payload, now, 0U,
                                            out);
}

dmp_status dmp_endpoint_submit_req_to(dmp_endpoint *endpoint, dmp_peer_handle peer,
                                     uint32_t service_id, dmp_bytes payload,
                                     dmp_time_ms now, dmp_reliability_handle *out)
{
    dmp_bytes empty = {NULL, 0U};
    dmp_status status;
    if (!ready(endpoint)) return DMP_INVALID_ARGUMENT;
    status = select_peer_route(endpoint, peer);
    if (status != DMP_OK) return status;
    return submit_req_with_token(endpoint, service_id, payload, empty, now, out);
}

dmp_status dmp_endpoint_submit_req(dmp_endpoint *endpoint, uint32_t service_id, dmp_bytes payload,
                                   dmp_time_ms now, dmp_reliability_handle *out)
{
    dmp_peer_handle peer = {0U, 1U};
    if (endpoint == NULL || endpoint->profile.peers != 1U) return DMP_INVALID_ARGUMENT;
    return dmp_endpoint_submit_req_to(endpoint, peer, service_id, payload, now, out);
}

dmp_status dmp_endpoint_submit_req_fresh_to(dmp_endpoint *endpoint, dmp_peer_handle peer,
                                            uint32_t service_id, dmp_bytes payload,
                                            dmp_bytes token, dmp_time_ms now,
                                            dmp_reliability_handle *out)
{
    if (token.size != 16U || token.data == NULL) {
        return DMP_INVALID_ARGUMENT;
    }
    if (!ready(endpoint)) return DMP_INVALID_ARGUMENT;
    {
        dmp_status status = select_peer_route(endpoint, peer);
        if (status != DMP_OK) return status;
    }
    return submit_req_with_token(endpoint, service_id, payload, token, now, out);
}

dmp_status dmp_endpoint_submit_req_fresh(dmp_endpoint *endpoint, uint32_t service_id,
                                         dmp_bytes payload, dmp_bytes token,
                                         dmp_time_ms now, dmp_reliability_handle *out)
{
    dmp_peer_handle peer = {0U, 1U};
    if (endpoint == NULL || endpoint->profile.peers != 1U) return DMP_INVALID_ARGUMENT;
    return dmp_endpoint_submit_req_fresh_to(endpoint, peer, service_id, payload, token, now, out);
}

static dmp_status submit_reliable_data_type(dmp_endpoint *endpoint, uint8_t type,
                                            uint32_t service_id, dmp_bytes payload,
                                            dmp_bytes token, dmp_time_ms now,
                                            dmp_reliability_handle *out)
{
    dmp_status status;
    if (payload.size > endpoint->profile.message_bytes) {
        return DMP_LIMIT_EXHAUSTED;
    }
    status = probe_reliable_payload(endpoint, type, service_id, payload, token);
    if (status != DMP_OK) {
        return status;
    }
    return token.size == 16U
               ? dmp_reliability_submit_event_fresh(&endpoint->reliability, service_id, payload,
                                                    token, now, out)
               : dmp_reliability_submit_event(&endpoint->reliability, service_id, payload, now,
                                              out);
}

static dmp_status submit_reliable_data_to(dmp_endpoint *endpoint, dmp_peer_handle peer,
                                          uint8_t type, uint32_t service_id, dmp_bytes payload,
                                          dmp_bytes token, dmp_time_ms now,
                                          dmp_reliability_handle *out)
{
    if (!ready(endpoint) || out == NULL || !dmp_bytes_valid(payload) || !dmp_bytes_valid(token) ||
        (token.size != 0U && token.size != 16U)) {
        return DMP_INVALID_ARGUMENT;
    }
    {
        dmp_status status = select_peer_route(endpoint, peer);
        if (status != DMP_OK) return status;
    }
    if (PEER(endpoint, revoked) != 0U) {
        return DMP_AUTHENTICATION_FAILURE;
    }
    if (!service_allowed(&endpoint->profile, service_id) || service_id == 0U ||
        (freshness_required(&endpoint->profile, service_id) != (token.size == 16U))) {
        return DMP_UNSUPPORTED;
    }
    if (!local_action(endpoint, service_id, DMP_ENDPOINT_PERMIT_REQ)) {
        return DMP_UNSUPPORTED;
    }
    return submit_reliable_data_type(endpoint, type, service_id, payload, token, now, out);
}

dmp_status dmp_endpoint_submit_data_to(dmp_endpoint *endpoint, dmp_peer_handle peer,
                                       uint32_t service_id, bool acknowledged, dmp_bytes payload,
                                       dmp_bytes token, dmp_time_ms now,
                                       dmp_reliability_handle *out)
{
    dmp_reliability_logical logical = {0};
    dmp_endpoint_unack_data *data;
    const dmp_data_policy *policy;
    dmp_time_ms deadline = 0U;
    uint64_t generation = 0U;
    uint32_t count;
    int index;
    dmp_status status;

    if (!ready(endpoint) || out == NULL || !dmp_bytes_valid(payload) || !dmp_bytes_valid(token) ||
        (token.size != 0U && token.size != 16U)) {
        return DMP_INVALID_ARGUMENT;
    }
    status = select_peer_route(endpoint, peer);
    if (status != DMP_OK) {
        return status;
    }
    index = freshness_service_index(&endpoint->profile, service_id);
    if (index < 0) {
        return DMP_UNSUPPORTED;
    }
    policy = &endpoint->profile.data[index];
    if ((policy->modes & (acknowledged ? DMP_DATA_ACKNOWLEDGED : DMP_DATA_BEST_EFFORT)) == 0U ||
        freshness_required(&endpoint->profile, service_id) != (token.size == 16U)) {
        return DMP_UNSUPPORTED;
    }
    if (PEER(endpoint, revoked) != 0U || !local_action(endpoint, service_id, DMP_ENDPOINT_PERMIT_DATA)) {
        return DMP_AUTHENTICATION_FAILURE;
    }
    if (payload.size > policy->max_bytes) {
        return DMP_LIMIT_EXHAUSTED;
    }
    data = &PEER(endpoint, data);
    if (!acknowledged && data->live) {
        return DMP_BUSY;
    }
    if (secured(endpoint)) {
        status = require_attempt(endpoint, PEER(endpoint, association_attempt));
        if (status != DMP_OK) {
            return status;
        }
    }
    logical.type = DMP_TYPE_DATA;
    logical.ack_req = acknowledged;
    logical.peer = peer;
    logical.context = PEER(endpoint, context);
    logical.service_id = service_id;
    logical.own.origin = endpoint->identity.slots[logical.context.slot].local;
    logical.own.seq = UINT32_MAX;
    logical.payload = payload;
    logical.freshness_token = token;
    status = dmp_reliability_measure_fragments(&endpoint->reliability, &logical,
                                               acknowledged || policy->best_effort_fragmentation,
                                               &count);
    if (status != DMP_OK) {
        return status;
    }
    if (acknowledged) {
        return dmp_reliability_submit_measured_data(&endpoint->reliability, service_id, payload,
                                                   token, count, now, out);
    }
    if (dmp_deadline_after(now, endpoint->profile.data_local_lifetime_ms, &deadline) != DMP_OK ||
        dmp_generation_next(data->generation, &generation) != DMP_OK) {
        return DMP_LIMIT_EXHAUSTED;
    }
    status = dmp_identity_context_retain(&endpoint->identity, logical.context);
    if (status != DMP_OK) {
        return status;
    }
    status = dmp_identity_next_seq(&endpoint->identity, logical.context, &logical.own.seq);
    if (status != DMP_OK) {
        (void)dmp_identity_context_release(&endpoint->identity, logical.context);
        return status;
    }
    if (payload.size != 0U) {
        memmove(unack_data_payload(endpoint, peer.slot), payload.data, payload.size);
    }
    *data = (dmp_endpoint_unack_data){
        .source = logical.own, .context = logical.context,
        .generation = generation, .deadline = deadline, .retry_at = now, .service = service_id,
        .length = (uint32_t)payload.size, .count = count == 0U ? 1U : count, .live = true,
    };
    *out = (dmp_reliability_handle){UINT32_MAX, generation, peer};
    return DMP_OK;
}

dmp_status dmp_endpoint_submit_data(dmp_endpoint *endpoint, uint32_t service_id,
                                    bool acknowledged, dmp_bytes payload, dmp_bytes token,
                                    dmp_time_ms now,
                                    dmp_reliability_handle *out)
{
    dmp_peer_handle peer = {0U, 1U};
    if (endpoint == NULL || endpoint->profile.peers != 1U) return DMP_INVALID_ARGUMENT;
    return dmp_endpoint_submit_data_to(endpoint, peer, service_id, acknowledged, payload, token,
                                       now, out);
}

bool dmp_endpoint_best_effort_available(const dmp_endpoint *endpoint, dmp_peer_handle peer)
{
    const dmp_endpoint_peer_state *state;
    if (!ready(endpoint) || peer.slot >= endpoint->profile.peers || peer.generation == 0U) {
        return false;
    }
    state = &endpoint->peers[peer.slot];
    return state->live != 0U && state->revoked == 0U &&
           dmp_peer_handle_equal(state->handle, peer) && !state->data.live;
}

dmp_status dmp_endpoint_submit_event_to(dmp_endpoint *endpoint, dmp_peer_handle peer,
                                        uint32_t service_id, dmp_bytes payload,
                                        dmp_bytes token, dmp_time_ms now,
                                        dmp_reliability_handle *out)
{
    return submit_reliable_data_to(endpoint, peer, (uint8_t)DMP_TYPE_EVENT, service_id, payload,
                                   token, now, out);
}

dmp_status dmp_endpoint_submit_event(dmp_endpoint *endpoint, uint32_t service_id,
                                     dmp_bytes payload, dmp_bytes token, dmp_time_ms now,
                                     dmp_reliability_handle *out)
{
    dmp_peer_handle peer = {0U, 1U};
    if (endpoint == NULL || endpoint->profile.peers != 1U) return DMP_INVALID_ARGUMENT;
    return dmp_endpoint_submit_event_to(endpoint, peer, service_id, payload, token, now, out);
}

static dmp_status endpoint_complete_for_lifetime(dmp_endpoint *endpoint,
                                                dmp_reliability_handle request,
                                                bool application_err, uint32_t wire_status,
                                                dmp_bytes payload, uint32_t result_lifetime_ms,
                                                dmp_time_ms now)
{
    dmp_status status;
    int swapped = 0;

    if (!ready(endpoint)) {
        return DMP_INVALID_ARGUMENT;
    }
    status = select_peer_route(endpoint, request.peer);
    if (status != DMP_OK) {
        return DMP_STALE_HANDLE;
    }
    if (PEER(endpoint, revoked) != 0U) {
        return DMP_AUTHENTICATION_FAILURE;
    }
    if (request.slot < endpoint->reliability.storage.history_capacity) {
        dmp_reliability_history_slot *history = &endpoint->reliability.storage.history[request.slot];
        if (history->live != 0U && history->generation == request.generation &&
            dmp_peer_handle_equal(history->peer, request.peer)) {
            dmp_identity_slot *active = NULL;
            dmp_identity_slot *draining = NULL;
            int source_is_active = 0;
            int source_is_draining = 0;

            if (PEER(endpoint, context).slot < endpoint->identity.capacity) {
                active = &endpoint->identity.slots[PEER(endpoint, context).slot];
                source_is_active = active->generation == PEER(endpoint, context).generation &&
                                   active->state == DMP_IDENTITY_SLOT_ACTIVE &&
                                   dmp_message_origin_equal(history->source.origin, active->peer);
            }
            if (PEER(endpoint, drain_live) != 0U &&
                PEER(endpoint, drain_context).slot < endpoint->identity.capacity) {
                draining = &endpoint->identity.slots[PEER(endpoint, drain_context).slot];
                source_is_draining = draining->generation == PEER(endpoint, drain_context).generation &&
                                    draining->state == DMP_IDENTITY_SLOT_DRAINING &&
                                    dmp_message_origin_equal(history->source.origin, draining->peer);
            }
            if (!source_is_active && !source_is_draining) {
                return DMP_STALE_HANDLE;
            }
            if (source_is_draining && dmp_deadline_reached(now, draining->not_after)) {
                return DMP_DEADLINE_EXPIRED;
            }
            /* Local RESULT permission applies with or without a live drain. */
            if (!local_action(endpoint, history->service_id, DMP_ENDPOINT_PERMIT_RESULT)) {
                return DMP_UNSUPPORTED;
            }
            if (source_is_draining) {
                use_context(endpoint, PEER(endpoint, drain_context));
                swapped = 1;
            }
        }
    }
    status = dmp_reliability_complete_for_lifetime(&endpoint->reliability, request,
                                                   application_err, wire_status, payload,
                                                   result_lifetime_ms, now);
    if (swapped) {
        use_context(endpoint, PEER(endpoint, context));
    }
    return status;
}

dmp_status dmp_endpoint_complete(dmp_endpoint *endpoint, dmp_reliability_handle request,
                                 bool application_err, uint32_t wire_status, dmp_bytes payload,
                                 dmp_time_ms now)
{
    if (!ready(endpoint)) {
        return DMP_INVALID_ARGUMENT;
    }
    return endpoint_complete_for_lifetime(endpoint, request, application_err, wire_status, payload,
                                          endpoint->profile.result_cache_ms, now);
}

dmp_status dmp_endpoint_abandon_request(dmp_endpoint *endpoint,
                                        dmp_reliability_handle request,
                                        dmp_time_ms now)
{
    dmp_reliability_history_slot *history;
    dmp_status status;

    if (!ready(endpoint)) {
        return DMP_INVALID_ARGUMENT;
    }
    status = select_peer_route(endpoint, request.peer);
    if (status != DMP_OK) {
        return DMP_STALE_HANDLE;
    }
    if (request.slot >= endpoint->reliability.storage.history_capacity) {
        return DMP_STALE_HANDLE;
    }
    history = &endpoint->reliability.storage.history[request.slot];
    if (history->live == 0U || history->generation != request.generation ||
        !dmp_peer_handle_equal(history->peer, request.peer) || history->decision != 0U) {
        return DMP_STALE_HANDLE;
    }
    if (PEER(endpoint, pending_grant_live) != 0U &&
        PEER(endpoint, pending_grant_request).slot == request.slot &&
        PEER(endpoint, pending_grant_request).generation == request.generation &&
        dmp_peer_handle_equal(PEER(endpoint, pending_grant_request).peer, request.peer)) {
        return DMP_BUSY;
    }
    if (PEER(endpoint, revoked) == 0U && PEER(endpoint, context).slot < endpoint->identity.capacity) {
        const dmp_identity_slot *active = &endpoint->identity.slots[PEER(endpoint, context).slot];
        if (active->generation == PEER(endpoint, context).generation &&
            active->state == DMP_IDENTITY_SLOT_ACTIVE &&
            dmp_message_origin_equal(history->source.origin, active->peer)) {
            return DMP_BUSY;
        }
    }
    if (PEER(endpoint, drain_live) != 0U &&
        PEER(endpoint, drain_context).slot < endpoint->identity.capacity) {
        const dmp_identity_slot *draining =
            &endpoint->identity.slots[PEER(endpoint, drain_context).slot];
        if (draining->generation == PEER(endpoint, drain_context).generation &&
            draining->state == DMP_IDENTITY_SLOT_DRAINING &&
            dmp_message_origin_equal(history->source.origin, draining->peer) &&
            !dmp_deadline_reached(now, draining->not_after)) {
            return DMP_BUSY;
        }
    }

    status = dmp_reliability_abandon_request(&endpoint->reliability, request);
    if (status == DMP_OK) {
        expire_drain(endpoint, now);
    }
    return status;
}

static int service_selective(const dmp_admitted_profile *profile, uint32_t service)
{
    if (service == profile->service_id[0]) {
        return profile->recovery[0] == DMP_PROFILE_RECOVERY_SELECTIVE32;
    }
    if (service == profile->service_id[1]) {
        return profile->recovery[1] == DMP_PROFILE_RECOVERY_SELECTIVE32;
    }
    return 0;
}

static uint32_t assembly_missing(const dmp_reassembly_slot *slot)
{
    uint32_t count;
    uint32_t all;

    if (slot->chunk_size == 0U || slot->total_size <= slot->chunk_size) {
        return 0U;
    }
    count = 1U + (slot->total_size - 1U) / slot->chunk_size;
    if (count < 2U || count > 32U) {
        return 0U;
    }
    all = count == 32U ? 0xFFFFFFFFU : (1U << count) - 1U;
    return all & ~slot->received_bitmap;
}

/* One FRAG_STATUS, sealed at construction so the PN is fresh. Not a reliable
 * retry. fragment_frame is free while the one-shot DATA burst is idle. */
static dmp_status send_pending_status(dmp_endpoint *endpoint, dmp_time_ms now)
{
    size_t i;

    if (endpoint->wire_busy != 0U) {
        return DMP_OK;
    }
    for (i = 0U; i < endpoint->reassembly.storage.assembly_capacity; i++) {
        dmp_reassembly_slot *slot = &endpoint->reassembly.storage.assemblies[i];
        dmp_peer_handle owner_peer;
        int found = 0;
        uint8_t mask_bytes[4];
        uint32_t mask;
        uint32_t seq = 0U;
        uint32_t attempt;
        dmp_buffer out;
        dmp_bytes payload;
        dmp_bytes frame;
        dmp_time_ms not_after;
        size_t written = 0U;
        dmp_status status;

        if (slot->live == 0U || slot->complete != 0U || slot->status_expected == 0U) {
            continue;
        }
        owner_peer = peer_for_context(endpoint, slot->context, &found);
        if (!found || !dmp_peer_handle_equal(owner_peer, PEER(endpoint, handle))) {
            continue;
        }
        if (!service_selective(&endpoint->profile, slot->service_id)) {
            slot->status_expected = 0U;
            continue;
        }
        mask = assembly_missing(slot);
        if (mask == 0U) {
            slot->status_expected = 0U;
            continue;
        }
        use_context(endpoint, slot->context);
        status = dmp_identity_next_seq(&endpoint->identity, slot->context, &seq);
        if (status != DMP_OK) {
            use_context(endpoint, PEER(endpoint, context));
            return status;
        }
        dmp_store_le32(mask_bytes, mask);
        payload.data = mask_bytes;
        payload.size = 4U;
        attempt = PEER(endpoint, association_attempt);
        if (PEER(endpoint, drain_live) != 0U && slot->context.slot == PEER(endpoint, drain_context).slot &&
            slot->context.generation == PEER(endpoint, drain_context).generation) {
            attempt = PEER(endpoint, drain_attempt);
        } else if (slot->context.slot != PEER(endpoint, context).slot ||
                   slot->context.generation != PEER(endpoint, context).generation) {
            use_context(endpoint, PEER(endpoint, context));
            continue;
        }
        out.data = endpoint->mem.fragment_frame;
        out.capacity = local_core_mtu(endpoint);
        status = encode_core(endpoint, (uint8_t)DMP_TYPE_FRAG_STATUS, slot->service_id, seq, 0, 0,
                             0U, 0U, 0U, payload, 1, slot->source, 0, 0U, secured(endpoint),
                             secured(endpoint), attempt, out,
                             &written);
        use_context(endpoint, PEER(endpoint, context));
        if (status != DMP_OK) {
            return status;
        }
        status = dmp_deadline_after(now, endpoint->profile.feedback_delay_ms, &not_after);
        if (status != DMP_OK) {
            return status;
        }
        frame.data = endpoint->mem.fragment_frame;
        frame.size = written;
        status = submit_wire(endpoint, KIND_STATUS, frame, slot->context, NULL, NULL,
                             (dmp_tx_token){0}, not_after);
        if (status != DMP_OK) {
            return status;
        }
        slot->status_mask = mask;
        slot->status_expected = 0U;
        return DMP_OK;
    }
    return DMP_OK;
}

static void send_unack_data(dmp_endpoint *endpoint, dmp_endpoint_peer_state *peer,
                             dmp_time_ms now)
{
    dmp_endpoint_unack_data *data = &peer->data;
    dmp_reliability_logical logical = {0};
    dmp_buffer frame = {endpoint->mem.fragment_frame, local_core_mtu(endpoint)};
    dmp_bytes full = {unack_data_payload(endpoint, peer->handle.slot), data->length};
    dmp_status status;
    size_t size = 0U;

    if (!data->live || data->tx_live || data->stop || now < data->retry_at) {
        return;
    }
    if (dmp_deadline_reached(now, data->deadline)) {
        stop_unack_data(endpoint, peer, now);
        return;
    }
    logical.type = DMP_TYPE_DATA;
    logical.peer = peer->handle;
    logical.context = data->context;
    logical.service_id = data->service;
    logical.own = data->source;
    if (data->count > 1U) {
        logical.chunk_size = endpoint->profile.chunk_bytes;
        logical.total_size = data->length;
        logical.fragment_index = data->index;
    }
    logical.payload = dmp_logical_slice(full, logical.chunk_size, data->index);
    status = encode_logical(endpoint, &logical, frame, &size);
    if (status != DMP_OK) {
        stop_unack_data(endpoint, peer, now);
        return;
    }
    data->attempts++;
    data->tx_live = true;
    status = submit_wire(endpoint, KIND_DATA, (dmp_bytes){frame.data, size}, data->context,
                         NULL, NULL, (dmp_tx_token){peer->handle.slot, data->generation},
                         data->deadline);
    if (status != DMP_OK) {
        data->tx_live = false;
        if (status != DMP_BUSY || data->attempts >= endpoint->profile.data_local_attempts ||
            dmp_deadline_after(now, 1U, &data->retry_at) != DMP_OK) {
            stop_unack_data(endpoint, peer, now);
        }
    }
}

static dmp_status poll_endpoint_peer_outputs(dmp_endpoint *endpoint, dmp_time_ms now,
                                              uint32_t peer_index)
{
    dmp_status status;
    uint64_t accepted_before;
    if (endpoint->wire_busy != 0U || peer_index >= endpoint->profile.peers ||
        endpoint->peers[peer_index].live == 0U) {
        return DMP_BUSY;
    }
    endpoint->active_peer_slot = peer_index;
    status = select_active_route(endpoint);
    if (status != DMP_OK) {
        return status;
    }
#if DMP_ENABLE_ENDPOINT_STREAM_R
    if (PEER(endpoint, sync_pending) != 0U && PEER(endpoint, sync_tx) == 0U) {
        status = submit_sync(endpoint, now);
        if (status == DMP_OK) {
            return DMP_OK;
        }
        if (status != DMP_BUSY) {
            return status;
        }
        if (endpoint->wire_busy != 0U) {
            return DMP_BUSY;
        }
    }
#endif
    accepted_before = endpoint->accepted_tx_generation;
    status = send_pending_status(endpoint, now);
    if (endpoint->accepted_tx_generation != accepted_before) {
        return DMP_OK;
    }
    if (status != DMP_OK && status != DMP_BUSY) {
        return status;
    }
    send_unack_data(endpoint, &endpoint->peers[peer_index], now);
    if (endpoint->accepted_tx_generation != accepted_before) {
        return DMP_OK;
    }
    return DMP_OK;
}

dmp_status dmp_endpoint_poll(dmp_endpoint *endpoint, dmp_time_ms now)
{
    dmp_status reliability = DMP_OK;
    dmp_status status;
    size_t expired = 0U;
    uint32_t peer_index;
    uint32_t start_peer;
    uint32_t peers;
    bool accepted;
    dmp_peer_handle peer;
    if (!ready(endpoint)) {
        return DMP_INVALID_ARGUMENT;
    }
    peers = endpoint->profile.peers;
    if (peers == 0U) {
        return DMP_INVALID_ARGUMENT;
    }
    start_peer = endpoint->poll_peer_cursor % peers;
    for (peer_index = 0U; peer_index < peers; peer_index++) {
        if (endpoint->peers[peer_index].live != 0U) {
            dmp_endpoint_peer_state *state = &endpoint->peers[peer_index];
            endpoint->active_peer_slot = peer_index;
            expire_drain(endpoint, now);
            if (state->data.live && dmp_deadline_reached(now, state->data.deadline)) {
                stop_unack_data(endpoint, state, now);
            }
        }
    }
    if (endpoint->wire_busy != 0U && endpoint->tx.kind == KIND_DATA) {
        report_data_settlement(endpoint, &endpoint->tx, &endpoint->peers[endpoint->tx.peer.slot], now);
    }
    freshness_maintenance(endpoint, now);
    status = dmp_reliability_maintain(&endpoint->reliability, now);
    if (status != DMP_OK) {
        return status;
    }
    freshness_maintenance(endpoint, now);
    if (endpoint->profile.fragments >= 2U) {
        status = dmp_reassembly_poll(&endpoint->reassembly, now, &expired);
        if (status != DMP_OK) {
            return status;
        }
    }
    /* The same poll may have released the assembly retain. Retry retire. */
    for (peer_index = 0U; peer_index < peers; peer_index++) {
        if (endpoint->peers[peer_index].live != 0U) {
            endpoint->active_peer_slot = peer_index;
            expire_drain(endpoint, now);
        }
    }
    retire_revoked_peers(endpoint, now);
    retire_expired_identity_contexts(endpoint, now);
    if (endpoint->data_credit_pending || endpoint->reliability.sender_credit_pending) {
        dmp_endpoint_notice credit = {0};
        endpoint->data_credit_pending = false;
        endpoint->reliability.sender_credit_pending = false;
        credit.event = DMP_ENDPOINT_DATA_CREDIT;
        endpoint->notice(endpoint->notice_user, &credit);
    }

    if (endpoint->wire_busy == 0U) {
        for (uint32_t offset = 0U; offset < peers; offset++) {
            uint32_t candidate_peer = (start_peer + offset) % peers;
            if (endpoint->peers[candidate_peer].live == 0U) {
                continue;
            }
            endpoint->active_peer_slot = candidate_peer;
            status = select_active_route(endpoint);
            if (status != DMP_OK) {
                return status;
            }
            peer = PEER(endpoint, handle);
            accepted = false;
            status = dmp_reliability_poll_peer(&endpoint->reliability, now, peer,
                                               &accepted);
            if (accepted) {
                endpoint->poll_peer_cursor = (candidate_peer + 1U) % peers;
                return status;
            }
            if (status != DMP_OK && reliability == DMP_OK) {
                reliability = status;
            }
            if (endpoint->wire_busy != 0U) {
                break;
            }
            {
                uint64_t accepted_before = endpoint->accepted_tx_generation;
                status = poll_endpoint_peer_outputs(endpoint, now, candidate_peer);
                if (endpoint->accepted_tx_generation != accepted_before) {
                    endpoint->poll_peer_cursor = (candidate_peer + 1U) % peers;
                    return reliability;
                }
            }
            if (status != DMP_OK && status != DMP_BUSY) {
                return status;
            }
        }
    }
    return reliability;
}

static dmp_status read_scalar_extension(dmp_bytes extensions, uint32_t tag,
                                        bool *present, uint32_t *out)
{
    size_t cursor = 0U;
    uint32_t wire = 0U;

    *present = false;
    if (!dmp_bytes_valid(extensions)) {
        return DMP_INVALID_ARGUMENT;
    }
    while (cursor < extensions.size) {
        dmp_extension_view view;
        dmp_status status = dmp_extension_next(extensions, &cursor, &view);
        size_t at = 0U;
        if (status != DMP_OK) {
            return status;
        }
        if ((view.tag >> 2) != (tag >> 2)) {
            continue;
        }
        /* Preserve the endpoint's value decoder for synthetic views. */
        if (*present || view.tag != tag || !read_uleb32(view.value, &at, &wire) ||
            at != view.value.size) {
            return DMP_MALFORMED;
        }
        *present = true;
    }
    if (*present) {
        *out = wire;
    }
    return DMP_OK;
}

static int read_wire_status(const dmp_frame_view *frame, uint32_t *status_out)
{
    bool present;
    return read_scalar_extension(frame->extensions, 21U, &present, status_out) == DMP_OK &&
           present;
}

static dmp_status resolve_service(const dmp_endpoint *endpoint, const dmp_frame_view *frame,
                                  uint32_t *out)
{
    bool found;
    uint32_t wire;
    dmp_status status = read_scalar_extension(frame->extensions, 17U, &found, &wire);
    if (status != DMP_OK) {
        return status;
    }
    if (found) {
        if (wire == endpoint->profile.default_service) {
            return DMP_MALFORMED;
        }
        *out = wire;
    } else {
        *out = endpoint->profile.default_service;
    }
    if (*out == 0U) {
        if (!found) {
            return DMP_MALFORMED;
        }
        if (!secured(endpoint) || (frame->fields.options & DMP_OPT_SECURITY) == 0U) {
            return DMP_AUTHENTICATION_FAILURE;
        }
        return DMP_OK;
    }
    if (!service_allowed(&endpoint->profile, *out)) {
        return DMP_UNSUPPORTED;
    }
    return DMP_OK;
}

static dmp_status read_freshness_extension(const dmp_frame_view *frame, dmp_bytes *token,
                                           int *present)
{
    size_t cursor = 0U;
    *present = 0;
    token->data = NULL;
    token->size = 0U;
    while (cursor < frame->extensions.size) {
        dmp_extension_view ext;
        dmp_status status = dmp_extension_next(frame->extensions, &cursor, &ext);
        if (status != DMP_OK) {
            return status;
        }
        if ((ext.tag >> 2) != 6U) {
            continue;
        }
        if (*present != 0 || ext.tag != 25U || ext.value.size != 16U) {
            return DMP_MALFORMED;
        }
        *present = 1;
        *token = ext.value;
    }
    if (*present != 0 && (frame->fields.options & DMP_OPT_SECURITY) == 0U) {
        return DMP_AUTHENTICATION_FAILURE;
    }
    return DMP_OK;
}

static dmp_status immutable_metadata(dmp_endpoint *endpoint, const dmp_frame_view *frame,
                                    dmp_bytes *metadata)
{
    size_t cursor = 0U;
    size_t written = 0U;
    if (fragmented_exchange(frame)) {
        /* Retained receipts take over the assembly's exact extension check.
         * SECURITY, including its packet number, is outside this span. */
        *metadata = frame->extensions;
        return DMP_OK;
    }
    metadata->data = endpoint->ext_scratch;
    metadata->size = 0U;
    while (cursor < frame->extensions.size) {
        size_t start = cursor;
        dmp_extension_view ext;
        size_t span;
        dmp_status status = dmp_extension_next(frame->extensions, &cursor, &ext);
        if (status != DMP_OK) {
            return status;
        }
        /* The reliability engine separately resolves REPLY_TO, SERVICE and
         * the contextual source/destination identity. Retain FRESHNESS and
         * all other safe extensions byte-for-byte as logical metadata. */
        if ((ext.tag >> 2) == 1U || (ext.tag >> 2) == 4U || (ext.tag >> 2) == 11U) {
            continue;
        }
        span = cursor - start;
        if (span > sizeof endpoint->ext_scratch - written) {
            return DMP_LIMIT_EXHAUSTED;
        }
        memcpy(endpoint->ext_scratch + written, frame->extensions.data + start, span);
        written += span;
    }
    metadata->size = written;
    if (written == 0U) {
        metadata->data = NULL;
    }
    return DMP_OK;
}

static int token_equal(const uint8_t *a, const uint8_t *b)
{
    uint8_t diff = 0U;
    size_t i;
    for (i = 0U; i < 16U; i++) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0U;
}

static dmp_status check_freshness(dmp_endpoint *endpoint, const dmp_frame_view *frame,
                                 uint32_t service, dmp_identity_handle context,
                                 uint32_t attempt, dmp_time_ms now, bool bind)
{
    dmp_bytes token;
    dmp_message_key source;
    const dmp_identity_slot *identity;
    int present = 0;
    size_t i;
    dmp_status status = read_freshness_extension(frame, &token, &present);
    if (status != DMP_OK) {
        return status;
    }
    if (!freshness_required(&endpoint->profile, service)) {
        return present != 0 ? DMP_MALFORMED : DMP_OK;
    }
    if (frame->fields.type != DMP_TYPE_REQ && frame->fields.type != DMP_TYPE_DATA &&
        frame->fields.type != DMP_TYPE_EVENT) {
        return present != 0 ? DMP_MALFORMED : DMP_OK;
    }
    if (present == 0) {
        return DMP_AUTHENTICATION_FAILURE;
    }
    status = dmp_identity_source_key(frame, &endpoint->identity, context, now, &source);
    if (status != DMP_OK) {
        return status;
    }
    if (frame->fields.type != DMP_TYPE_DATA &&
        freshness_identity_retained(endpoint, source, service, frame->fields.type)) {
        return DMP_DUPLICATE;
    }
    if (context.slot >= endpoint->identity.capacity) {
        return DMP_STALE_HANDLE;
    }
    identity = &endpoint->identity.slots[context.slot];
    if (identity->generation != context.generation || identity->security != 1U) {
        return DMP_AUTHENTICATION_FAILURE;
    }
    for (i = 0U; i < endpoint->mem.freshness_capacity; i++) {
        dmp_endpoint_freshness_slot *slot = &endpoint->mem.freshness_slots[i];
        if (slot->state == DMP_ENDPOINT_FRESHNESS_BOUND && dmp_peer_handle_equal(slot->peer, PEER(endpoint, handle)) &&
            slot->principal == source.origin.origin_id && slot->peer_epoch == source.origin.epoch &&
            slot->bound_seq == source.seq && slot->service_id == service &&
            !token_equal(slot->token, token.data)) {
            return DMP_AUTHENTICATION_FAILURE;
        }
        if (slot->state == DMP_ENDPOINT_FRESHNESS_EMPTY ||
            !token_equal(slot->token, token.data)) {
            continue;
        }
        if (!dmp_peer_handle_equal(slot->peer, PEER(endpoint, handle)) ||
            slot->principal != source.origin.origin_id || slot->peer_epoch != source.origin.epoch ||
            slot->attempt != attempt) {
            return DMP_AUTHENTICATION_FAILURE;
        }
        if (dmp_deadline_reached(now, slot->expires_at)) {
            if (bind && frame->fields.type != DMP_TYPE_DATA) {
                slot->state = DMP_ENDPOINT_FRESHNESS_CONSUMED;
            }
            return DMP_DEADLINE_EXPIRED;
        }
        if (slot->state == DMP_ENDPOINT_FRESHNESS_ISSUED) {
            if (bind) {
                slot->state = DMP_ENDPOINT_FRESHNESS_BOUND;
                slot->bound_seq = source.seq;
                slot->service_id = service;
            }
            return DMP_OK;
        }
        if (slot->state == DMP_ENDPOINT_FRESHNESS_BOUND && slot->bound_seq == source.seq &&
            slot->service_id == service) {
            return DMP_OK;
        }
        return DMP_AUTHENTICATION_FAILURE;
    }
    return DMP_AUTHENTICATION_FAILURE;
}

static dmp_status reject_authenticated_req(dmp_endpoint *endpoint, const dmp_frame_view *frame,
                                           uint32_t service, dmp_identity_handle context,
                                           uint32_t status_code, dmp_time_ms now)
{
    dmp_reliability_input input;
    dmp_bytes metadata;
    dmp_status status;
    if (frame->fields.type != DMP_TYPE_REQ) {
        return DMP_OK;
    }
    memset(&input, 0, sizeof input);
    input.frame = frame;
    input.service_id = service;
    input.plaintext = frame->payload;
    status = immutable_metadata(endpoint, frame, &metadata);
    if (status != DMP_OK) {
        freshness_consume_frame(endpoint, frame, service, context, now);
        return status;
    }
    input.immutable_metadata = metadata;
    use_context(endpoint, context);
    status = dmp_reliability_reject_req(&endpoint->reliability, &input, status_code, now);
    if (status == DMP_DUPLICATE) {
        status = dmp_reliability_on_rx(&endpoint->reliability, &input, now);
    }
    use_context(endpoint, PEER(endpoint, context));
    freshness_consume_frame(endpoint, frame, service, context, now);
    return status == DMP_OK || status == DMP_DUPLICATE ? DMP_OK : status;
}

static dmp_status validate_request_before_accept(dmp_endpoint *endpoint,
                                                 const dmp_frame_view *frame,
                                                 const dmp_frame_view *wire_frame,
                                                 uint32_t service,
                                                 dmp_identity_handle context,
                                                 dmp_bytes payload,
                                                 int run_application_validator,
                                                 dmp_time_ms now, int *handled)
{
    uint32_t protocol_status = 0U;
    uint32_t message_size;
    dmp_status status;

    if (handled == NULL || !dmp_bytes_valid(payload)) {
        return DMP_INVALID_ARGUMENT;
    }
    *handled = 0;
    if (frame->fields.type != DMP_TYPE_REQ || service == 0U) {
        return DMP_OK;
    }

    /* SEC-1 duplicates are resolved from retained identity state before any
     * application policy runs again. A new request remains unaccepted until
     * all policy checks below have passed. */
    if (secured(endpoint)) {
        dmp_reliability_input input;
        dmp_bytes metadata;
        memset(&input, 0, sizeof input);
        input.frame = wire_frame;
        input.service_id = service;
        input.plaintext = payload;
        status = immutable_metadata(endpoint, wire_frame, &metadata);
        if (status != DMP_OK) {
            freshness_consume_frame(endpoint, frame, service, context, now);
            *handled = 1;
            return status;
        }
        input.immutable_metadata = metadata;
        use_context(endpoint, context);
        status = dmp_reliability_own_is_retained(&endpoint->reliability, &input, NULL, now);
        use_context(endpoint, PEER(endpoint, context));
        if (status == DMP_DUPLICATE) {
            return DMP_OK;
        }
        if (status != DMP_OK) {
            freshness_consume_frame(endpoint, frame, service, context, now);
            *handled = 1;
            return status;
        }
    }
    if ((frame->fields.options & DMP_OPT_ACK_REQ) == 0U) {
        protocol_status = 7U;
    } else {
        message_size = (frame->fields.options & DMP_OPT_FRAG) != 0U
                           ? frame->fields.fragment.total_size
                           : (uint32_t)payload.size;
        if (message_size > endpoint->profile.message_bytes) {
            protocol_status = 3U;
        } else if (run_application_validator && secured(endpoint) &&
                   endpoint->validate_request != NULL) {
            protocol_status = endpoint->validate_request(endpoint->validate_request_user, frame,
                                                         service, payload);
            if (protocol_status > 7U) {
                freshness_consume_frame(endpoint, frame, service, context, now);
                return DMP_INVALID_ARGUMENT;
            }
        }
    }
    if (protocol_status == 0U) {
        return DMP_OK;
    }
    *handled = 1;
    /* Protocol errors must not become an unauthenticated response oracle. An
     * unsecured endpoint drops the invalid request without accepting it. */
    if (!secured(endpoint)) {
        return DMP_OK;
    }
    return reject_authenticated_req(endpoint, wire_frame, service, context, protocol_status, now);
}

static int freshness_duplicate_grant(dmp_endpoint *endpoint, dmp_message_key key,
                                     uint32_t attempt, uint32_t requested_lifetime)
{
    size_t i;
    for (i = 0U; i < endpoint->mem.freshness_capacity; i++) {
        const dmp_endpoint_freshness_slot *slot = &endpoint->mem.freshness_slots[i];
        if (slot->state != DMP_ENDPOINT_FRESHNESS_EMPTY &&
            dmp_peer_handle_equal(slot->peer, PEER(endpoint, handle)) && slot->principal == key.origin.origin_id &&
            slot->peer_epoch == key.origin.epoch && slot->attempt == attempt &&
            slot->grant_request_seq == key.seq) {
            return slot->grant_request_lifetime_ms == requested_lifetime ? 1 : -1;
        }
    }
    return 0;
}

static uint32_t freshness_live_count(const dmp_endpoint *endpoint, dmp_peer_handle peer,
                                    uint32_t principal,
                                    uint32_t attempt, int match_attempt, int grants_only)
{
    size_t i;
    uint32_t count = 0U;
    for (i = 0U; i < endpoint->mem.freshness_capacity; i++) {
        const dmp_endpoint_freshness_slot *slot = &endpoint->mem.freshness_slots[i];
        if (slot->state == DMP_ENDPOINT_FRESHNESS_EMPTY || !dmp_peer_handle_equal(slot->peer, peer) ||
            slot->principal != principal ||
            (match_attempt && slot->attempt != attempt) ||
            (grants_only && slot->grant_request_live == 0U)) {
            continue;
        }
        count++;
    }
    return count;
}

static dmp_status prepare_freshness_grant(dmp_endpoint *endpoint, const dmp_frame_view *frame,
                                          uint32_t attempt, dmp_time_ms now,
                                          uint32_t *protocol_status)
{
    dmp_message_key source;
    dmp_identity_slot *context;
    dmp_endpoint_freshness_slot *record = NULL;
    dmp_bytes token;
    uint32_t requested;
    uint32_t granted;
    dmp_time_ms expires;
    dmp_time_ms record_until;
    size_t i;
    dmp_status status;

    *protocol_status = 0U;
    {
        int has_token = 0;
        status = read_freshness_extension(frame, &token, &has_token);
        if ((frame->fields.options & (DMP_OPT_FRAG | DMP_OPT_PAYLOAD_DESC)) != 0U ||
            status != DMP_OK || has_token != 0) {
            *protocol_status = 7U;
            return DMP_MALFORMED;
        }
    }
    if (!freshness_enabled(endpoint)) {
        *protocol_status = 1U;
        return DMP_UNSUPPORTED;
    }
    if (frame->payload.size != 5U || frame->payload.data == NULL) {
        *protocol_status = 7U;
        return DMP_MALFORMED;
    }
    if (frame->payload.data[0] != 0x10U) {
        *protocol_status = 1U;
        return DMP_UNSUPPORTED;
    }
    requested = dmp_load_le32(frame->payload.data + 1U);
    if (requested == 0U || requested > 60000U) {
        *protocol_status = 7U;
        return DMP_MALFORMED;
    }
    if (PEER(endpoint, context).slot >= endpoint->identity.capacity) {
        *protocol_status = 6U;
        return DMP_STALE_HANDLE;
    }
    context = &endpoint->identity.slots[PEER(endpoint, context).slot];
    if (context->generation != PEER(endpoint, context).generation || context->state != DMP_IDENTITY_SLOT_ACTIVE ||
        attempt != PEER(endpoint, association_attempt) || require_attempt(endpoint, attempt) != DMP_OK) {
        *protocol_status = 6U;
        return DMP_AUTHENTICATION_FAILURE;
    }
    status = dmp_identity_source_key(frame, &endpoint->identity, PEER(endpoint, context), now, &source);
    if (status != DMP_OK) {
        *protocol_status = 6U;
        return status;
    }
    if (!can_request_freshness(endpoint, context->peer.origin_id)) {
        *protocol_status = 6U;
        return DMP_AUTHENTICATION_FAILURE;
    }
    {
        int duplicate = freshness_duplicate_grant(endpoint, source, attempt, requested);
        if (duplicate != 0) {
            if (duplicate < 0) {
                *protocol_status = 7U;
                return DMP_MALFORMED;
            }
            if (!freshness_identity_retained(endpoint, source, 0U, DMP_TYPE_REQ)) {
                /* The token/request record outlived the reliable duplicate
                 * record. Never dispatch this grant request again or rebuild
                 * a result that has already been released. */
                *protocol_status = 6U;
                return DMP_AUTHENTICATION_FAILURE;
            }
            return DMP_DUPLICATE;
        }
    }
    if (freshness_identity_retained(endpoint, source, 0U, DMP_TYPE_REQ)) {
        return DMP_DUPLICATE;
    }
    if (freshness_live_count(endpoint, PEER(endpoint, handle), context->peer.origin_id, attempt, 1, 0) >=
            endpoint->profile.freshness_tokens_per_association ||
        freshness_live_count(endpoint, PEER(endpoint, handle), context->peer.origin_id, attempt, 0, 0) >=
            endpoint->profile.freshness_tokens_per_principal ||
        freshness_live_count(endpoint, PEER(endpoint, handle), context->peer.origin_id, attempt, 0, 1) >=
            endpoint->profile.freshness_grant_requests_per_pair) {
        *protocol_status = 4U;
        return DMP_QUOTA_EXHAUSTED;
    }
    for (i = 0U; i < endpoint->mem.freshness_capacity; i++) {
        if (endpoint->mem.freshness_slots[i].state == DMP_ENDPOINT_FRESHNESS_EMPTY) {
            record = &endpoint->mem.freshness_slots[i];
            break;
        }
    }
    if (record == NULL) {
        *protocol_status = 4U;
        return DMP_QUOTA_EXHAUSTED;
    }
    granted = requested < endpoint->profile.freshness_lease_ms
                  ? requested
                  : endpoint->profile.freshness_lease_ms;
    status = dmp_deadline_after(now, granted, &expires);
    if (status != DMP_OK) {
        *protocol_status = 4U;
        return status;
    }
    status = dmp_deadline_after(now, endpoint->profile.freshness_token_record_ms, &record_until);
    if (status != DMP_OK) {
        *protocol_status = 4U;
        return status;
    }
    memset(record, 0, sizeof *record);
    record->peer = PEER(endpoint, handle);
    record->state = DMP_ENDPOINT_FRESHNESS_RESERVED;
    record->principal = context->peer.origin_id;
    record->peer_epoch = context->peer.epoch;
    record->attempt = attempt;
    record->grant_request_seq = source.seq;
    record->grant_request_lifetime_ms = requested;
    record->granted_lifetime_ms = granted;
    record->expires_at = expires;
    record->record_until = record_until;
    if (PEER(endpoint, association) == NULL ||
        dmp_hs_entropy(PEER(endpoint, association), record->token, sizeof record->token) != DMP_HS_OK) {
        memset(record, 0, sizeof *record);
        *protocol_status = 4U;
        return DMP_AUTHENTICATION_FAILURE;
    }
    for (i = 0U; i < endpoint->mem.freshness_capacity; i++) {
        const dmp_endpoint_freshness_slot *other = &endpoint->mem.freshness_slots[i];
        if (other != record && other->state != DMP_ENDPOINT_FRESHNESS_EMPTY &&
            token_equal(other->token, record->token)) {
            memset(record, 0, sizeof *record);
            *protocol_status = 4U;
            return DMP_AUTHENTICATION_FAILURE;
        }
    }
    PEER(endpoint, prepared_grant_key) = source;
    PEER(endpoint, prepared_grant_live) = 1U;
    PEER(endpoint, pending_grant_slot) = (uint32_t)(record - endpoint->mem.freshness_slots);
    return DMP_OK;
}

static dmp_status finish_freshness_grant(dmp_endpoint *endpoint, dmp_time_ms now)
{
    dmp_endpoint_freshness_slot *record;
    dmp_reliability_history_slot *history;
    uint8_t response[21];
    dmp_bytes payload;
    dmp_status status;
    if (PEER(endpoint, pending_grant_live) == 0U) {
        return DMP_OK;
    }
    if (PEER(endpoint, pending_grant_slot) >= endpoint->mem.freshness_capacity ||
        PEER(endpoint, pending_grant_request).slot >= endpoint->reliability.storage.history_capacity) {
        PEER(endpoint, pending_grant_live) = 0U;
        PEER(endpoint, prepared_grant_live) = 0U;
        return DMP_STALE_HANDLE;
    }
    record = &endpoint->mem.freshness_slots[PEER(endpoint, pending_grant_slot)];
    history = &endpoint->reliability.storage.history[PEER(endpoint, pending_grant_request).slot];
    if (record->state != DMP_ENDPOINT_FRESHNESS_RESERVED || history->live == 0U ||
        history->generation != PEER(endpoint, pending_grant_request).generation) {
        memset(record, 0, sizeof *record);
        PEER(endpoint, pending_grant_live) = 0U;
        PEER(endpoint, prepared_grant_live) = 0U;
        return DMP_STALE_HANDLE;
    }
    response[0] = 0x11U;
    memcpy(response + 1U, record->token, sizeof record->token);
    dmp_store_le32(response + 17U, record->granted_lifetime_ms);
    payload.data = response;
    payload.size = sizeof response;
    status = endpoint_complete_for_lifetime(endpoint, PEER(endpoint, pending_grant_request), false, 0U,
                                            payload, endpoint->profile.freshness_grant_result_ms,
                                            now);
    if (status == DMP_OK) {
        record->state = DMP_ENDPOINT_FRESHNESS_ISSUED;
        record->result_slot = history->result_slot;
        record->result_generation = history->result_generation;
        record->grant_request_live = 1U;
    } else {
        record->state = DMP_ENDPOINT_FRESHNESS_CONSUMED;
    }
    PEER(endpoint, pending_grant_live) = 0U;
    PEER(endpoint, prepared_grant_live) = 0U;
    return status;
}

static void discard_prepared_freshness_grant(dmp_endpoint *endpoint)
{
    if (PEER(endpoint, prepared_grant_live) != 0U && PEER(endpoint, pending_grant_live) == 0U &&
        PEER(endpoint, pending_grant_slot) < endpoint->mem.freshness_capacity) {
        dmp_endpoint_freshness_slot *record =
            &endpoint->mem.freshness_slots[PEER(endpoint, pending_grant_slot)];
        if (record->state == DMP_ENDPOINT_FRESHNESS_RESERVED) {
            memset(record, 0, sizeof *record);
        }
    }
    PEER(endpoint, prepared_grant_live) = 0U;
}

static int ack_req_logical(const dmp_frame_view *frame)
{
    uint8_t type;

    if (frame == NULL || (frame->fields.options & DMP_OPT_ACK_REQ) == 0U) {
        return 0;
    }
    type = frame->fields.type;
    return type == DMP_TYPE_REQ || type == DMP_TYPE_RSP || type == DMP_TYPE_ERR ||
           type == DMP_TYPE_DATA || type == DMP_TYPE_EVENT;
}

static int freshness_command(uint8_t type)
{
    return type == DMP_TYPE_REQ || type == DMP_TYPE_DATA || type == DMP_TYPE_EVENT;
}

static bool assembly_admission_retryable(dmp_status status)
{
    return status == DMP_BUSY || status == DMP_QUOTA_EXHAUSTED || status == DMP_INCOMPLETE;
}

/* R4.4 / R4.5. Reassembly has the full plaintext. Reliability still owns the
 * single acceptance, receipt and result. The FRAG option is cleared only on
 * this local view: the saved assembly and the wire bytes stay fragmented. */
static dmp_status present_assembled(dmp_endpoint *endpoint, const dmp_frame_view *frame,
                                    uint32_t service, dmp_identity_handle context, dmp_bytes full,
                                    dmp_reassembly_handle handle, dmp_time_ms now,
                                    bool *deliver_assembled)
{
    dmp_frame_view logical;
    dmp_reliability_input input;
    dmp_bytes metadata;
    dmp_status status;
    const bool exchange = fragmented_exchange(frame);
    int handled = 0;
    dmp_reliability_result_validation validation = {
        .validate = endpoint->validate_result,
        .user = endpoint->validate_request_user,
        .logical_frame = &logical,
    };

    *deliver_assembled = false;

    logical = *frame;
    logical.fields.options = (uint8_t)(logical.fields.options & (uint8_t)~DMP_OPT_FRAG);
    memset(&logical.fields.fragment, 0, sizeof logical.fields.fragment);
    logical.payload = full;
    status = validate_request_before_accept(endpoint, &logical, frame, service, context, full, 1, now,
                                            &handled);
    if (status != DMP_OK || handled != 0) {
        dmp_status rejected = dmp_reassembly_reject(&endpoint->reassembly, handle);
        return status == DMP_OK ? rejected : status;
    }
    memset(&input, 0, sizeof input);
    input.frame = frame;
    input.service_id = service;
    input.plaintext = full;
    status = immutable_metadata(endpoint, frame, &metadata);
    if (status != DMP_OK) {
        freshness_consume_frame(endpoint, frame, service, context, now);
        return status;
    }
    input.immutable_metadata = metadata;
    use_context(endpoint, context);
    status = dmp_reliability_on_rx_validate_result(&endpoint->reliability, &input, now, &validation);
    use_context(endpoint, PEER(endpoint, context));
    if (frame->fields.type == DMP_TYPE_ERR && (frame->fields.options & DMP_OPT_ACK_REQ) == 0U) {
        /* A protocol rejection has no success receipt. It may settle a
         * correlated request. Expose its diagnostic only for that outcome. */
        if (!validation.rejected) {
            const dmp_status released = dmp_reassembly_release(&endpoint->reassembly, handle);
            return released == DMP_OK ? status : released;
        }
        *deliver_assembled = true;
        return status;
    }
    if (exchange ? !assembly_admission_retryable(status) :
                   status != DMP_BUSY && status != DMP_INCOMPLETE) {
        freshness_consume_frame(endpoint, frame, service, context, now);
    }
    if (exchange) {
        dmp_status settled;
        if (validation.accepted) {
            *deliver_assembled = true;
            return status;
        }
        settled = assembly_admission_retryable(status)
                      ? dmp_reassembly_defer_acceptance(&endpoint->reassembly, handle)
                      : dmp_reassembly_reject(&endpoint->reassembly, handle);
        return settled == DMP_OK ? status : settled;
    }
    *deliver_assembled = status == DMP_OK || status == DMP_DUPLICATE;
    return status;
}

static const dmp_reassembly_slot *complete_assembly(const dmp_endpoint *endpoint, dmp_message_key key,
                                                    dmp_identity_handle context)
{
    size_t index;

    for (index = 0U; index < endpoint->reassembly.storage.assembly_capacity; index++) {
        const dmp_reassembly_slot *slot = &endpoint->reassembly.storage.assemblies[index];
        if (slot->live == 0U || slot->complete == 0U || slot->context.slot != context.slot ||
            slot->context.generation != context.generation) {
            continue;
        }
        if (slot->source.seq == key.seq && slot->source.origin.namespace_id == key.origin.namespace_id &&
            slot->source.origin.origin_id == key.origin.origin_id &&
            slot->source.origin.epoch == key.origin.epoch) {
            return slot;
        }
    }
    return NULL;
}

static dmp_status reject_request_before_fragment_admission(
    dmp_endpoint *endpoint, const dmp_frame_view *frame, uint32_t service,
    dmp_identity_handle context, dmp_time_ms now)
{
    dmp_message_key source;
    if (fragmented_exchange(frame) &&
        dmp_identity_source_key(frame, &endpoint->identity, context, now, &source) == DMP_OK) {
        const dmp_reassembly_slot *slot = complete_assembly(endpoint, source, context);
        if (slot != NULL && slot->pending_acceptance != 0U) {
            const dmp_reassembly_handle handle = {
                (uint32_t)(slot - endpoint->reassembly.storage.assemblies), slot->generation,
            };
            /* A freshness or ACL decision can terminate a complete request
             * before take_fragment gets a chance to retry admission. */
            const dmp_status status = dmp_reassembly_reject(&endpoint->reassembly, handle);
            if (status != DMP_OK) {
                return status;
            }
        }
    }
    return reject_authenticated_req(endpoint, frame, service, context, 6U, now);
}

static dmp_status take_fragment(dmp_endpoint *endpoint, const dmp_frame_view *frame, uint32_t service,
                                dmp_identity_handle context, dmp_time_ms now)
{
    dmp_reassembly_input input;
    dmp_reassembly_handle handle = {0};
    dmp_reassembly_message message;
    dmp_status status;
    bool repeated;
    bool deliver_assembled = true;
    const bool exchange = fragmented_exchange(frame);
    memset(&input, 0, sizeof input);
    input.frame = frame;
    input.context = context;
    input.service_id = service;
    input.plaintext = frame->payload;
    /* Parsed EXT TLVs in wire order. The SECURITY option, PN and tag are not
     * in this span. The engine copies the bytes and rejects a later mismatch. */
    input.immutable_metadata = frame->extensions;
    status = dmp_reassembly_on_fragment(&endpoint->reassembly, &input, now, &handle);
    repeated = status == DMP_DUPLICATE;
    if (repeated && ack_req_logical(frame)) {
        dmp_message_key source;
        const dmp_reassembly_slot *slot;

        if (dmp_identity_source_key(frame, &endpoint->identity, context, now, &source) != DMP_OK) {
            return DMP_DUPLICATE;
        }
        slot = complete_assembly(endpoint, source, context);
        if (slot == NULL) {
            return DMP_DUPLICATE;
        }
        /* Retry admission of a fully received, temporarily unavailable
         * exchange without restarting its assembly or lifetime. */
        handle.slot = (uint32_t)(slot - endpoint->reassembly.storage.assemblies);
        handle.generation = slot->generation;
    } else if (status != DMP_OK) {
        return status;
    }
    status = dmp_reassembly_get(&endpoint->reassembly, handle, &message);
    if (status != DMP_OK) {
        return status;
    }
    if (exchange || ack_req_logical(frame)) {
        status = present_assembled(endpoint, frame, service, context, message.payload,
                                   handle, now, &deliver_assembled);
    }
    if (deliver_assembled && (!repeated || exchange)) {
        const dmp_reliability_handle none = {0};
        emit_with_context(endpoint, DMP_ENDPOINT_ASSEMBLED, none, message.service_id, 0U,
                          message.payload, message.source, context);
        if (exchange) {
            dmp_status released = dmp_reassembly_release(&endpoint->reassembly, handle);
            if (released != DMP_OK) {
                return released;
            }
        }
    }
    return repeated && (status == DMP_OK || (!exchange && status == DMP_BUSY))
               ? DMP_DUPLICATE : status;
}

static int matching_attempt(const dmp_endpoint *endpoint, uint32_t cid, uint32_t *attempt,
                            uint64_t *peer_epoch)
{
    if (cid == 0U || PEER(endpoint, association) == NULL) {
        return 0;
    }
    if (PEER(endpoint, association_bound) != 0U &&
        dmp_hs_rx_cid(PEER(endpoint, association), PEER(endpoint, association_attempt)) == cid) {
        if (PEER(endpoint, context).slot >= endpoint->identity.capacity) {
            return 0;
        }
        *attempt = PEER(endpoint, association_attempt);
        *peer_epoch = endpoint->identity.slots[PEER(endpoint, context).slot].peer.epoch;
        return 1;
    }
    if (PEER(endpoint, drain_live) != 0U &&
        dmp_hs_rx_cid(PEER(endpoint, association), PEER(endpoint, drain_attempt)) == cid) {
        *attempt = PEER(endpoint, drain_attempt);
        *peer_epoch = PEER(endpoint, drain_peer_epoch);
        return 1;
    }
    return 0;
}

static dmp_status open_protected(dmp_endpoint *endpoint, dmp_bytes core, dmp_frame_view *view,
                                  uint8_t *plain, size_t plain_cap, size_t *plain_len,
                                  uint32_t *attempt_out)
{
    dmp_hs_protected incoming;
    dmp_identity_slot *slot;
    uint32_t attempt = 0U;
    uint64_t peer_epoch = 0U;
    dmp_hs_status opened;
    dmp_core_limits limits = receive_limits_of(endpoint);

    if (PEER(endpoint, revoked) != 0U || PEER(endpoint, context).slot >= endpoint->identity.capacity ||
        dmp_core_parse(core, &limits, view).status != DMP_OK ||
        (view->fields.options & DMP_OPT_SECURITY) == 0U ||
        !matching_attempt(endpoint, view->fields.security.receive_cid, &attempt, &peer_epoch)) {
        return DMP_AUTHENTICATION_FAILURE;
    }
    slot = &endpoint->identity.slots[PEER(endpoint, context).slot];
    memset(&incoming, 0, sizeof incoming);
    incoming.frame = core.data;
    incoming.frame_len = core.size;
    incoming.origin_id = slot->peer.origin_id;
    incoming.destination_id = slot->local.origin_id;
    incoming.namespace_id = slot->local.namespace_id;
    incoming.context_epoch = peer_epoch;
    opened = dmp_hs_open_logical_view(PEER(endpoint, association), attempt, &incoming, plain, plain_cap,
                                 plain_len, view);
    if (opened != DMP_HS_OK) {
        return from_hs(opened);
    }
    *attempt_out = attempt;
    return DMP_OK;
}

static dmp_status data_geometry(const dmp_endpoint *endpoint, const dmp_frame_view *frame,
                                const dmp_data_policy *policy)
{
    const dmp_header_fields *fields = &frame->fields;
    bool acknowledged = (fields->options & DMP_OPT_ACK_REQ) != 0U;
    bool fragmented = (fields->options & DMP_OPT_FRAG) != 0U;
    size_t frame_overhead = frame->header.size + frame->trailer.size;
    size_t mtu = receive_core_mtu(endpoint);
    uint32_t total;
    uint32_t chunk;
    uint32_t count;
    uint32_t offset;
    size_t max_single;

    if ((policy->modes & (acknowledged ? DMP_DATA_ACKNOWLEDGED : DMP_DATA_BEST_EFFORT)) == 0U ||
        (fragmented && !acknowledged && !policy->best_effort_fragmentation)) {
        return DMP_UNSUPPORTED;
    }
    if ((fields->options & DMP_OPT_SEQ) != 0U) {
        frame_overhead += 5U - dmp_uleb_width(fields->seq);
    }
    if (secured(endpoint)) {
        size_t pn_width = dmp_uleb_width(fields->security.pn);
        frame_overhead += 5U - dmp_uleb_width(fields->security.receive_cid);
        if (pn_width < 4U) {
            frame_overhead += 4U - pn_width;
        }
    }
    if (!fragmented) {
        return frame_overhead <= mtu && frame->payload.size <= mtu - frame_overhead &&
               frame->payload.size <= policy->max_bytes ? DMP_OK : DMP_LIMIT_EXHAUSTED;
    }
    total = fields->fragment.total_size;
    chunk = fields->fragment.chunk_size;
    if (total > policy->max_bytes || chunk != endpoint->profile.chunk_bytes ||
        chunk == 0U || chunk >= total) {
        return DMP_LIMIT_EXHAUSTED;
    }
    count = 1U + (total - 1U) / chunk;
    if (count > endpoint->profile.fragments || fields->fragment.index >= count) {
        return DMP_LIMIT_EXHAUSTED;
    }
    offset = fields->fragment.index * chunk;
    if (frame->payload.size != (total - offset < chunk ? total - offset : chunk)) {
        return DMP_MALFORMED;
    }
    max_single = frame_overhead - dmp_uleb_width(fields->fragment.index) - dmp_uleb_width(chunk) -
                 dmp_uleb_width(total);
    if (max_single <= mtu && total <= mtu - max_single) {
        return DMP_MALFORMED;
    }
    if (frame_overhead > mtu || chunk > mtu - frame_overhead) {
        return DMP_LIMIT_EXHAUSTED;
    }
    return DMP_OK;
}

static dmp_status receive_data(dmp_endpoint *endpoint, dmp_reliability_input *input,
                               const dmp_reassembly_input *fragment, dmp_message_key source,
                               const dmp_data_policy *policy, uint32_t attempt,
                               dmp_status retained, dmp_time_ms now)
{
    const dmp_frame_view *frame = input->frame;
    dmp_identity_handle context = fragment->context;
    uint32_t service = input->service_id;
    bool fragmented = (frame->fields.options & DMP_OPT_FRAG) != 0U;
    bool acknowledged = (frame->fields.options & DMP_OPT_ACK_REQ) != 0U;
    dmp_reassembly_handle handle = {0};
    dmp_status status;
    if (retained == DMP_DUPLICATE && acknowledged) {
        use_context(endpoint, context);
        status = dmp_reliability_repeat_data_receipt(&endpoint->reliability, input, now);
        use_context(endpoint, PEER(endpoint, context));
        return status;
    }
    status = check_freshness(endpoint, frame, service, context, attempt, now, false);
    if (status != DMP_OK) {
        return status;
    }
    if (fragmented) {
        dmp_reassembly_message message;
        status = dmp_reassembly_can_accept_fragment(&endpoint->reassembly, fragment, now);
        if (status != DMP_OK) {
            return status;
        }
        status = check_freshness(endpoint, frame, service, context, attempt, now, true);
        if (status != DMP_OK) {
            return status;
        }
        status = dmp_reassembly_on_fragment(&endpoint->reassembly, fragment, now, &handle);
        if (status != DMP_OK) {
            return status;
        }
        status = dmp_reassembly_get(&endpoint->reassembly, handle, &message);
        if (status != DMP_OK) {
            (void)dmp_reassembly_reject(&endpoint->reassembly, handle);
            return status;
        }
        input->plaintext = message.payload;
    }
    if (policy->validate) {
        bool accepted = endpoint->mem.validate_data(endpoint->mem.validate_data_user, service,
                                                    source, input->plaintext);
        dmp_time_ms after = endpoint->mem.read_time(endpoint->mem.read_time_user);
        if (!accepted) {
            status = DMP_MALFORMED;
            goto reject;
        }
        if (after > now) {
            now = after;
        }
    }
    if (fragmented && dmp_deadline_reached(
                          now, endpoint->reassembly.storage.assemblies[handle.slot].deadline)) {
        status = DMP_DEADLINE_EXPIRED;
        goto reject;
    }
    if (acknowledged) {
        use_context(endpoint, context);
        status = dmp_reliability_data_can_accept(&endpoint->reliability, input, now);
        if (status == DMP_OK) {
            status = check_freshness(endpoint, frame, service, context, attempt, now, true);
        }
        if (status == DMP_OK) {
            status = dmp_reliability_on_rx(&endpoint->reliability, input, now);
        }
        use_context(endpoint, PEER(endpoint, context));
        if (status != DMP_OK) {
            goto reject;
        }
    } else {
        dmp_time_ms horizon;
        if (fragmented && dmp_deadline_after(now, endpoint->profile.data_completion_ms,
                                              &horizon) != DMP_OK) {
            status = DMP_LIMIT_EXHAUSTED;
            goto reject;
        }
        emit_with_context(endpoint, DMP_ENDPOINT_DATA, (dmp_reliability_handle){0}, service,
                          0U, input->plaintext, source, context);
    }
    return fragmented ? dmp_reassembly_finish_data(&endpoint->reassembly, handle, now) : DMP_OK;

reject:
    if (fragmented) {
        freshness_consume_key(endpoint, source, service);
        (void)dmp_reassembly_reject(&endpoint->reassembly, handle);
    }
    return status;
}

static dmp_status take_frame(dmp_endpoint *endpoint, dmp_bytes core, dmp_time_ms now)
{
    dmp_frame_view view;
    dmp_parse_result parsed;
    dmp_core_limits limits;
    dmp_role_policy policy;
    dmp_reliability_input input;
    dmp_bytes empty;
    dmp_bytes metadata;
    uint8_t plain[DMP_HS_APP_PLAIN_MAX];
    size_t plain_len = 0U;
    uint32_t service = 0U;
    uint32_t opened_attempt = 0U;
    uint32_t control_reject_status = 0U;
    dmp_identity_handle rx_context;
    dmp_status status;
    bool retained_fragment = false;
    dmp_reliability_result_validation validation = {
        .validate = endpoint->validate_result,
        .user = endpoint->validate_request_user,
        .logical_frame = &view,
    };
    memset(&view, 0, sizeof view);
    rx_context = PEER(endpoint, context);
    if (secured(endpoint)) {
        /* Epochs are the attempt values installed above. No hash and no
         * allocation on this path. */
        status = open_protected(endpoint, core, &view, plain, sizeof plain, &plain_len,
                                &opened_attempt);
        if (status != DMP_OK) {
            return status;
        }
        if (plain_len != view.payload.size) {
            return DMP_AUTHENTICATION_FAILURE;
        }
        if (PEER(endpoint, drain_live) != 0U && opened_attempt == PEER(endpoint, drain_attempt)) {
            rx_context = PEER(endpoint, drain_context);
        }
    } else {
        limits = receive_limits_of(endpoint);
        parsed = dmp_core_parse(core, &limits, &view);
        if (parsed.status != DMP_OK) {
            return parsed.status;
        }
        status = verify_plain_core_crc(&view);
        if (status != DMP_OK) {
            return status;
        }
    }
    memset(&policy, 0, sizeof policy);
    policy.role = DMP_ROLE_ENDPOINT;
    policy.default_service = endpoint->profile.default_service;
    policy.selective32 = endpoint->profile.recovery[0] == DMP_PROFILE_RECOVERY_SELECTIVE32 ||
                         endpoint->profile.recovery[1] == DMP_PROFILE_RECOVERY_SELECTIVE32;
    status = dmp_core_check_role(&view, &policy);
    if (status != DMP_OK) {
        return status;
    }
    status = resolve_service(endpoint, &view, &service);
    if (status != DMP_OK) {
        return status;
    }
    if (secured(endpoint) && view.fields.seq == 0U) {
        return DMP_UNSUPPORTED;
    }
    if ((view.fields.options & DMP_OPT_SEQ) != 0U || view.fields.type == DMP_TYPE_DATA) {
        const dmp_data_policy *data_policy = NULL;
        const bool has_seq = (view.fields.options & DMP_OPT_SEQ) != 0U;
        const dmp_reassembly_input fragment = {
            .frame = &view, .context = rx_context, .service_id = service,
            .plaintext = view.payload, .immutable_metadata = view.extensions,
        };
        dmp_message_key source;
        dmp_status retained = DMP_OK;
        dmp_status assembly = DMP_OK;
        bool retained_rejection = false;
        status = dmp_identity_source_key(&view, &endpoint->identity, rx_context, now, &source);
        if (status != DMP_OK) {
            return status;
        }
        if (view.fields.type == DMP_TYPE_DATA) {
            int index = freshness_service_index(&endpoint->profile, service);
            if (index < 0 || !action_allowed(endpoint, source.origin.origin_id, service,
                                              DMP_ENDPOINT_PERMIT_DATA)) {
                return DMP_AUTHENTICATION_FAILURE;
            }
            data_policy = &endpoint->profile.data[index];
            status = data_geometry(endpoint, &view, data_policy);
            if (status != DMP_OK) {
                return status;
            }
        }
        if (has_seq && endpoint->reassembly.initialized != 0U) {
            assembly = dmp_reassembly_preflight(&endpoint->reassembly, source, &fragment, now);
            if (assembly != DMP_OK && assembly != DMP_INCOMPLETE &&
                !(assembly == DMP_CANCELLED && view.fields.type == DMP_TYPE_REQ &&
                  fragmented_exchange(&view))) {
                return assembly;
            }
        }
        input = (dmp_reliability_input){.frame = &view, .service_id = service, .plaintext = view.payload};
        status = immutable_metadata(endpoint, &view, &input.immutable_metadata);
        if (status != DMP_OK) {
            return status;
        }
        if (has_seq) {
            use_context(endpoint, rx_context);
            retained = dmp_reliability_own_is_retained(&endpoint->reliability, &input,
                                                       &retained_rejection, now);
            use_context(endpoint, PEER(endpoint, context));
            if (retained != DMP_OK && retained != DMP_DUPLICATE) {
                return retained;
            }
        }
        if (assembly == DMP_CANCELLED && !retained_rejection) {
            return assembly;
        }
        retained_fragment = retained == DMP_DUPLICATE && fragmented_exchange(&view);
        if (secured(endpoint) && dmp_hs_awaiting_ready(PEER(endpoint, association), opened_attempt)) {
            if (service == 0U ||
                (view.fields.type != DMP_TYPE_DATA &&
                 ((view.fields.type != DMP_TYPE_REQ && view.fields.type != DMP_TYPE_EVENT) ||
                  !action_allowed(endpoint, source.origin.origin_id, service, DMP_ENDPOINT_PERMIT_REQ)))) {
                return DMP_AUTHENTICATION_FAILURE;
            }
            status = check_freshness(endpoint, &view, service, rx_context, opened_attempt, now, false);
            if (status != DMP_OK) {
                return status;
            }
            status = from_hs(dmp_hs_accept_implicit_ready(PEER(endpoint, association), opened_attempt));
            if (status != DMP_OK) {
                return status;
            }
            status = retain_active_association(endpoint);
            if (status != DMP_OK) {
                return status;
            }
        }
        if (data_policy != NULL) {
            return receive_data(endpoint, &input, &fragment, source, data_policy,
                                opened_attempt, retained, now);
        }
    }
    freshness_maintenance(endpoint, now);
    if (service == 0U) {
        dmp_bytes token;
        int token_present = 0;
        if ((view.fields.type != DMP_TYPE_REQ && view.fields.type != DMP_TYPE_RSP &&
             view.fields.type != DMP_TYPE_ERR && view.fields.type != DMP_TYPE_ACK) ||
            (view.fields.options & (DMP_OPT_FRAG | DMP_OPT_PAYLOAD_DESC)) != 0U ||
            read_freshness_extension(&view, &token, &token_present) != DMP_OK ||
            token_present != 0) {
            if (view.fields.type == DMP_TYPE_REQ &&
                (view.fields.options & DMP_OPT_ACK_REQ) != 0U) {
                return reject_authenticated_req(endpoint, &view, service, rx_context, 7U, now);
            }
            return DMP_MALFORMED;
        }
        if (view.fields.type == DMP_TYPE_REQ) {
            const dmp_identity_slot *peer_slot;
            if (rx_context.slot >= endpoint->identity.capacity ||
                (peer_slot = &endpoint->identity.slots[rx_context.slot])->generation !=
                    rx_context.generation ||
                opened_attempt != PEER(endpoint, association_attempt) ||
                require_attempt(endpoint, opened_attempt) != DMP_OK ||
                !can_request_freshness(endpoint, peer_slot->peer.origin_id)) {
                return reject_authenticated_req(endpoint, &view, service, rx_context, 6U, now);
            }
            status = prepare_freshness_grant(endpoint, &view, opened_attempt, now,
                                             &control_reject_status);
            if (status != DMP_OK && status != DMP_DUPLICATE) {
                return reject_authenticated_req(endpoint, &view, service, rx_context,
                                               control_reject_status == 0U ? 6U
                                                                          : control_reject_status,
                                               now);
            }
        }
    } else {
        status = check_freshness(endpoint, &view, service, rx_context, opened_attempt, now, true);
        if (status != DMP_OK && status != DMP_DUPLICATE) {
            dmp_message_key source;
            if (dmp_identity_source_key(&view, &endpoint->identity, rx_context, now, &source) == DMP_OK) {
                freshness_consume_key(endpoint, source, service);
            }
            if (status == DMP_DEADLINE_EXPIRED || status == DMP_AUTHENTICATION_FAILURE ||
                status == DMP_STALE_HANDLE) {
                if (view.fields.type == DMP_TYPE_REQ &&
                    (view.fields.options & DMP_OPT_ACK_REQ) != 0U) {
                    return reject_request_before_fragment_admission(endpoint, &view, service,
                                                                     rx_context, now);
                }
                return DMP_OK;
            }
            return status;
        }
    }
    {
        const dmp_identity_slot *peer_slot;
        uint32_t need = 0U;
        if (rx_context.slot >= endpoint->identity.capacity) {
            return DMP_STALE_HANDLE;
        }
        peer_slot = &endpoint->identity.slots[rx_context.slot];
        if (view.fields.type == DMP_TYPE_REQ || view.fields.type == DMP_TYPE_EVENT) {
            need = DMP_ENDPOINT_PERMIT_REQ;
        } else if (view.fields.type == DMP_TYPE_RSP) {
            need = DMP_ENDPOINT_PERMIT_RESULT;
        } else if (view.fields.type == DMP_TYPE_ERR) {
            uint32_t wire_status = 0U;
            if (!read_wire_status(&view, &wire_status)) {
                return DMP_MALFORMED;
            }
            if (wire_status >= 64U) {
                need = DMP_ENDPOINT_PERMIT_RESULT;
            } else if (wire_status < 1U || wire_status > 7U) {
                return DMP_MALFORMED;
            }
        }
        if (service == 0U) {
            need = DMP_ENDPOINT_PERMIT_CONTROL;
        }
        if (need != 0U &&
            !action_allowed(endpoint, peer_slot->peer.origin_id, service, need)) {
            freshness_consume_frame(endpoint, &view, service, rx_context, now);
            /* Retain the original geometry without reserving an assembly. */
            if (view.fields.type == DMP_TYPE_REQ &&
                (view.fields.options & DMP_OPT_ACK_REQ) != 0U) {
                return reject_request_before_fragment_admission(endpoint, &view, service,
                                                                 rx_context, now);
            }
            return DMP_OK;
        }
    }
    if (view.fields.type == DMP_TYPE_REQ && service != 0U) {
        int handled = 0;
        int run_validator = (view.fields.options & DMP_OPT_FRAG) == 0U;
        status = validate_request_before_accept(endpoint, &view, &view, service, rx_context, view.payload,
                                                run_validator, now, &handled);
        if (status != DMP_OK || handled != 0) {
            return status;
        }
    } else if (service != 0U) {
        uint32_t message_size = (view.fields.options & DMP_OPT_FRAG) != 0U
                                    ? view.fields.fragment.total_size
                                    : (uint32_t)view.payload.size;
        if (message_size > endpoint->profile.message_bytes) {
            return DMP_LIMIT_EXHAUSTED;
        }
    }
    if (view.fields.type == DMP_TYPE_FRAG_STATUS) {
        dmp_message_key source;
        empty.data = NULL;
        empty.size = 0U;
        /* AEAD authenticates the bytes, but recovery is scoped to the
         * endpoint's complete peer identity. In particular, routed feedback
         * must carry the matching source, destination and CONTEXT. Validate
         * before reliability can advance its feedback sequence or queue a
         * repair burst. */
        status = dmp_identity_source_key(&view, &endpoint->identity, rx_context, now, &source);
        if (status != DMP_OK) {
            return status;
        }
        memset(&input, 0, sizeof input);
        input.frame = &view;
        input.service_id = service;
        input.plaintext = view.payload;
        input.immutable_metadata = empty;
        use_context(endpoint, rx_context);
        status = dmp_reliability_on_rx(&endpoint->reliability, &input, now);
        use_context(endpoint, PEER(endpoint, context));
        return status;
    }
    if ((view.fields.options & DMP_OPT_FRAG) != 0U) {
        if ((view.fields.options & DMP_OPT_ACK_REQ) == 0U) {
            uint32_t wire_status;
            if (view.fields.type == DMP_TYPE_RSP) {
                return DMP_UNSUPPORTED;
            }
            if (view.fields.type == DMP_TYPE_ERR && read_wire_status(&view, &wire_status) &&
                wire_status >= 64U) {
                return DMP_MALFORMED;
            }
        }
        /* The assembly may now belong to another exchange. An authenticated,
         * authorized fragment of an already settled exchange uses only the
         * bounded receipt/correlation history. */
        if (retained_fragment) {
            const dmp_reliability_input duplicate = {
                .frame = &view, .service_id = service, .plaintext = view.payload,
                .immutable_metadata = view.extensions,
            };
            validation.retained_fragment = true;
            use_context(endpoint, rx_context);
            status = dmp_reliability_on_rx_validate_result(&endpoint->reliability, &duplicate,
                                                            now, &validation);
            use_context(endpoint, PEER(endpoint, context));
            return status == DMP_OK ? DMP_DUPLICATE : status;
        }
        status = take_fragment(endpoint, &view, service, rx_context, now);
        if (status != DMP_OK && status != DMP_DUPLICATE && status != DMP_INCOMPLETE &&
            !(fragmented_exchange(&view) && assembly_admission_retryable(status)) &&
            freshness_required(&endpoint->profile, service)) {
            dmp_message_key source;
            if (dmp_identity_source_key(&view, &endpoint->identity, rx_context, now, &source) ==
                DMP_OK) {
                freshness_consume_key(endpoint, source, service);
            }
            if (view.fields.type == DMP_TYPE_REQ &&
                (view.fields.options & DMP_OPT_ACK_REQ) != 0U) {
                return reject_request_before_fragment_admission(endpoint, &view, service,
                                                                 rx_context, now);
            }
        }
        return status;
    }
    if (view.fields.type != DMP_TYPE_REQ && view.fields.type != DMP_TYPE_RSP &&
        view.fields.type != DMP_TYPE_ERR && view.fields.type != DMP_TYPE_ACK &&
        view.fields.type != DMP_TYPE_DATA && view.fields.type != DMP_TYPE_EVENT) {
        return DMP_UNSUPPORTED;
    }
    status = immutable_metadata(endpoint, &view, &metadata);
    if (status != DMP_OK) {
        if (freshness_required(&endpoint->profile, service)) {
            dmp_message_key source;
            if (dmp_identity_source_key(&view, &endpoint->identity, rx_context, now, &source) ==
                DMP_OK) {
                freshness_consume_key(endpoint, source, service);
            }
        }
        return status;
    }
    memset(&input, 0, sizeof input);
    input.frame = &view;
    input.service_id = service;
    input.plaintext = view.payload;
    input.immutable_metadata = metadata;
    use_context(endpoint, rx_context);
    status = dmp_reliability_on_rx_validate_result(&endpoint->reliability, &input, now, &validation);
    use_context(endpoint, PEER(endpoint, context));
    if (status != DMP_BUSY && status != DMP_INCOMPLETE) {
        freshness_consume_frame(endpoint, &view, service, rx_context, now);
    }
    if (service == 0U && PEER(endpoint, prepared_grant_live) != 0U) {
        if (PEER(endpoint, pending_grant_live) != 0U) {
            dmp_status grant_status = finish_freshness_grant(endpoint, now);
            if (grant_status != DMP_OK) {
                return grant_status;
            }
        } else {
            discard_prepared_freshness_grant(endpoint);
        }
    }
    return status;
}

dmp_status dmp_endpoint_rx_from(dmp_endpoint *endpoint, dmp_peer_handle peer,
                                dmp_bytes input, dmp_time_ms now)
{
#if DMP_ENABLE_ENDPOINT_STREAM_R
    dmp_status diagnostic = DMP_OK;
    dmp_status last_frame_status = DMP_OK;
    dmp_status route_status;
    bool retried_timeout = false;
    if (!ready(endpoint) || !dmp_bytes_valid(input)) {
        return DMP_INVALID_ARGUMENT;
    }
    if (endpoint->mem.framing_mode != DMP_ENDPOINT_FRAMING_STREAM_R) {
        return DMP_UNSUPPORTED;
    }
    route_status = select_peer_route(endpoint, peer);
    if (route_status != DMP_OK) {
        return route_status;
    }
    while (input.size != 0U) {
        dmp_stream_result fed = dmp_stream_feed(&PEER(endpoint, decoder), input, now);
        if (fed.status != DMP_OK && fed.event != DMP_STREAM_DISCARDED) {
            return fed.status;
        }
        if (fed.consumed > input.size) {
            return DMP_MALFORMED;
        }
        if (fed.consumed == 0U) {
            /* A pending candidate can expire before the decoder reads any of
             * this chunk. It has entered discard mode and disarmed its timer. */
            if (fed.event != DMP_STREAM_DISCARDED || fed.status != DMP_DEADLINE_EXPIRED ||
                retried_timeout) {
                return DMP_MALFORMED;
            }
            retried_timeout = true;
        }
        input.data += fed.consumed;
        input.size -= fed.consumed;
        if (fed.event == DMP_STREAM_NONE) {
            break;
        }
        if (fed.event == DMP_STREAM_DISCARDED && fed.status != DMP_OK) {
            if (diagnostic == DMP_OK) {
                diagnostic = fed.status;
            }
            continue;
        }
        if (fed.event != DMP_STREAM_FRAME) {
            return DMP_MALFORMED;
        }
        last_frame_status = take_frame(endpoint, fed.frame, now);
        if (diagnostic == DMP_OK && last_frame_status != DMP_OK &&
            last_frame_status != DMP_INCOMPLETE && last_frame_status != DMP_DUPLICATE) {
            diagnostic = last_frame_status;
        }
        /* Frame processing can select routes internally. Continue only on the
         * addressed peer generation, even if other routes are now active. */
        route_status = select_peer_route(endpoint, peer);
        if (input.size != 0U && route_status != DMP_OK) {
            return route_status;
        }
    }
    return diagnostic != DMP_OK ? diagnostic : last_frame_status;
#else
    (void)peer;
    (void)now;
    return !ready(endpoint) || !dmp_bytes_valid(input) ? DMP_INVALID_ARGUMENT : DMP_UNSUPPORTED;
#endif
}

dmp_status dmp_endpoint_rx(dmp_endpoint *endpoint, dmp_bytes input, dmp_time_ms now)
{
    dmp_peer_handle peer = {0U, 1U};
    if (endpoint == NULL || endpoint->profile.peers != 1U) {
        return DMP_INVALID_ARGUMENT;
    }
    return dmp_endpoint_rx_from(endpoint, peer, input, now);
}

dmp_status dmp_endpoint_rx_packet_from(dmp_endpoint *endpoint, dmp_peer_handle peer,
                                       dmp_bytes frame, dmp_time_ms now)
{
    dmp_status status;
    if (!ready(endpoint) || !dmp_bytes_valid(frame) || frame.size == 0U) {
        return DMP_INVALID_ARGUMENT;
    }
    if (endpoint->mem.framing_mode != DMP_ENDPOINT_FRAMING_PACKET) {
        return DMP_UNSUPPORTED;
    }
    status = select_peer_route(endpoint, peer);
    if (status != DMP_OK) {
        return status;
    }
    if (frame.size > receive_core_mtu(endpoint)) {
        return DMP_LIMIT_EXHAUSTED;
    }
    status = take_frame(endpoint, frame, now);
    (void)select_active_route(endpoint);
    return status;
}

dmp_status dmp_endpoint_rx_packet(dmp_endpoint *endpoint, dmp_bytes frame, dmp_time_ms now)
{
    dmp_peer_handle peer = {0U, 1U};
    if (endpoint == NULL || endpoint->profile.peers != 1U) {
        return DMP_INVALID_ARGUMENT;
    }
    return dmp_endpoint_rx_packet_from(endpoint, peer, frame, now);
}
