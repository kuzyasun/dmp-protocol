#include "fragment_plan.h"
#include "result_validation.h"

#include "../core/byte_span.h"
#include "../core/extension_values.h"
#include "../core/little_endian.h"
#include "../identity/compare.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Direct REQ/RSP/ERR/ACK, plus fragmented recovery when the saved payload does
 * not fit one frame. Each attempt calls the injected encoder. A fragment retry
 * keeps the saved plaintext and logical identity and is encoded again, so a
 * protected path allocates a new PN. Ciphertext is not cached. SELECTIVE-32
 * repairs only the admitted missing mask. retry-all resends every slice.
 * A large RSP and a large terminal ERR (status >= 64) are slices of the one
 * saved result, under the same rules as a fragmented REQ. Deadlines stay
 * absolute. This file does not authenticate, decrypt, or forward ROUTE frames. */

enum {
    KIND_REQ = 0,
    KIND_RESULT = 1,
    KIND_REJECT = 2,
    KIND_DATA = 3
};

enum {
    RECEIPT_HISTORY = 1,
    RECEIPT_CORRELATION = 2
};

static int ready(const dmp_reliability *engine)
{
    return engine != NULL && engine->initialized;
}

static int service_allowed(const dmp_admitted_profile *profile, uint32_t service)
{
    return service == 0U || service == profile->service_id[0] || service == profile->service_id[1];
}

static int service_requires_freshness(const dmp_admitted_profile *profile, uint32_t service)
{
    if (service == profile->service_id[0]) {
        return (profile->freshness_required_mask & 1U) != 0U;
    }
    if (service == profile->service_id[1]) {
        return (profile->freshness_required_mask & 2U) != 0U;
    }
    return 0;
}

static int selective_service(const dmp_admitted_profile *profile, uint32_t service)
{
    if (service == profile->service_id[0]) {
        return profile->recovery[0] == DMP_PROFILE_RECOVERY_SELECTIVE32;
    }
    if (service == profile->service_id[1]) {
        return profile->recovery[1] == DMP_PROFILE_RECOVERY_SELECTIVE32;
    }
    return 0;
}

static uint32_t fragment_bit(uint32_t index)
{
    return 1U << index;
}

static uint32_t fragment_mask(uint32_t count)
{
    if (count >= 32U) {
        return 0xFFFFFFFFU;
    }
    return (1U << count) - 1U;
}

static int lowest_fragment(uint32_t mask, uint32_t *index)
{
    uint32_t i;

    for (i = 0U; i < 32U; i++) {
        if ((mask & fragment_bit(i)) != 0U) {
            *index = i;
            return 1;
        }
    }
    return 0;
}

static int plan_fragments(const dmp_admitted_profile *profile, size_t payload, uint32_t *count_out)
{
    uint32_t count;

    if (payload <= (size_t)profile->chunk_bytes || profile->chunk_bytes == 0U) {
        return 0;
    }
    count = 1U + ((uint32_t)payload - 1U) / profile->chunk_bytes;
    if (count < 2U || count > 32U || count > profile->fragments) {
        return 0;
    }
    *count_out = count;
    return 1;
}

static uint32_t control_reserve(const dmp_admitted_profile *profile)
{
    if (profile->control_slots < profile->adapter_slots) {
        return profile->control_slots;
    }
    return profile->adapter_slots;
}

static const dmp_identity_slot *bound(const dmp_reliability *engine)
{
    const dmp_identity_table *table = engine->storage.identity;
    dmp_identity_handle handle = engine->selected_context;
    const dmp_identity_slot *slot;

    if (table == NULL || table->slots == NULL || handle.slot >= table->capacity) {
        return NULL;
    }
    slot = &table->slots[handle.slot];
    if (slot->state == DMP_IDENTITY_SLOT_UNUSED || slot->generation != handle.generation) {
        return NULL;
    }
    return slot;
}

static dmp_status check_minimum_capacity(uint32_t count, uint32_t elem, size_t actual)
{
    size_t minimum;
    if (elem != 0U && (size_t)count > SIZE_MAX / (size_t)elem) {
        return DMP_INVALID_ARGUMENT;
    }
    minimum = (size_t)count * (size_t)elem;
    if (actual < minimum) {
        return DMP_INVALID_ARGUMENT;
    }
    return DMP_OK;
}

static dmp_status require_array(size_t count, const void *pointer)
{
    if (count != 0U && pointer == NULL) {
        return DMP_INVALID_ARGUMENT;
    }
    return DMP_OK;
}

static uint8_t *sender_bytes(dmp_reliability *engine, size_t index)
{
    return engine->storage.sender_payload + index * (size_t)engine->profile.message_bytes;
}

static uint8_t *result_bytes(dmp_reliability *engine, size_t index)
{
    return engine->storage.result_payload + index * (size_t)engine->profile.message_bytes;
}

static uint8_t *history_meta(const dmp_reliability *engine, size_t index)
{
    return engine->storage.history_metadata + index * (size_t)DMP_RELIABILITY_METADATA_BYTES;
}

static uint8_t *correlation_meta(const dmp_reliability *engine, size_t index)
{
    return engine->storage.correlation_metadata +
           index * (size_t)DMP_RELIABILITY_METADATA_BYTES;
}

static uint8_t *frame_bytes(dmp_reliability *engine, size_t index)
{
    return engine->storage.frames + index * (size_t)engine->profile.encoded_mtu;
}

static uint32_t max_core_mtu(const dmp_admitted_profile *profile)
{
    return profile->forward_mtu > profile->return_mtu ? profile->forward_mtu
                                                       : profile->return_mtu;
}

static dmp_status retain_context(dmp_reliability *engine, dmp_identity_handle context,
                                 uint8_t *retained)
{
    dmp_status status = dmp_identity_context_retain(engine->storage.identity, context);
    if (status == DMP_OK) {
        *retained = 1U;
    }
    return status;
}

_Static_assert(offsetof(dmp_reliability_sender_slot, generation) == 0 &&
               offsetof(dmp_reliability_result_slot, generation) == 0 &&
               offsetof(dmp_reliability_history_slot, generation) == 0 &&
               offsetof(dmp_reliability_correlation_slot, generation) == 0 &&
               offsetof(dmp_reliability_adapter_slot, generation) == 0,
               "reliability slot generation must be the first member");

static void reset_slot(void *slot, size_t size, uint64_t generation)
{
    memset(slot, 0, size);
    *(uint64_t *)slot = generation;
}

static void release_slot(dmp_reliability *engine, void *slot, size_t size,
                         dmp_identity_handle context, uint8_t retained)
{
    const uint64_t generation = *(const uint64_t *)slot;
    if (retained != 0U) {
        (void)dmp_identity_context_release(engine->storage.identity, context);
    }
    reset_slot(slot, size, generation);
}

static void release_sender(dmp_reliability *engine, dmp_reliability_sender_slot *slot)
{
    engine->sender_credit_pending = true;
    release_slot(engine, slot, sizeof *slot, slot->context, slot->context_retained);
}

static void release_result(dmp_reliability *engine, dmp_reliability_result_slot *slot)
{
    release_slot(engine, slot, sizeof *slot, slot->context, slot->context_retained);
}

static void release_history(dmp_reliability *engine, dmp_reliability_history_slot *slot)
{
    release_slot(engine, slot, sizeof *slot, slot->context, slot->context_retained);
}

static void release_correlation(dmp_reliability *engine,
                                dmp_reliability_correlation_slot *slot)
{
    release_slot(engine, slot, sizeof *slot, slot->context, slot->context_retained);
}

static void release_adapter(dmp_reliability *engine, dmp_reliability_adapter_slot *slot)
{
    release_slot(engine, slot, sizeof *slot, slot->context, slot->context_retained);
}

static int find_unused_sender(const dmp_reliability *engine)
{
    size_t i;
    for (i = 0U; i < engine->storage.sender_capacity; i++) {
        if (engine->storage.senders[i].live == 0U && !engine->storage.senders[i].tx_live) {
            return (int)i;
        }
    }
    return -1;
}

static int find_unused_result(const dmp_reliability *engine)
{
    size_t i;
    for (i = 0U; i < engine->storage.result_capacity; i++) {
        if (engine->storage.results[i].live == 0U) {
            return (int)i;
        }
    }
    return -1;
}

static int find_unused_history(const dmp_reliability *engine)
{
    size_t i;
    for (i = 0U; i < engine->storage.history_capacity; i++) {
        if (engine->storage.history[i].live == 0U) {
            return (int)i;
        }
    }
    return -1;
}

static int find_unused_correlation(const dmp_reliability *engine)
{
    size_t i;
    for (i = 0U; i < engine->storage.correlation_capacity; i++) {
        if (engine->storage.correlations[i].live == 0U) {
            return (int)i;
        }
    }
    return -1;
}

static int find_adapter(const dmp_reliability *engine, int control_only, int allow_control)
{
    size_t reserve = control_reserve(&engine->profile);
    size_t i;
    if (!control_only) {
        for (i = reserve; i < engine->storage.adapter_capacity; i++) {
            if (engine->storage.adapters[i].live == 0U) {
                return (int)i;
            }
        }
        if (!allow_control) {
            return -1;
        }
    }
    for (i = 0U; i < reserve; i++) {
        if (engine->storage.adapters[i].live == 0U) {
            return (int)i;
        }
    }
    return -1;
}

static size_t queued_application(const dmp_reliability *engine)
{
    size_t i;
    size_t count = 0U;
    for (i = 0U; i < engine->storage.sender_capacity; i++) {
        const dmp_reliability_sender_slot *sender = &engine->storage.senders[i];
        if (sender->live != 0U && sender->phase == DMP_REL_PHASE_QUEUED &&
            (sender->kind == KIND_REQ || sender->kind == KIND_RESULT || sender->kind == KIND_DATA)) {
            count++;
        }
    }
    return count;
}

static int gate_held(const dmp_reliability *engine, dmp_peer_handle peer,
                     uint32_t service, size_t self)
{
    size_t i;
    for (i = 0U; i < engine->storage.sender_capacity; i++) {
        const dmp_reliability_sender_slot *sender = &engine->storage.senders[i];
        if (i == self || sender->live == 0U || sender->service_id != service ||
            !dmp_peer_handle_equal(sender->peer, peer)) {
            continue;
        }
        if (sender->kind != KIND_REQ && sender->kind != KIND_RESULT && sender->kind != KIND_DATA) {
            continue;
        }
        if (sender->phase == DMP_REL_PHASE_TRANSMITTING ||
            sender->phase == DMP_REL_PHASE_AWAIT_RECEIPT) {
            return 1;
        }
    }
    return 0;
}

static dmp_reliability_result_slot *result_of_history(
    const dmp_reliability *engine, const dmp_reliability_history_slot *history)
{
    dmp_reliability_result_slot *result;
    if (history->result_slot >= engine->storage.result_capacity) {
        return NULL;
    }
    result = &engine->storage.results[history->result_slot];
    return result->live != 0U && result->generation == history->result_generation ? result : NULL;
}

static size_t operations_used(const dmp_reliability *engine, dmp_peer_handle peer,
                              uint32_t service)
{
    size_t i;
    size_t count = 0U;
    for (i = 0U; i < engine->storage.sender_capacity; i++) {
        const dmp_reliability_sender_slot *sender = &engine->storage.senders[i];
        if (sender->live != 0U &&
            (sender->kind == KIND_REQ || sender->kind == KIND_DATA) &&
            sender->service_id == service && dmp_peer_handle_equal(sender->peer, peer)) {
            count++;
        }
    }
    for (i = 0U; i < engine->storage.history_capacity; i++) {
        const dmp_reliability_history_slot *history = &engine->storage.history[i];
        const dmp_reliability_result_slot *result;
        if (history->live == 0U || history->decision != 0U || history->service_id != service ||
            !dmp_peer_handle_equal(history->peer, peer)) {
            continue;
        }
        result = result_of_history(engine, history);
        if (result != NULL && result->deadline == 0U) {
            count++;
        }
    }
    return count;
}

static void emit(dmp_reliability *engine, dmp_reliability_event event,
                 dmp_reliability_handle handle, dmp_identity_handle context,
                 dmp_message_key key, uint32_t service, uint32_t wire_status,
                 dmp_bytes payload)
{
    dmp_reliability_notice notice;
    notice.event = event;
    notice.handle = handle;
    notice.peer = handle.peer;
    notice.context = context;
    notice.key = key;
    notice.service_id = service;
    notice.wire_status = wire_status;
    notice.payload = payload.size == 0U ? (dmp_bytes){0} : payload;
    notice.data_local_outcome = DMP_REL_DATA_LOCAL_COMPLETE;
    engine->storage.notice(engine->storage.notice_user, &notice);
}

static dmp_reliability_handle sender_handle(const dmp_reliability *engine,
                                            const dmp_reliability_sender_slot *sender)
{
    dmp_reliability_handle handle;
    handle.slot = (uint32_t)(sender - engine->storage.senders);
    handle.generation = sender->generation;
    handle.peer = sender->peer;
    return handle;
}

static dmp_reliability_correlation_slot *correlation_of(dmp_reliability *engine,
                                                        const dmp_reliability_sender_slot *sender)
{
    dmp_reliability_correlation_slot *correlation;
    if (sender->related_slot >= engine->storage.correlation_capacity) {
        return NULL;
    }
    correlation = &engine->storage.correlations[sender->related_slot];
    if (correlation->live == 0U || correlation->generation != sender->related_generation ||
        !dmp_peer_handle_equal(correlation->peer, sender->peer) ||
        !dmp_identity_handle_equal(correlation->context, sender->context)) {
        return NULL;
    }
    return correlation;
}

static dmp_reliability_result_slot *result_of_sender(dmp_reliability *engine,
                                                     const dmp_reliability_sender_slot *sender)
{
    dmp_reliability_result_slot *result;
    if (sender->kind != KIND_RESULT || sender->related_slot >= engine->storage.result_capacity) {
        return NULL;
    }
    result = &engine->storage.results[sender->related_slot];
    if (result->live == 0U || result->generation != sender->related_generation ||
        !dmp_peer_handle_equal(result->peer, sender->peer) || !dmp_identity_handle_equal(result->context, sender->context)) {
        return NULL;
    }
    return result;
}

static void sender_logical(dmp_reliability *engine,
                           const dmp_reliability_sender_slot *sender,
                           const dmp_reliability_result_slot *result,
                           dmp_reliability_logical *logical)
{
    memset(logical, 0, sizeof *logical);
    logical->peer = sender->peer;
    logical->context = sender->context;
    logical->service_id = sender->service_id;
    logical->own = sender->own;
    if (result != NULL) {
        logical->type = result->application_err != 0U ? DMP_TYPE_ERR : DMP_TYPE_RSP;
        logical->reply_to = result->request;
        logical->has_reply_to = true;
        logical->ack_req = true;
        logical->wire_status = result->wire_status;
        logical->payload.size = result->payload_len;
        logical->payload.data = result->payload_len == 0U ? NULL
                                                          : result_bytes(engine, sender->related_slot);
    } else if (sender->kind == KIND_REQ || sender->kind == KIND_DATA) {
        const size_t index = (size_t)(sender - engine->storage.senders);
        logical->type = sender->kind == KIND_REQ ? DMP_TYPE_REQ : (dmp_type)sender->message_type;
        logical->ack_req = true;
        logical->payload.size = sender->payload_len;
        logical->payload.data = sender->payload_len == 0U ? NULL : sender_bytes(engine, index);
        if (sender->freshness_live != 0U) {
            logical->freshness_token.data = sender->freshness_token;
            logical->freshness_token.size = sizeof sender->freshness_token;
        }
    }
}

/* Probe the largest full slice when a single frame will not fit. The same
 * immutable payload is used for both sizing calls. Neither call seals. */
dmp_status dmp_reliability_measure_fragments(const dmp_reliability *engine,
                                             dmp_reliability_logical *logical,
                                             bool allow_fragments, uint32_t *count)
{
    const dmp_buffer probe = {NULL, max_core_mtu(&engine->profile)};
    size_t written = 0U;
    dmp_status status = engine->storage.encode(engine->storage.encode_context, logical,
                                               probe, &written);
    *count = 0U;
    if (status != DMP_LIMIT_EXHAUSTED) {
        return status;
    }
    if (!allow_fragments || !plan_fragments(&engine->profile, logical->payload.size, count)) {
        return DMP_LIMIT_EXHAUSTED;
    }
    logical->fragment_index = 0U;
    logical->chunk_size = engine->profile.chunk_bytes;
    logical->total_size = (uint32_t)logical->payload.size;
    logical->payload = dmp_logical_slice(logical->payload, logical->chunk_size, 0U);
    return engine->storage.encode(engine->storage.encode_context, logical, probe, &written);
}

static void set_sender_fragments(const dmp_reliability *engine,
                                 dmp_reliability_sender_slot *sender, size_t payload,
                                 uint32_t count)
{
    sender->frag_count = count;
    sender->chunk_size = count == 0U ? 0U : engine->profile.chunk_bytes;
    sender->total_size = count == 0U ? 0U : (uint32_t)payload;
    sender->active_mask = fragment_mask(count);
}

static dmp_status arm_saved_fragments(dmp_reliability *engine, dmp_reliability_sender_slot *sender,
                                      size_t payload)
{
    dmp_reliability_logical logical;
    const dmp_reliability_result_slot *result = NULL;
    uint32_t count;
    dmp_status status;
    if (sender->kind == KIND_RESULT) {
        result = result_of_sender(engine, sender);
        if (result == NULL) {
            return DMP_INVALID_ARGUMENT;
        }
    }
    sender_logical(engine, sender, result, &logical);
    if (result != NULL && result->reserved != 0U) {
        logical.own = result->result;
    }
    status = dmp_reliability_measure_fragments(engine, &logical, true, &count);
    if (status == DMP_OK) {
        set_sender_fragments(engine, sender, payload, count);
    }
    return status;
}

static dmp_status measure_data_fragments(dmp_reliability *engine, uint32_t service,
                                         dmp_message_origin origin, dmp_bytes payload,
                                         dmp_bytes token, uint32_t *count)
{
    dmp_reliability_logical logical = {0};
    logical.type = DMP_TYPE_DATA;
    logical.peer = engine->selected_peer;
    logical.context = engine->selected_context;
    logical.service_id = service;
    logical.own.origin = origin;
    logical.own.seq = UINT32_MAX;
    logical.ack_req = true;
    logical.payload = payload;
    logical.freshness_token = token;
    return dmp_reliability_measure_fragments(engine, &logical, true, count);
}

static dmp_reliability_history_slot *history_of_sender(dmp_reliability *engine,
                                                       const dmp_reliability_sender_slot *sender)
{
    dmp_reliability_history_slot *history;
    if (sender->related_slot >= engine->storage.history_capacity) {
        return NULL;
    }
    history = &engine->storage.history[sender->related_slot];
    if (history->live == 0U || history->generation != sender->related_generation ||
        !dmp_peer_handle_equal(history->peer, sender->peer) || !dmp_identity_handle_equal(history->context, sender->context)) {
        return NULL;
    }
    return history;
}

static dmp_reliability_sender_slot *sender_of_result(dmp_reliability *engine,
                                                     const dmp_reliability_result_slot *result)
{
    dmp_reliability_sender_slot *sender;
    if (result->sender_slot >= engine->storage.sender_capacity) {
        return NULL;
    }
    sender = &engine->storage.senders[result->sender_slot];
    if (sender->live == 0U || sender->generation != result->sender_generation ||
        !dmp_peer_handle_equal(sender->peer, result->peer) || !dmp_identity_handle_equal(sender->context, result->context)) {
        return NULL;
    }
    return sender;
}

static dmp_reliability_history_slot *history_of_result(
    const dmp_reliability *engine, const dmp_reliability_result_slot *result)
{
    dmp_reliability_history_slot *history;
    if (result->history_slot >= engine->storage.history_capacity) {
        return NULL;
    }
    history = &engine->storage.history[result->history_slot];
    if (history->live == 0U || history->generation != result->history_generation ||
        !dmp_peer_handle_equal(history->peer, result->peer) || !dmp_identity_handle_equal(history->context, result->context)) {
        return NULL;
    }
    return history;
}

static bool history_retained_by_result(const dmp_reliability *engine,
                                        const dmp_reliability_history_slot *history,
                                        dmp_time_ms now)
{
    const dmp_reliability_result_slot *result = result_of_history(engine, history);
    return result != NULL &&
           (result->deadline == 0U || !dmp_deadline_reached(now, result->deadline));
}

static void settle_sender(dmp_reliability *engine, dmp_reliability_sender_slot *sender)
{
    dmp_reliability_correlation_slot *correlation;
    dmp_reliability_handle handle;
    dmp_bytes empty;
    int unknown;

    if (sender->live == 0U || sender->tx_live) {
        return;
    }
    empty.data = NULL;
    empty.size = 0U;
    if (sender->kind == KIND_DATA) {
        dmp_reliability_notice released = {0};
        const bool data = sender->message_type == DMP_TYPE_DATA;
        if (data) {
            const uint32_t all = fragment_mask(sender->frag_count == 0U ? 1U : sender->frag_count);
            released.event = DMP_REL_EVENT_DATA_RELEASED;
            released.handle = sender_handle(engine, sender);
            released.peer = sender->peer;
            released.context = sender->context;
            released.key = sender->own;
            released.service_id = sender->service_id;
            released.data_local_outcome =
                sender->confirmed_mask == all ? DMP_REL_DATA_LOCAL_COMPLETE :
                sender->possibly_sent != 0U ? DMP_REL_DATA_LOCAL_UNCERTAIN :
                                              DMP_REL_DATA_LOCAL_UNSENT;
        }
        if (sender->phase == DMP_REL_PHASE_TERMINAL && !sender->result_seen) {
            emit(engine, sender->possibly_sent != 0U ? DMP_REL_EVENT_DATA_UNKNOWN
                                                     : DMP_REL_EVENT_DATA_LOCAL_UNSENT,
                 sender_handle(engine, sender), sender->context, sender->own,
                 sender->service_id, 0U, empty);
        }
        release_sender(engine, sender);
        if (data) {
            engine->storage.notice(engine->storage.notice_user, &released);
        }
        return;
    }
    if (sender->kind != KIND_REQ) {
        release_sender(engine, sender);
        return;
    }
    if (sender->phase == DMP_REL_PHASE_TERMINAL && !sender->result_seen) {
        correlation = correlation_of(engine, sender);
        unknown = sender->possibly_sent != 0U;
        if (correlation != NULL && unknown) {
            correlation->terminal_unknown = 1U;
        }
        handle = sender_handle(engine, sender);
        emit(engine, unknown ? DMP_REL_EVENT_UNKNOWN : DMP_REL_EVENT_LOCAL_UNSENT, handle,
             sender->context, sender->own, sender->service_id, 0U, empty);
    }
    if (sender->phase == DMP_REL_PHASE_TERMINAL || sender->result_seen) {
        release_sender(engine, sender);
    }
}

static dmp_status select_route_internal(dmp_reliability *engine, dmp_peer_handle peer,
                                        dmp_identity_handle context)
{
    const dmp_identity_table *table;
    const dmp_identity_slot *slot;
    dmp_status status;
    int local_match;
    int peer_match;
    if (!ready(engine) || peer.generation == 0U || peer.slot >= engine->profile.peers ||
        context.generation == 0U) {
        return DMP_INVALID_ARGUMENT;
    }
    table = engine->storage.identity;
    if (table == NULL || table->slots == NULL || context.slot >= table->capacity) {
        return DMP_STALE_HANDLE;
    }
    slot = &table->slots[context.slot];
    if (slot->state == DMP_IDENTITY_SLOT_UNUSED || slot->generation != context.generation) {
        return DMP_STALE_HANDLE;
    }
    if (slot->local.namespace_id != engine->profile.namespace_id ||
        slot->peer.namespace_id != engine->profile.namespace_id) {
        return DMP_CONTEXT_REQUIRED;
    }
    local_match = slot->local.origin_id == engine->profile.node_id[0] ||
                  slot->local.origin_id == engine->profile.node_id[1];
    peer_match = slot->peer.origin_id != 0U && slot->peer.origin_id != slot->local.origin_id;
    if (!local_match || !peer_match) {
        return DMP_CONTEXT_REQUIRED;
    }
    /* A single-peer engine owns one root retain so its selected context stays
     * live between operations. Transfer that retain together with the route;
     * otherwise an old context would remain pinned after association rotation. */
    if (engine->context_retained != 0U &&
        (engine->storage.context.slot != context.slot ||
         engine->storage.context.generation != context.generation)) {
        status = dmp_identity_context_retain(engine->storage.identity, context);
        if (status != DMP_OK) {
            return status;
        }
        status = dmp_identity_context_release(engine->storage.identity,
                                              engine->storage.context);
        if (status != DMP_OK) {
            (void)dmp_identity_context_release(engine->storage.identity, context);
            return status;
        }
        engine->storage.context = context;
    }
    engine->selected_peer = peer;
    engine->selected_context = context;
    engine->route_selected = 1U;
    return DMP_OK;
}

static void on_tx_complete(void *owner, dmp_tx_token token, dmp_tx_outcome outcome,
                           dmp_time_ms when)
{
    dmp_reliability *engine = owner;
    dmp_reliability_adapter_slot *adapter;

    if (engine == NULL || token.slot >= engine->storage.adapter_capacity) {
        return;
    }
    adapter = &engine->storage.adapters[token.slot];
    if (adapter->live == 0U || adapter->generation != token.generation ||
        adapter->completion_ready != 0U) {
        return;
    }
    adapter->outcome = outcome;
    adapter->completed_at = when;
    adapter->completion_ready = 1U;
}

static void apply_tx(dmp_reliability *engine, dmp_reliability_sender_slot *sender,
                     dmp_tx_outcome outcome, dmp_time_ms when)
{
    dmp_reliability_result_slot *result;
    sender->tx_live = false;
    if (sender->kind == KIND_DATA && sender->message_type == DMP_TYPE_DATA &&
        outcome == DMP_TX_TRANSMITTED) {
        sender->confirmed_mask |= fragment_bit(sender->sending_index);
    }
    if (outcome == DMP_TX_TRANSMITTED || outcome == DMP_TX_POSSIBLY_TRANSMITTED) {
        sender->possibly_sent = 1U;
    }
    if (sender->phase == DMP_REL_PHASE_TERMINAL || sender->result_seen) {
        settle_sender(engine, sender);
        return;
    }
    if (sender->kind == KIND_REQ && sender->receipt_seen) {
        /* A matching receipt can arrive before this local TX completion. */
        return;
    }
    if (sender->kind == KIND_REJECT) {
        if (outcome == DMP_TX_FAILED_UNSENT) {
            sender->phase = DMP_REL_PHASE_QUEUED;
            sender->next_attempt = when;
        } else {
            release_sender(engine, sender);
        }
        return;
    }
    if (outcome == DMP_TX_FAILED_UNSENT || outcome == DMP_TX_CANCELLED_UNSENT) {
        sender->phase = DMP_REL_PHASE_QUEUED;
        sender->next_attempt = when;
        return;
    }
    if ((sender->kind == KIND_REQ || sender->kind == KIND_RESULT || sender->kind == KIND_DATA) &&
        sender->frag_count != 0U) {
        if (sender->burst_counted == 0U) {
            sender->packet_count++;
            if (sender->probe_burst != 0U) {
                sender->probe_count++;
            }
            sender->burst_counted = 1U;
        }
        if (sender->sending_index < 32U) {
            sender->active_mask &= ~fragment_bit(sender->sending_index);
        }
        if (sender->active_mask != 0U) {
            sender->phase = DMP_REL_PHASE_QUEUED;
            sender->next_attempt = when;
            return;
        }
        sender->burst_inflight = 0U;
        sender->burst_counted = 0U;
        sender->probe_burst = 0U;
        if (selective_service(&engine->profile, sender->service_id) && sender->repair_mask != 0U) {
            sender->active_mask = sender->repair_mask;
            sender->repair_mask = 0U;
            sender->phase = DMP_REL_PHASE_QUEUED;
            sender->next_attempt = when;
            return;
        }
    }
    if (sender->kind == KIND_RESULT) {
        result = result_of_sender(engine, sender);
        if (result != NULL && result->acknowledged != 0U) {
            release_sender(engine, sender);
            return;
        }
    }
    sender->phase = DMP_REL_PHASE_AWAIT_RECEIPT;
    if (dmp_deadline_after(when, engine->profile.response_timeout_ms,
                           &sender->receipt_deadline) != DMP_OK ||
        dmp_deadline_after(sender->receipt_deadline, sender->jitter_ms,
                           &sender->next_attempt) != DMP_OK) {
        sender->phase = DMP_REL_PHASE_TERMINAL;
        settle_sender(engine, sender);
    }
}

static void complete_receipt(dmp_reliability *engine,
                             const dmp_reliability_adapter_slot *adapter)
{
    dmp_reliability_receipt *receipt = NULL;
    if (adapter->receipt_kind == RECEIPT_HISTORY &&
        adapter->receipt_slot < engine->storage.history_capacity) {
        dmp_reliability_history_slot *history = &engine->storage.history[adapter->receipt_slot];
        if (history->live != 0U && history->generation == adapter->receipt_generation) {
            receipt = &history->receipt;
        }
    } else if (adapter->receipt_kind == RECEIPT_CORRELATION &&
               adapter->receipt_slot < engine->storage.correlation_capacity) {
        dmp_reliability_correlation_slot *corr =
            &engine->storage.correlations[adapter->receipt_slot];
        if (corr->live != 0U && corr->generation == adapter->receipt_generation) {
            receipt = &corr->receipt;
        }
    }
    if (receipt != NULL && engine->profile.receipt_repeat_gap_ms != 0U) {
        receipt->pending = 0U;
        if (dmp_deadline_after(adapter->completed_at, engine->profile.receipt_repeat_gap_ms,
                               &receipt->next_time) != DMP_OK) {
            receipt->next_time = UINT64_MAX;
        }
    }
}

static bool consume(dmp_reliability *engine)
{
    bool completed = false;
    size_t i;
    for (i = 0U; i < engine->storage.adapter_capacity; i++) {
        dmp_reliability_adapter_slot *adapter = &engine->storage.adapters[i];
        dmp_reliability_sender_slot *sender;
        dmp_tx_outcome outcome;
        dmp_time_ms when;
        if (adapter->live == 0U || adapter->completion_ready == 0U) {
            continue;
        }
        completed = true;
        outcome = adapter->outcome;
        when = adapter->completed_at;
        if (adapter->control != 0U) {
            complete_receipt(engine, adapter);
            release_adapter(engine, adapter);
            continue;
        }
        if (adapter->sender_slot >= engine->storage.sender_capacity) {
            release_adapter(engine, adapter);
            continue;
        }
        sender = &engine->storage.senders[adapter->sender_slot];
        if (sender->live == 0U || sender->generation != adapter->sender_generation ||
            !dmp_peer_handle_equal(sender->peer, adapter->peer) ||
            !dmp_identity_handle_equal(sender->context, adapter->context) || !sender->tx_live ||
            sender->tx_slot != adapter->token.slot ||
            sender->tx_generation != adapter->token.generation) {
            release_adapter(engine, adapter);
            continue;
        }
        release_adapter(engine, adapter);
        apply_tx(engine, sender, outcome, when);
    }
    return completed;
}

static void cancel_tx(dmp_reliability *engine, dmp_reliability_sender_slot *sender)
{
    dmp_tx_token token;
    if (!sender->tx_live || sender->cancel_requested != 0U ||
        engine->storage.adapters[sender->tx_slot].completion_ready != 0U) {
        return;
    }
    token.slot = sender->tx_slot;
    token.generation = sender->tx_generation;
    sender->cancel_requested = 1U;
    (void)engine->transport.cancel(engine->transport.context, token);
}

static dmp_status find_extension(const dmp_frame_view *frame, uint32_t id, dmp_bytes *value,
                                 int *found)
{
    size_t cursor = 0U;
    *found = 0;
    value->data = NULL;
    value->size = 0U;
    if (frame->extensions.size != 0U && frame->extensions.data == NULL) {
        return DMP_INVALID_ARGUMENT;
    }
    while (cursor < frame->extensions.size) {
        dmp_extension_view view;
        dmp_status status = dmp_extension_next(frame->extensions, &cursor, &view);
        if (status == DMP_INCOMPLETE) {
            break;
        }
        if (status != DMP_OK) {
            return status;
        }
        if ((view.tag >> 2) == id) {
            *value = view.value;
            *found = 1;
            return DMP_OK;
        }
    }
    return DMP_OK;
}

static dmp_status resolve_service(const dmp_reliability *engine, const dmp_frame_view *frame,
                                  uint32_t claimed, uint32_t *out)
{
    dmp_bytes value;
    int found = 0;
    uint32_t wire = 0U;
    dmp_status status = find_extension(frame, 4U, &value, &found);
    if (status != DMP_OK) {
        return status;
    }
    if (found) {
        if (!dmp_decode_extension_u32(value, &wire, NULL) || wire != claimed) {
            return DMP_MALFORMED;
        }
    } else if (claimed != engine->profile.default_service || claimed == 0U) {
        return DMP_MALFORMED;
    }
    if (!service_allowed(&engine->profile, claimed)) {
        return DMP_UNSUPPORTED;
    }
    *out = claimed;
    return DMP_OK;
}

static dmp_status read_wire_status(const dmp_frame_view *frame, int *present, uint32_t *status_out)
{
    dmp_bytes value;
    int found = 0;
    dmp_status status = find_extension(frame, 5U, &value, &found);
    *present = 0;
    *status_out = 0U;
    if (status != DMP_OK) {
        return status;
    }
    if (!found) {
        return DMP_OK;
    }
    if (!dmp_decode_extension_u32(value, status_out, NULL)) {
        return DMP_MALFORMED;
    }
    *present = 1;
    return DMP_OK;
}

static dmp_message_origin frame_destination(const dmp_reliability *engine,
                                            const dmp_frame_view *frame)
{
    const dmp_identity_slot *slot = bound(engine);
    dmp_message_origin destination;
    memset(&destination, 0, sizeof destination);
    if (slot == NULL) {
        return destination;
    }
    destination = slot->local;
    if ((frame->fields.options & DMP_OPT_ROUTE) != 0U && frame->fields.route.mode == 1U) {
        destination.origin_id = frame->fields.route.destination;
    }
    return destination;
}

static uint8_t rx_shape_options(const dmp_frame_view *frame)
{
    uint8_t options = DMP_OPT_ACK_REQ | DMP_OPT_FRAG | DMP_OPT_PAYLOAD_DESC;
    if (fragmented_exchange(frame)) {
        options |= DMP_OPT_ROUTE | DMP_OPT_INTEGRITY;
    }
    return (uint8_t)(frame->fields.options & options);
}

static bool shape_matches(const dmp_reliability_rx_shape *shape, const dmp_frame_view *frame)
{
    const dmp_payload_descriptor *desc = &frame->fields.descriptor;
    if (shape->type != frame->fields.type || shape->options != rx_shape_options(frame)) {
        return false;
    }
    if ((shape->options & DMP_OPT_FRAG) != 0U &&
        (shape->chunk_size != frame->fields.fragment.chunk_size ||
         shape->total_size != frame->fields.fragment.total_size)) {
        return false;
    }
    if (((shape->options & DMP_OPT_ROUTE) != 0U && shape->route_mode != frame->fields.route.mode) ||
        ((shape->options & DMP_OPT_INTEGRITY) != 0U &&
         shape->integrity != frame->fields.integrity)) {
        return false;
    }
    return (shape->options & DMP_OPT_PAYLOAD_DESC) == 0U ||
           (shape->descriptor.flags == desc->flags && shape->descriptor.codec == desc->codec &&
            shape->descriptor.schema == desc->schema &&
            shape->descriptor.schema_version == desc->schema_version);
}

static uint16_t store_rx_metadata(dmp_reliability_rx_shape *shape, uint8_t *stored,
                                  const dmp_frame_view *frame, dmp_bytes metadata)
{
    if (metadata.size != 0U) {
        memcpy(stored, metadata.data, metadata.size);
    }
    shape->type = frame->fields.type;
    shape->options = rx_shape_options(frame);
    shape->descriptor = frame->fields.descriptor;
    shape->chunk_size = frame->fields.fragment.chunk_size;
    shape->total_size = frame->fields.fragment.total_size;
    shape->route_mode = frame->fields.route.mode;
    shape->integrity = frame->fields.integrity;
    return (uint16_t)metadata.size;
}

static bool rx_metadata_matches(const dmp_reliability_rx_shape *shape, dmp_bytes stored,
                                const dmp_frame_view *frame, dmp_bytes received)
{
    return stored.size == received.size && shape_matches(shape, frame) &&
           (received.size == 0U || memcmp(stored.data, received.data, received.size) == 0);
}

static int metadata_match(const dmp_reliability *engine, const dmp_reliability_history_slot *history,
                          const dmp_frame_view *frame, uint32_t service, dmp_bytes metadata,
                          dmp_message_origin destination)
{
    dmp_bytes stored = {history_meta(engine, (size_t)(history - engine->storage.history)),
                        history->metadata_len};
    return history->service_id == service &&
           dmp_message_origin_equal(history->destination, destination) &&
           rx_metadata_matches(&history->shape, stored, frame, metadata);
}

/* The caller owns the slot and its context retain. Publish the common
 * immutable record only after all admission checks for its message pass. */
static void store_history(dmp_reliability *engine, dmp_reliability_history_slot *history,
                          const dmp_reliability_input *input, dmp_message_key source,
                          uint32_t service, dmp_time_ms deadline)
{
    history->service_id = service;
    history->metadata_len = store_rx_metadata(
        &history->shape, history_meta(engine, (size_t)(history - engine->storage.history)),
        input->frame, input->immutable_metadata);
    history->source = source;
    history->destination = frame_destination(engine, input->frame);
    history->deadline = deadline;
    history->live = 1U;
}

static void emit_history_acceptance(dmp_reliability *engine, dmp_reliability_event event,
                                    const dmp_reliability_history_slot *history,
                                    dmp_bytes plaintext)
{
    dmp_reliability_handle handle = {
        (uint32_t)(history - engine->storage.history), history->generation, history->peer,
    };
    emit(engine, event, handle, history->context, history->source, history->service_id, 0U,
         plaintext);
}

static int find_history_key(const dmp_reliability *engine, dmp_message_key key,
                            dmp_time_ms now)
{
    size_t i;
    for (i = 0U; i < engine->storage.history_capacity; i++) {
        const dmp_reliability_history_slot *history = &engine->storage.history[i];
        if (history->live != 0U && dmp_peer_handle_equal(history->peer, engine->selected_peer) &&
            dmp_identity_handle_equal(history->context, engine->selected_context) &&
            !dmp_deadline_reached(now, history->deadline) &&
            dmp_message_key_equal(history->source, key)) {
            return (int)i;
        }
    }
    return -1;
}

static int find_result_key(const dmp_reliability *engine, dmp_message_key key)
{
    size_t i;
    for (i = 0U; i < engine->storage.result_capacity; i++) {
        const dmp_reliability_result_slot *result = &engine->storage.results[i];
        if (result->live != 0U && dmp_peer_handle_equal(result->peer, engine->selected_peer) &&
            dmp_identity_handle_equal(result->context, engine->selected_context) &&
            dmp_message_key_equal(result->request, key)) {
            return (int)i;
        }
    }
    return -1;
}

static int result_cached(const dmp_reliability_result_slot *result, dmp_time_ms now)
{
    return result != NULL && result->live != 0U && result->deadline != 0U &&
           !dmp_deadline_reached(now, result->deadline);
}

static int reject_pending(const dmp_reliability *engine, uint32_t history_slot,
                          uint64_t generation)
{
    size_t i;
    for (i = 0U; i < engine->storage.sender_capacity; i++) {
        const dmp_reliability_sender_slot *sender = &engine->storage.senders[i];
        if (sender->live != 0U && sender->kind == KIND_REJECT &&
            sender->related_slot == history_slot && sender->related_generation == generation) {
            return 1;
        }
    }
    return 0;
}

static dmp_status arm_adapter(dmp_reliability *engine, int index, int control,
                              uint32_t sender_slot, uint64_t sender_generation,
                              dmp_reliability_adapter_slot **out)
{
    dmp_reliability_adapter_slot *adapter = &engine->storage.adapters[index];
    uint64_t generation;
    dmp_status status = dmp_generation_next(adapter->generation, &generation);
    if (status != DMP_OK) {
        return status;
    }
    reset_slot(adapter, sizeof *adapter, generation);
    adapter->live = 1U;
    adapter->control = control ? 1U : 0U;
    adapter->peer = engine->selected_peer;
    adapter->context = engine->selected_context;
    status = retain_context(engine, adapter->context, &adapter->context_retained);
    if (status != DMP_OK) {
        release_adapter(engine, adapter);
        return status;
    }
    adapter->token.slot = (uint32_t)index;
    adapter->token.generation = generation;
    adapter->sender_slot = sender_slot;
    adapter->sender_generation = sender_generation;
    *out = adapter;
    return DMP_OK;
}

static dmp_status encode_adapter_frame(dmp_reliability *engine,
                                       dmp_reliability_adapter_slot *adapter,
                                       const dmp_reliability_logical *logical, size_t *written)
{
    const dmp_buffer out = {frame_bytes(engine, adapter->token.slot),
                            max_core_mtu(&engine->profile)};
    dmp_status status = engine->storage.encode(engine->storage.encode_context, logical,
                                               out, written);
    if (status == DMP_OK && (*written == 0U || *written > out.capacity)) {
        status = DMP_MALFORMED;
    }
    if (status != DMP_OK) {
        release_adapter(engine, adapter);
    }
    return status;
}

static dmp_status submit_frame(dmp_reliability *engine, dmp_reliability_adapter_slot *adapter,
                               size_t written, dmp_time_ms not_after)
{
    dmp_tx_submission submission;
    dmp_status status;
    submission.token = adapter->token;
    submission.peer = adapter->peer;
    submission.frame.data = frame_bytes(engine, adapter->token.slot);
    submission.frame.size = written;
    submission.not_after = not_after;
    submission.complete = on_tx_complete;
    submission.owner = engine;
    adapter->frame_len = written;
    adapter->not_after = not_after;
    status = engine->transport.submit(engine->transport.context, &submission);
    if (status != DMP_OK) {
        release_adapter(engine, adapter);
        return status;
    }
    consume(engine);
    return DMP_OK;
}

static dmp_status transmit_ack(dmp_reliability *engine, uint32_t service,
                               dmp_message_key reply_to, dmp_reliability_receipt *receipt,
                               uint8_t kind, uint32_t record_slot, uint64_t record_generation,
                               dmp_time_ms not_after, dmp_time_ms now)
{
    const dmp_identity_slot *slot = bound(engine);
    dmp_reliability_logical logical;
    dmp_reliability_adapter_slot *adapter = NULL;
    size_t written = 0U;
    int index;
    dmp_status status;
    const bool paced = engine->profile.receipt_repeat_gap_ms != 0U;
    if (slot == NULL) {
        return DMP_STALE_HANDLE;
    }
    if (slot->state == DMP_IDENTITY_SLOT_DRAINING && slot->not_after < not_after) {
        not_after = slot->not_after;
    }
    if (dmp_deadline_reached(now, not_after)) {
        return DMP_DEADLINE_EXPIRED;
    }
    index = find_adapter(engine, 1, 0);
    if (index < 0) {
        return DMP_BUSY;
    }
    if (receipt->seq_valid == 0U) {
        status = dmp_identity_next_seq(engine->storage.identity, engine->selected_context,
                                       &receipt->seq);
        if (status != DMP_OK) {
            return status;
        }
        receipt->seq_valid = 1U;
    }
    status = arm_adapter(engine, index, 1, UINT32_MAX, 0U, &adapter);
    if (status != DMP_OK) {
        return status;
    }
    memset(&logical, 0, sizeof logical);
    logical.type = DMP_TYPE_ACK;
    logical.peer = engine->selected_peer;
    logical.context = engine->selected_context;
    logical.service_id = service;
    logical.destination = reply_to.origin;
    logical.own.origin = slot->local;
    logical.own.seq = receipt->seq;
    logical.reply_to = reply_to;
    logical.has_reply_to = true;
    logical.ack_req = false;
    status = encode_adapter_frame(engine, adapter, &logical, &written);
    if (status != DMP_OK) {
        return status;
    }
    adapter->receipt_kind = kind;
    adapter->receipt_slot = record_slot;
    adapter->receipt_generation = record_generation;
    if (paced) {
        receipt->pending = 1U;
    }
    status = submit_frame(engine, adapter, written, not_after);
    if (status == DMP_OK) {
        if (kind == RECEIPT_HISTORY || paced) {
            receipt->count++;
        }
    } else {
        receipt->pending = 0U;
    }
    return status;
}

static dmp_status schedule_ack(dmp_reliability *engine, dmp_reliability_receipt *receipt,
                               uint8_t kind, dmp_time_ms record_deadline, dmp_time_ms now)
{
    uint32_t delay = engine->profile.receipt_delay_ms;
    const bool paced = engine->profile.receipt_repeat_gap_ms != 0U;
    if (receipt->scheduled != 0U) {
        if (!dmp_deadline_reached(now, receipt->next_time)) {
            return DMP_BUSY;
        }
        receipt->scheduled = 0U;
        receipt->next_time = 0U;
    }
    if (receipt->pending != 0U) {
        consume(engine);
    }
    if (((kind == RECEIPT_HISTORY || paced) && receipt->count >= engine->profile.receipt_limit) ||
        (paced && (receipt->pending != 0U || !dmp_deadline_reached(now, receipt->next_time)))) {
        return DMP_BUSY;
    }
    if (dmp_deadline_reached(now, record_deadline)) {
        return DMP_DEADLINE_EXPIRED;
    }
    if (delay == 0U) {
        delay = 1U;
    }
    receipt->next_time = record_deadline - now < delay ? record_deadline : now + delay;
    receipt->scheduled = 1U;
    return DMP_OK;
}

/* A new offer opens a bounded window on the retained record. A zero deadline
 * uses that window. The first REQ receipt uses the deadline supplied by poll. */
static dmp_status send_ack(dmp_reliability *engine, uint8_t kind, uint32_t record_slot,
                           dmp_time_ms now, bool new_offer, dmp_time_ms req_offer_deadline)
{
    dmp_reliability_receipt *receipt;
    const dmp_message_key *reply_to;
    uint32_t service;
    uint64_t generation;
    dmp_time_ms record_deadline;
    dmp_time_ms not_after = req_offer_deadline;
    dmp_status status;

    if (kind == RECEIPT_HISTORY) {
        dmp_reliability_history_slot *history = &engine->storage.history[record_slot];
        receipt = &history->receipt;
        reply_to = &history->source;
        service = history->service_id;
        generation = history->generation;
        record_deadline = history->deadline;
    } else {
        dmp_reliability_correlation_slot *correlation = &engine->storage.correlations[record_slot];
        receipt = &correlation->receipt;
        reply_to = &correlation->result_key;
        service = correlation->service_id;
        generation = correlation->generation;
        record_deadline = correlation->tombstone_deadline;
    }
    if (new_offer) {
        status = schedule_ack(engine, receipt, kind, record_deadline, now);
        if (status != DMP_OK) {
            return status;
        }
    }
    if (req_offer_deadline == 0U) {
        not_after = receipt->next_time;
        receipt->scheduled = 0U;
        receipt->next_time = 0U;
        if (dmp_deadline_reached(now, not_after)) {
            return DMP_BUSY;
        }
    }
    status = transmit_ack(engine, service, *reply_to, receipt, kind, record_slot, generation,
                          not_after, now);
    if (req_offer_deadline == 0U && status == DMP_BUSY) {
        receipt->scheduled = 1U;
        receipt->next_time = not_after;
    }
    return status;
}

static dmp_status begin_send(dmp_reliability *engine, size_t index, int *accepted)
{
    dmp_reliability_sender_slot *sender = &engine->storage.senders[index];
    const dmp_identity_slot *slot = bound(engine);
    dmp_reliability_logical logical;
    dmp_reliability_result_slot *result = NULL;
    dmp_reliability_adapter_slot *adapter = NULL;
    size_t written = 0U;
    int adapter_index;
    int allow_control = sender->kind == KIND_REJECT;
    dmp_status status;
    *accepted = 0;
    if (slot == NULL) {
        return DMP_STALE_HANDLE;
    }
    if (sender->kind == KIND_RESULT) {
        result = result_of_sender(engine, sender);
        if (result == NULL) {
            return DMP_STALE_HANDLE;
        }
        if (result->reserved == 0U) {
            uint32_t seq = 0U;
            status = dmp_identity_next_seq(engine->storage.identity, engine->selected_context,
                                           &seq);
            if (status != DMP_OK) {
                return status;
            }
            result->result.origin = slot->local;
            result->result.seq = seq;
            result->reserved = 1U;
            sender->own = result->result;
        }
    }
    sender_logical(engine, sender, result, &logical);
    if (result != NULL) {
        logical.destination = result->destination;
    } else if (sender->kind == KIND_REQ || sender->kind == KIND_DATA) {
        logical.destination = slot->peer;
    } else {
        dmp_reliability_history_slot *history = history_of_sender(engine, sender);
        if (history == NULL) {
            release_sender(engine, sender);
            return DMP_OK;
        }
        logical.type = DMP_TYPE_ERR;
        logical.destination = history->source.origin;
        logical.reply_to = history->source;
        logical.has_reply_to = true;
        logical.ack_req = false;
        logical.wire_status = history->wire_status;
    }
    if ((sender->kind == KIND_REQ || sender->kind == KIND_RESULT || sender->kind == KIND_DATA) &&
        sender->frag_count != 0U) {
        uint32_t frag_index = 0U;
        int starting = sender->burst_inflight == 0U;

        if (sender->active_mask == 0U || !lowest_fragment(sender->active_mask, &frag_index)) {
            sender->phase = DMP_REL_PHASE_TERMINAL;
            settle_sender(engine, sender);
            return DMP_OK;
        }
        if (starting &&
            ((engine->profile.max_bursts != 0U &&
              sender->packet_count >= engine->profile.max_bursts) ||
             (sender->probe_burst != 0U && engine->profile.max_probes != 0U &&
              sender->probe_count >= engine->profile.max_probes))) {
            sender->phase = DMP_REL_PHASE_TERMINAL;
            settle_sender(engine, sender);
            return DMP_OK;
        }
        if (starting) {
            sender->burst_inflight = 1U;
        }
        sender->sending_index = frag_index;
        logical.fragment_index = frag_index;
        logical.chunk_size = sender->chunk_size;
        logical.total_size = sender->total_size;
        logical.payload = dmp_logical_slice(logical.payload, sender->chunk_size, frag_index);
        if (logical.payload.data == NULL || logical.payload.size == 0U) {
            if (starting) {
                sender->burst_inflight = 0U;
            }
            return DMP_MALFORMED;
        }
    }
    adapter_index = find_adapter(engine, 0, allow_control);
    if (adapter_index < 0) {
        return DMP_BUSY;
    }
    if (sender->kind == KIND_REJECT) {
        uint32_t seq = 0U;
        status = dmp_identity_next_seq(engine->storage.identity, engine->selected_context, &seq);
        if (status != DMP_OK) {
            return status;
        }
        sender->own.origin = slot->local;
        sender->own.seq = seq;
        logical.own = sender->own;
    }
    status = arm_adapter(engine, adapter_index, 0, (uint32_t)index, sender->generation, &adapter);
    if (status != DMP_OK) {
        return status;
    }
    status = encode_adapter_frame(engine, adapter, &logical, &written);
    if (status == DMP_BUSY) {
        /* The attempt is alive but not active yet. Keep the admitted sender. */
        if (sender->live != 0U && sender->frag_count != 0U && sender->burst_counted == 0U) {
            sender->burst_inflight = 0U;
        }
        return DMP_BUSY;
    }
    if (status != DMP_OK) {
        /* A terminal seal or encode failure is local: no frame is submitted
         * and the slot does not stay live until a later deadline.
         * possibly_sent stays clear, so the outcome is unsent. */
        if (sender->live != 0U) {
            sender->burst_inflight = 0U;
            sender->phase = DMP_REL_PHASE_TERMINAL;
            settle_sender(engine, sender);
        }
        return status;
    }
    sender->tx_slot = adapter->token.slot;
    sender->tx_generation = adapter->token.generation;
    sender->tx_live = true;
    sender->cancel_requested = 0U;
    sender->phase = DMP_REL_PHASE_TRANSMITTING;
    sender->attempts++;
    status = submit_frame(engine, adapter, written, sender->send_deadline);
    if (status != DMP_OK) {
        if (sender->live != 0U && sender->tx_slot == (uint32_t)adapter_index) {
            sender->tx_live = false;
            sender->phase = DMP_REL_PHASE_QUEUED;
            if (sender->attempts > 0U) {
                sender->attempts--;
            }
            if (sender->frag_count != 0U && sender->burst_counted == 0U) {
                sender->burst_inflight = 0U;
            }
            if (sender->message_type == DMP_TYPE_DATA && status != DMP_BUSY) {
                sender->phase = DMP_REL_PHASE_TERMINAL;
                settle_sender(engine, sender);
            }
        }
        return status;
    }
    if (sender->phase != DMP_REL_PHASE_QUEUED) {
        engine->sender_credit_pending = true;
    }
    *accepted = 1;
    return DMP_OK;
}

static dmp_reliability_sender_slot *live_request_sender(
    dmp_reliability *engine, const dmp_reliability_correlation_slot *correlation)
{
    dmp_reliability_sender_slot *sender;
    if (correlation->request.slot >= engine->storage.sender_capacity) {
        return NULL;
    }
    sender = &engine->storage.senders[correlation->request.slot];
    return sender->live != 0U && sender->generation == correlation->request.generation &&
           dmp_peer_handle_equal(sender->peer, correlation->peer) &&
           dmp_identity_handle_equal(sender->context, correlation->context) &&
           dmp_peer_handle_equal(correlation->request.peer, correlation->peer) &&
           sender->kind == KIND_REQ && !sender->result_seen ? sender : NULL;
}

/* Stop offering frames, but let the adapter settle any buffer it still owns. */
static void finish_terminal_sender(dmp_reliability *engine, dmp_reliability_sender_slot *sender)
{
    if (sender->tx_live) {
        cancel_tx(engine, sender);
        consume(engine);
    } else {
        settle_sender(engine, sender);
    }
}

static void confirm_sender(dmp_reliability *engine, dmp_reliability_sender_slot *sender)
{
    if (sender->live != 0U) {
        sender->result_seen = true;
        sender->phase = DMP_REL_PHASE_TERMINAL;
        finish_terminal_sender(engine, sender);
    }
}

/* Returns 1 when recovery has ended and the caller must leave this sender. */
static int finish_fragment_wait(dmp_reliability *engine, dmp_reliability_sender_slot *sender)
{
    int selective;

    if (sender->frag_count == 0U) {
        return 0;
    }
    selective = selective_service(&engine->profile, sender->service_id);
    if (selective && sender->repair_mask != 0U) {
        sender->active_mask = sender->repair_mask;
        sender->repair_mask = 0U;
        sender->probe_burst = 0U;
    } else if (selective) {
        if (sender->packet_count >= engine->profile.max_bursts ||
            sender->probe_count >= engine->profile.max_probes) {
            sender->phase = DMP_REL_PHASE_TERMINAL;
            settle_sender(engine, sender);
            return 1;
        }
        sender->active_mask = fragment_bit(sender->frag_count - 1U);
        sender->probe_burst = 1U;
    } else {
        if (engine->profile.max_bursts != 0U &&
            sender->packet_count >= engine->profile.max_bursts) {
            sender->phase = DMP_REL_PHASE_TERMINAL;
            settle_sender(engine, sender);
            return 1;
        }
        sender->active_mask = fragment_mask(sender->frag_count);
        sender->probe_burst = 0U;
    }
    return 0;
}

static bool receipt_retry_allowed(dmp_reliability *engine, dmp_reliability_sender_slot *sender)
{
    if (sender->kind == KIND_RESULT) {
        const dmp_reliability_result_slot *result = result_of_sender(engine, sender);
        return result != NULL && result->acknowledged == 0U;
    }
    return (sender->kind == KIND_REQ || sender->kind == KIND_DATA) && !sender->receipt_seen;
}

static bool expire(dmp_reliability *engine, dmp_time_ms now)
{
    bool recheck_history = false;
    size_t i;
    for (i = 0U; i < engine->storage.result_capacity; i++) {
        dmp_reliability_result_slot *result = &engine->storage.results[i];
        dmp_reliability_sender_slot *sender;
        if (result->live == 0U || result->deadline == 0U ||
            !dmp_deadline_reached(now, result->deadline)) {
            continue;
        }
        sender = sender_of_result(engine, result);
        if (sender != NULL && sender->tx_live) {
            continue;
        }
        if (sender != NULL) {
            release_sender(engine, sender);
        }
        release_result(engine, result);
    }
    for (i = 0U; i < engine->storage.history_capacity; i++) {
        dmp_reliability_history_slot *history = &engine->storage.history[i];
        if (history->live != 0U && dmp_deadline_reached(now, history->deadline) &&
            !history_retained_by_result(engine, history, now)) {
            release_history(engine, history);
        }
    }
    for (i = 0U; i < engine->storage.correlation_capacity; i++) {
        dmp_reliability_correlation_slot *correlation = &engine->storage.correlations[i];
        if (correlation->live != 0U &&
            dmp_deadline_reached(now, correlation->tombstone_deadline)) {
            release_correlation(engine, correlation);
        }
    }
    for (i = 0U; i < engine->storage.sender_capacity; i++) {
        dmp_reliability_sender_slot *sender = &engine->storage.senders[i];
        if (sender->live == 0U) {
            continue;
        }
        if (sender->kind == KIND_DATA && sender->message_type == DMP_TYPE_DATA && sender->tx_live &&
            dmp_deadline_reached(now, sender->send_deadline)) {
            cancel_tx(engine, sender);
        }
        if ((sender->kind == KIND_REQ || sender->kind == KIND_DATA) && !sender->result_seen &&
            dmp_deadline_reached(now, sender->result_deadline)) {
            sender->phase = DMP_REL_PHASE_TERMINAL;
            if (sender->tx_live) {
                cancel_tx(engine, sender);
            } else {
                settle_sender(engine, sender);
            }
            continue;
        }
        if ((sender->kind == KIND_REQ || sender->kind == KIND_DATA) && !sender->tx_live &&
            sender->possibly_sent == 0U &&
            sender->attempts == 0U && sender->phase == DMP_REL_PHASE_QUEUED &&
            (dmp_deadline_reached(now, sender->queue_deadline) ||
             dmp_deadline_reached(now, sender->send_deadline))) {
            sender->phase = DMP_REL_PHASE_TERMINAL;
            settle_sender(engine, sender);
            continue;
        }
        if (!sender->tx_live && sender->phase == DMP_REL_PHASE_AWAIT_RECEIPT &&
            !sender->result_seen && dmp_deadline_reached(now, sender->next_attempt) &&
            !dmp_deadline_reached(now, sender->send_deadline) &&
            !dmp_deadline_reached(now, sender->result_deadline) &&
            receipt_retry_allowed(engine, sender)) {
            if (finish_fragment_wait(engine, sender)) {
                continue;
            }
            sender->phase = DMP_REL_PHASE_QUEUED;
        }
        if (sender->kind == KIND_RESULT && dmp_deadline_reached(now, sender->send_deadline)) {
            if (sender->tx_live) {
                sender->phase = DMP_REL_PHASE_TERMINAL;
                cancel_tx(engine, sender);
            } else {
                dmp_reliability_result_slot *result = result_of_sender(engine, sender);
                if (result != NULL && result->deadline == 0U) {
                    release_result(engine, result);
                    recheck_history = true;
                }
                release_sender(engine, sender);
            }
            continue;
        }
        if (sender->kind == KIND_REJECT) {
            dmp_reliability_history_slot *history = history_of_sender(engine, sender);
            if (history == NULL || dmp_deadline_reached(now, history->deadline)) {
                if (sender->tx_live) {
                    sender->phase = DMP_REL_PHASE_TERMINAL;
                    cancel_tx(engine, sender);
                } else {
                    release_sender(engine, sender);
                }
            }
        }
    }
    return consume(engine) || recheck_history;
}

static int send_due_receipts(dmp_reliability *engine, dmp_time_ms now, dmp_status *acc,
                             int filter_peer, uint32_t peer_slot,
                             uint64_t peer_generation, int one)
{
    size_t i;
    for (i = 0U; i < engine->storage.history_capacity; i++) {
        dmp_reliability_history_slot *history = &engine->storage.history[i];
        dmp_reliability_result_slot *result;
        dmp_reliability_sender_slot *sender = NULL;
        dmp_time_ms req_offer_deadline = 0U;
        const bool scheduled = history->receipt.scheduled != 0U;
        dmp_status status;
        if (history->live == 0U || history->decision != 0U ||
            dmp_deadline_reached(now, history->deadline) ||
            history->receipt.count >= engine->profile.receipt_limit ||
            (filter_peer && (history->peer.slot != peer_slot ||
                             (peer_generation != 0U &&
                              history->peer.generation != peer_generation)))) {
            continue;
        }
        result = result_of_history(engine, history);
        if (result != NULL) {
            sender = sender_of_result(engine, result);
        }
        if (!scheduled) {
            /* Leave the original REQ grace period and result substitution
             * unchanged. DATA and repeated receipts have their own windows. */
            if (sender == NULL || sender->receipt_seen || history->receipt.count != 0U ||
                (result->deadline == 0U && !dmp_deadline_reached(now, sender->next_attempt)) ||
                (result->deadline != 0U && dmp_deadline_reached(now, result->deadline))) {
                continue;
            }
            status = dmp_deadline_after(now, 1U, &req_offer_deadline);
            if (status != DMP_OK) {
                if (*acc == DMP_OK) {
                    *acc = status;
                }
                continue;
            }
        }
        engine->selected_peer = history->peer;
        engine->selected_context = history->context;
        engine->route_selected = 1U;
        status = send_ack(engine, RECEIPT_HISTORY, (uint32_t)i, now, false, req_offer_deadline);
        if (status == DMP_OK) {
            if (sender != NULL) {
                sender->receipt_seen = true;
            }
            if (one) {
                return 1;
            }
        } else if (status != DMP_BUSY && status != DMP_DEADLINE_EXPIRED && *acc == DMP_OK) {
            *acc = status;
        }
    }
    for (i = 0U; i < engine->storage.correlation_capacity; i++) {
        dmp_reliability_correlation_slot *correlation = &engine->storage.correlations[i];
        dmp_status status;
        if (correlation->live == 0U || correlation->receipt.scheduled == 0U ||
            dmp_deadline_reached(now, correlation->tombstone_deadline) ||
            (filter_peer && (correlation->peer.slot != peer_slot ||
                             (peer_generation != 0U &&
                              correlation->peer.generation != peer_generation)))) {
            continue;
        }
        engine->selected_peer = correlation->peer;
        engine->selected_context = correlation->context;
        engine->route_selected = 1U;
        status = send_ack(engine, RECEIPT_CORRELATION, (uint32_t)i, now, false, 0U);
        if (status == DMP_OK && one) {
            return 1;
        }
        if (status != DMP_OK && status != DMP_BUSY && status != DMP_DEADLINE_EXPIRED &&
            *acc == DMP_OK) {
            *acc = status;
        }
    }
    return 0;
}

static int send_ready(dmp_reliability *engine, dmp_time_ms now, dmp_status *acc,
                      int filter_peer, uint32_t peer_slot,
                      uint64_t peer_generation, int one)
{
    size_t i;
    for (i = 0U; i < engine->storage.sender_capacity; i++) {
        dmp_reliability_sender_slot *sender = &engine->storage.senders[i];
        int accepted;
        dmp_status status;
        if (sender->live == 0U || sender->tx_live || sender->phase != DMP_REL_PHASE_QUEUED ||
            (filter_peer && (sender->peer.slot != peer_slot ||
                             (peer_generation != 0U &&
                              sender->peer.generation != peer_generation)))) {
            continue;
        }
        if (sender->kind == KIND_RESULT && sender->receipt_seen == 0U &&
            dmp_deadline_reached(now, sender->next_attempt)) {
            dmp_reliability_result_slot *result = result_of_sender(engine, sender);
            dmp_reliability_history_slot *history = result == NULL ? NULL :
                                                    history_of_result(engine, result);
            if (result != NULL && result->reserved == 0U && history != NULL &&
                !dmp_deadline_reached(now, history->deadline) &&
                history->receipt.count < engine->profile.receipt_limit) {
                continue;
            }
        }
        if (!dmp_deadline_reached(now, sender->next_attempt) ||
            dmp_deadline_reached(now, sender->send_deadline)) {
            continue;
        }
        if (sender->kind != KIND_REJECT && gate_held(engine, sender->peer, sender->service_id, i)) {
            continue;
        }
        engine->selected_peer = sender->peer;
        engine->selected_context = sender->context;
        engine->route_selected = 1U;
        status = begin_send(engine, i, &accepted);
        if (accepted && one) {
            return 1;
        }
        if (status == DMP_DEADLINE_EXPIRED || status == DMP_BUSY) {
            continue;
        }
        if (status != DMP_OK && *acc == DMP_OK) {
            *acc = status;
        }
    }
    return 0;
}

/* Try peers in round-robin order and accept at most one transmission for the
 * shared multi-peer engine during this poll opportunity. Peer slots, rather
 * than sender slots, are the scheduling unit so one peer cannot gain extra
 * opportunities by occupying several sender records. */
static int send_multi_peer(dmp_reliability *engine, dmp_time_ms now, dmp_status *acc)
{
    uint32_t offset;
    for (offset = 0U; offset < engine->profile.peers; offset++) {
        uint32_t peer_slot = (engine->poll_peer_cursor + offset) % engine->profile.peers;
        int accepted;
        accepted = send_due_receipts(engine, now, acc, 1, peer_slot, 0U, 1);
        if (!accepted) {
            accepted = send_ready(engine, now, acc, 1, peer_slot, 0U, 1);
        }
        if (accepted) {
            engine->poll_peer_cursor = (peer_slot + 1U) % engine->profile.peers;
            return 1;
        }
    }
    return 0;
}

static int any_live(const dmp_reliability *engine)
{
    size_t i;
    for (i = 0U; i < engine->storage.sender_capacity; i++) {
        if (engine->storage.senders[i].live != 0U || engine->storage.senders[i].tx_live) {
            return 1;
        }
    }
    for (i = 0U; i < engine->storage.result_capacity; i++) {
        if (engine->storage.results[i].live != 0U) {
            return 1;
        }
    }
    for (i = 0U; i < engine->storage.history_capacity; i++) {
        if (engine->storage.history[i].live != 0U) {
            return 1;
        }
    }
    for (i = 0U; i < engine->storage.correlation_capacity; i++) {
        if (engine->storage.correlations[i].live != 0U) {
            return 1;
        }
    }
    for (i = 0U; i < engine->storage.adapter_capacity; i++) {
        if (engine->storage.adapters[i].live != 0U) {
            return 1;
        }
    }
    return 0;
}

static dmp_status rearm_result(dmp_reliability *engine, int result_index, dmp_time_ms now)
{
    dmp_reliability_result_slot *result = &engine->storage.results[result_index];
    dmp_reliability_sender_slot *existing = sender_of_result(engine, result);
    dmp_reliability_sender_slot *sender;
    uint64_t generation;
    int index;
    dmp_status status;
    if (!result_cached(result, now) || result->acknowledged != 0U) {
        return DMP_OK;
    }
    if (existing != NULL) {
        /* Freshness grants are short control results; an exact duplicate
         * grant request immediately retries its retained response. Ordinary
         * application results keep their existing receipt/recovery cadence. */
        if (result->service_id == 0U && !existing->tx_live &&
            existing->phase != DMP_REL_PHASE_TERMINAL &&
            !dmp_deadline_reached(now, existing->send_deadline)) {
            existing->phase = DMP_REL_PHASE_QUEUED;
            existing->next_attempt = now;
        }
        return DMP_OK;
    }
    index = find_unused_sender(engine);
    if (index < 0) {
        return DMP_OK;
    }
    sender = &engine->storage.senders[index];
    status = dmp_generation_next(sender->generation, &generation);
    if (status != DMP_OK) {
        return status;
    }
    reset_slot(sender, sizeof *sender, generation);
    sender->peer = result->peer;
    sender->context = result->context;
    status = retain_context(engine, sender->context, &sender->context_retained);
    if (status != DMP_OK) {
        return status;
    }
    sender->live = 1U;
    sender->phase = DMP_REL_PHASE_QUEUED;
    sender->kind = KIND_RESULT;
    sender->service_id = result->service_id;
    sender->own = result->result;
    sender->reply_to = result->request;
    sender->send_deadline = result->deadline;
    sender->queue_deadline = result->deadline;
    sender->retain_deadline = result->deadline;
    sender->result_deadline = result->deadline;
    sender->next_attempt = now;
    sender->payload_len = result->payload_len;
    sender->related_slot = (uint32_t)result_index;
    sender->related_generation = result->generation;
    status = arm_saved_fragments(engine, sender, result->payload_len);
    if (status != DMP_OK) {
        /* The encoder refused the size probe. No frame, and this new sender
         * does not stay queued. */
        release_sender(engine, sender);
        return status;
    }
    result->sender_slot = (uint32_t)index;
    result->sender_generation = generation;
    return DMP_OK;
}

static dmp_status queue_rejection_sender(dmp_reliability *engine, int history_index,
                                         dmp_time_ms now)
{
    dmp_reliability_history_slot *history = &engine->storage.history[history_index];
    dmp_reliability_sender_slot *sender;
    uint64_t generation;
    int index;
    dmp_status status;
    if (reject_pending(engine, (uint32_t)history_index, history->generation)) {
        return DMP_OK;
    }
    index = find_unused_sender(engine);
    if (index < 0) {
        return DMP_QUOTA_EXHAUSTED;
    }
    sender = &engine->storage.senders[index];
    status = dmp_generation_next(sender->generation, &generation);
    if (status != DMP_OK) {
        return status;
    }
    reset_slot(sender, sizeof *sender, generation);
    sender->peer = history->peer;
    sender->context = history->context;
    status = retain_context(engine, sender->context, &sender->context_retained);
    if (status != DMP_OK) {
        return status;
    }
    sender->live = 1U;
    sender->phase = DMP_REL_PHASE_QUEUED;
    sender->kind = KIND_REJECT;
    sender->service_id = history->service_id;
    sender->reply_to = history->source;
    sender->queue_deadline = history->deadline;
    sender->send_deadline = history->deadline;
    sender->retain_deadline = history->deadline;
    sender->next_attempt = now;
    sender->related_slot = (uint32_t)history_index;
    sender->related_generation = history->generation;
    return DMP_OK;
}

static dmp_status resend_receipt(dmp_reliability *engine, dmp_reliability_history_slot *history,
                                 dmp_time_ms now)
{
    dmp_reliability_result_slot *result = result_of_history(engine, history);
    dmp_reliability_sender_slot *sender = result == NULL ? NULL : sender_of_result(engine, result);
    dmp_status status;
    status = send_ack(engine, RECEIPT_HISTORY, (uint32_t)(history - engine->storage.history),
                      now, true, 0U);
    if (status == DMP_OK) {
        if (sender != NULL) {
            sender->receipt_seen = true;
        }
        return DMP_OK;
    }
    return status == DMP_BUSY ? DMP_OK : status;
}

static bool correlation_meta_same(const dmp_reliability *engine,
                                  const dmp_reliability_correlation_slot *correlation,
                                  const dmp_frame_view *frame, dmp_bytes metadata)
{
    dmp_bytes stored = {
        correlation_meta(engine, (size_t)(correlation - engine->storage.correlations)),
        correlation->result_metadata_len,
    };
    return rx_metadata_matches(&correlation->result_shape, stored, frame, metadata);
}

static void store_result_meta(dmp_reliability *engine,
                              dmp_reliability_correlation_slot *correlation,
                              const dmp_frame_view *frame, dmp_bytes metadata)
{
    correlation->result_metadata_len = store_rx_metadata(
        &correlation->result_shape,
        correlation_meta(engine, (size_t)(correlation - engine->storage.correlations)), frame, metadata);
}

static dmp_status retained_own_key(const dmp_reliability *engine,
                                   const dmp_reliability_input *input, dmp_message_key source,
                                   uint32_t service, bool *retained_rejection, int *matched_history,
                                   dmp_time_ms now)
{
    const dmp_frame_view *frame = input->frame;
    const int history_index = find_history_key(engine, source, now);
    int result_index;
    size_t i;

    if (matched_history != NULL) {
        *matched_history = history_index;
    }
    if (history_index >= 0) {
        const dmp_reliability_history_slot *history = &engine->storage.history[history_index];
        if (!metadata_match(engine, history, frame, service, input->immutable_metadata,
                            frame_destination(engine, frame))) {
            return DMP_MALFORMED;
        }
        if (retained_rejection != NULL) {
            *retained_rejection = history->decision == DMP_REL_HISTORY_REJECTED;
        }
        return DMP_DUPLICATE;
    }
    result_index = find_result_key(engine, source);
    if (result_index >= 0) {
        const dmp_reliability_result_slot *result = &engine->storage.results[result_index];
        if (result->deadline == 0U || !dmp_deadline_reached(now, result->deadline)) {
            /* A live result keeps the incoming REQ metadata in its original
             * slot, even when that slot's own receipt window has ended. */
            const dmp_reliability_history_slot *history = history_of_result(engine, result);
            return history != NULL &&
                   metadata_match(engine, history, frame, service, input->immutable_metadata,
                                  frame_destination(engine, frame))
                       ? DMP_DUPLICATE : DMP_MALFORMED;
        }
    }
    for (i = 0U; i < engine->storage.correlation_capacity; i++) {
        const dmp_reliability_correlation_slot *corr = &engine->storage.correlations[i];
        dmp_message_key reply;
        if (corr->live == 0U || corr->result_delivered == 0U ||
            !dmp_peer_handle_equal(corr->peer, engine->selected_peer) ||
            !dmp_identity_handle_equal(corr->context, engine->selected_context) ||
            dmp_deadline_reached(now, corr->tombstone_deadline) ||
            !dmp_message_key_equal(corr->result_key, source)) {
            continue;
        }
        if (corr->service_id != service ||
            !correlation_meta_same(engine, corr, frame, input->immutable_metadata) ||
            dmp_identity_reply_to(frame, engine->storage.identity, engine->selected_context,
                                  now, &reply) != DMP_OK ||
            !dmp_message_key_equal(corr->request_key, reply)) {
            return DMP_MALFORMED;
        }
        return DMP_DUPLICATE;
    }
    return DMP_OK;
}

static dmp_reliability_sender_slot *find_sender_by_reply(dmp_reliability *engine,
                                                         dmp_message_key reply, uint32_t service,
                                                         bool include_results)
{
    for (size_t i = 0U; i < engine->storage.sender_capacity; i++) {
        dmp_reliability_sender_slot *sender = &engine->storage.senders[i];
        if (sender->live != 0U &&
            (sender->kind == KIND_REQ || sender->kind == KIND_DATA ||
             (include_results && sender->kind == KIND_RESULT)) &&
            dmp_peer_handle_equal(sender->peer, engine->selected_peer) &&
            dmp_identity_handle_equal(sender->context, engine->selected_context) &&
            sender->service_id == service && dmp_message_key_equal(sender->own, reply)) {
            return sender;
        }
    }
    return NULL;
}

static dmp_status handle_ack(dmp_reliability *engine, dmp_message_key reply, uint32_t service)
{
    const dmp_bytes empty = {0};
    dmp_reliability_sender_slot *sender = find_sender_by_reply(engine, reply, service, false);
    if (sender != NULL) {
        if (sender->kind == KIND_DATA) {
            if (!sender->result_seen) {
                sender->result_seen = true;
                sender->phase = DMP_REL_PHASE_TERMINAL;
                emit(engine, DMP_REL_EVENT_DATA_DELIVERED, sender_handle(engine, sender),
                     sender->context, sender->own, service, 0U, empty);
            }
            finish_terminal_sender(engine, sender);
            return DMP_OK;
        }
        if (!sender->result_seen) {
            sender->possibly_sent = 1U;
            if (!sender->receipt_seen && sender->phase != DMP_REL_PHASE_TERMINAL) {
                sender->receipt_seen = true;
                sender->phase = DMP_REL_PHASE_AWAIT_RESULT;
                emit(engine, DMP_REL_EVENT_RECEIPT, sender_handle(engine, sender),
                     sender->context, sender->own, service, 0U, empty);
            }
        }
        return DMP_OK;
    }
    for (size_t i = 0U; i < engine->storage.result_capacity; i++) {
        dmp_reliability_result_slot *result = &engine->storage.results[i];
        if (result->live == 0U || result->service_id != service || !dmp_message_key_equal(result->result, reply)) {
            continue;
        }
        result->acknowledged = 1U;
        sender = sender_of_result(engine, result);
        if (sender != NULL) {
            confirm_sender(engine, sender);
        }
        return DMP_OK;
    }
    return DMP_OK;
}

static dmp_status handle_reply(dmp_reliability *engine, const dmp_frame_view *frame,
                               dmp_message_key reply, dmp_message_key source, uint32_t service,
                               dmp_bytes plaintext, dmp_bytes metadata, int status_present,
                               uint32_t wire_status, dmp_time_ms now,
                               dmp_reliability_result_validation *validation)
{
    dmp_reliability_correlation_slot *correlation = NULL;
    dmp_reliability_sender_slot *sender = NULL;
    const bool ack_req = (frame->fields.options & DMP_OPT_ACK_REQ) != 0U;
    bool already_delivered;
    size_t i;
    dmp_status status;
    if (frame->fields.type == DMP_TYPE_ERR) {
        if (!status_present || wire_status == 0U || (wire_status >= 8U && wire_status <= 63U) ||
            (wire_status <= 7U && ack_req) || (wire_status >= 64U && !ack_req)) {
            return DMP_MALFORMED;
        }
    } else if (frame->fields.type == DMP_TYPE_RSP) {
        if (!ack_req) {
            return DMP_UNSUPPORTED;
        }
        if (status_present && wire_status >= 1U && wire_status <= 63U) {
            return DMP_MALFORMED;
        }
    } else {
        return DMP_UNSUPPORTED;
    }
    for (i = 0U; i < engine->storage.correlation_capacity; i++) {
        dmp_reliability_correlation_slot *candidate = &engine->storage.correlations[i];
        if (candidate->live != 0U && dmp_peer_handle_equal(candidate->peer, engine->selected_peer) &&
            dmp_identity_handle_equal(candidate->context, engine->selected_context) &&
            candidate->service_id == service &&
            dmp_message_key_equal(candidate->request_key, reply) &&
            !dmp_deadline_reached(now, candidate->tombstone_deadline)) {
            correlation = candidate;
            break;
        }
    }
    if (correlation == NULL) {
        return DMP_OK;
    }
    if (frame->fields.type == DMP_TYPE_ERR && wire_status <= 7U) {
        if (correlation->result_delivered != 0U) {
            return DMP_MALFORMED;
        }
        if (correlation->terminal_unknown != 0U) {
            return DMP_OK;
        }
        sender = live_request_sender(engine, correlation);
        if (sender == NULL) {
            return DMP_OK;
        }
        if (sender->phase == DMP_REL_PHASE_TERMINAL) {
            sender->possibly_sent = 1U;
            return DMP_OK;
        }
        if (validation != NULL) {
            validation->rejected = true;
        }
        emit(engine, DMP_REL_EVENT_REJECTED, correlation->request, correlation->context,
             correlation->request_key, service, wire_status, (dmp_bytes){0});
        confirm_sender(engine, sender);
        return DMP_OK;
    }
    already_delivered = correlation->result_delivered != 0U;
    if (validation != NULL && validation->retained_fragment && !already_delivered) {
        return DMP_DUPLICATE;
    }
    if (already_delivered) {
        if (!dmp_message_key_equal(correlation->result_key, source) ||
            !correlation_meta_same(engine, correlation, frame, metadata)) {
            return DMP_MALFORMED;
        }
    } else {
        if (correlation->terminal_unknown == 0U) {
            sender = live_request_sender(engine, correlation);
            if (sender == NULL) {
                return DMP_OK;
            }
        }
        if (service != 0U && validation != NULL && validation->validate != NULL &&
            !validation->validate(validation->user, validation->logical_frame, service, plaintext)) {
            return DMP_OK;
        }
        if (sender != NULL && sender->phase == DMP_REL_PHASE_TERMINAL) {
            /* The local outcome is pending TX settlement. Keep the late
             * result receipt, and use the reply as evidence of sending. */
            sender->possibly_sent = 1U;
            sender = NULL;
        }
        correlation->result_key = source;
        store_result_meta(engine, correlation, frame, metadata);
        correlation->result_delivered = 1U;
    }
    if (validation != NULL && !already_delivered) {
        validation->accepted = true;
    }
    if (sender != NULL) {
        const dmp_reliability_event event = frame->fields.type == DMP_TYPE_ERR
                                               ? DMP_REL_EVENT_APPLICATION_ERROR
                                               : DMP_REL_EVENT_RESULT;
        emit(engine, event, correlation->request, correlation->context, source, service,
             wire_status, plaintext);
        sender->receipt_seen = true;
        confirm_sender(engine, sender);
    } else if ((!already_delivered || correlation->reserved == 0U) &&
               !dmp_deadline_reached(now, correlation->correlation_deadline)) {
        correlation->reserved = 1U;
        emit(engine, DMP_REL_EVENT_LATE_RESULT, correlation->request, correlation->context,
             source, service, wire_status, (dmp_bytes){0});
    }
    if (already_delivered && dmp_deadline_reached(now, correlation->tombstone_deadline)) {
        return DMP_OK;
    }
    status = send_ack(engine, RECEIPT_CORRELATION, (uint32_t)i, now, true, 0U);
    return status == DMP_BUSY ? DMP_OK : status;
}

static dmp_status accept_request(dmp_reliability *engine, const dmp_reliability_input *input,
                                 dmp_message_key source, uint32_t service, dmp_time_ms now)
{
    dmp_reliability_history_slot *history;
    dmp_reliability_result_slot *result;
    dmp_reliability_sender_slot *sender;
    dmp_time_ms dedup;
    dmp_time_ms receipt_due;
    dmp_time_ms result_due;
    uint64_t history_gen;
    uint64_t result_gen;
    uint64_t sender_gen;
    int history_index;
    int result_index;
    int sender_index;
    dmp_status status;
    if (operations_used(engine, engine->selected_peer, service) >= engine->profile.operations_per_service) {
        return DMP_BUSY;
    }
    if (input->immutable_metadata.size > DMP_RELIABILITY_METADATA_BYTES ||
        input->plaintext.size > engine->profile.message_bytes) {
        return DMP_LIMIT_EXHAUSTED;
    }
    history_index = find_unused_history(engine);
    result_index = find_unused_result(engine);
    sender_index = find_unused_sender(engine);
    if (history_index < 0 || result_index < 0 || sender_index < 0) {
        return DMP_QUOTA_EXHAUSTED;
    }
    history = &engine->storage.history[history_index];
    result = &engine->storage.results[result_index];
    sender = &engine->storage.senders[sender_index];
    status = dmp_deadline_after(now, engine->profile.dedup_ms, &dedup);
    if (status != DMP_OK) {
        return status;
    }
    status = dmp_deadline_after(now, engine->profile.receipt_delay_ms, &receipt_due);
    if (status != DMP_OK) {
        return status;
    }
    status = dmp_deadline_after(now, engine->profile.result_deadline_ms, &result_due);
    if (status != DMP_OK) {
        return status;
    }
    status = dmp_generation_next(history->generation, &history_gen);
    if (status != DMP_OK) {
        return status;
    }
    status = dmp_generation_next(result->generation, &result_gen);
    if (status != DMP_OK) {
        return status;
    }
    status = dmp_generation_next(sender->generation, &sender_gen);
    if (status != DMP_OK) {
        return status;
    }
    memset(history, 0, sizeof *history);
    memset(result, 0, sizeof *result);
    memset(sender, 0, sizeof *sender);
    history->generation = history_gen;
    result->generation = result_gen;
    sender->generation = sender_gen;
    history->peer = engine->selected_peer;
    history->context = engine->selected_context;
    result->peer = engine->selected_peer;
    result->context = engine->selected_context;
    sender->peer = engine->selected_peer;
    sender->context = engine->selected_context;
    status = retain_context(engine, history->context, &history->context_retained);
    if (status != DMP_OK) {
        return status;
    }
    status = retain_context(engine, result->context, &result->context_retained);
    if (status != DMP_OK) {
        release_history(engine, history);
        return status;
    }
    status = retain_context(engine, sender->context, &sender->context_retained);
    if (status != DMP_OK) {
        release_result(engine, result);
        release_history(engine, history);
        return status;
    }
    history->result_slot = (uint32_t)result_index;
    history->result_generation = result_gen;
    store_history(engine, history, input, source, service, dedup);
    result->live = 1U;
    result->request = source;
    result->destination = source.origin;
    result->service_id = service;
    result->sender_slot = (uint32_t)sender_index;
    result->sender_generation = sender_gen;
    result->history_slot = (uint32_t)history_index;
    result->history_generation = history_gen;
    sender->live = 1U;
    sender->phase = DMP_REL_PHASE_AWAIT_RESULT;
    sender->kind = KIND_RESULT;
    sender->service_id = service;
    sender->reply_to = source;
    sender->queue_deadline = result_due;
    sender->send_deadline = result_due;
    sender->result_deadline = result_due;
    sender->retain_deadline = dedup;
    sender->next_attempt = receipt_due;
    sender->related_slot = (uint32_t)result_index;
    sender->related_generation = result_gen;
    emit_history_acceptance(engine, DMP_REL_EVENT_REQUEST_ACCEPTED, history, input->plaintext);
    return DMP_OK;
}

static bool result_receipt_only(dmp_reliability *engine, dmp_reliability_result_slot *result)
{
    /* R4.5 leaves a selective result to its own sender. A released
     * retry-all fragment sender must also keep its spent burst budget. */
    return result->acknowledged != 0U ||
           (result->fragmented != 0U &&
            (selective_service(&engine->profile, result->service_id) ||
             sender_of_result(engine, result) == NULL));
}

static dmp_status handle_request(dmp_reliability *engine, const dmp_reliability_input *input,
                                 dmp_message_key source, uint32_t service, dmp_time_ms now,
                                 dmp_reliability_result_validation *validation)
{
    int history_index = find_history_key(engine, source, now);
    int result_index = find_result_key(engine, source);
    dmp_status status;
    if (history_index >= 0) {
        dmp_reliability_history_slot *history = &engine->storage.history[history_index];
        dmp_reliability_result_slot *result = NULL;
        if (!metadata_match(engine, history, input->frame, service, input->immutable_metadata,
                            frame_destination(engine, input->frame))) {
            return DMP_MALFORMED;
        }
        if (history->decision != 0U) {
            status = queue_rejection_sender(engine, history_index, now);
            return status == DMP_QUOTA_EXHAUSTED ? DMP_OK : status;
        }
        if (result_index >= 0) {
            result = &engine->storage.results[result_index];
        }
        if (result_cached(result, now)) {
            if (result_receipt_only(engine, result)) {
                return resend_receipt(engine, history, now);
            }
            return rearm_result(engine, result_index, now);
        }
        return resend_receipt(engine, history, now);
    }
    if (result_index >= 0) {
        dmp_reliability_result_slot *result = &engine->storage.results[result_index];
        if (result->service_id != service) {
            return DMP_MALFORMED;
        }
        if (result_cached(result, now) && !result_receipt_only(engine, result)) {
            return rearm_result(engine, result_index, now);
        }
        /* History retention ended, or the accept record is gone, but this request
         * identity is still reserved. Never dispatch it again. */
        return DMP_OK;
    }
    if (validation != NULL && validation->retained_fragment) {
        return DMP_DUPLICATE;
    }
    status = accept_request(engine, input, source, service, now);
    if (validation != NULL && status == DMP_OK) {
        validation->accepted = true;
    }
    return status;
}

static dmp_status accept_data(dmp_reliability *engine, const dmp_reliability_input *input,
                              dmp_message_key source, uint32_t service, int history_index,
                              dmp_time_ms deadline, uint64_t generation, dmp_time_ms now)
{
    dmp_reliability_history_slot *history = &engine->storage.history[history_index];
    uint8_t retained = 0U;
    dmp_status status = retain_context(engine, engine->selected_context, &retained);

    if (status != DMP_OK) {
        return status;
    }
    if (history->live != 0U) {
        release_history(engine, history);
    }
    reset_slot(history, sizeof *history, generation);
    history->peer = engine->selected_peer;
    history->context = engine->selected_context;
    history->context_retained = retained;
    history->result_slot = UINT32_MAX;
    store_history(engine, history, input, source, service, deadline);
    emit_history_acceptance(engine, DMP_REL_EVENT_DATA_ACCEPTED, history, input->plaintext);
    (void)resend_receipt(engine, history, now);
    /* Acceptance is final even if the bounded receipt attempt expires. */
    return DMP_OK;
}

static dmp_status validate_storage(const dmp_reliability_storage *storage,
                                   const dmp_admitted_profile *profile)
{
    dmp_status status;
    uint32_t reserve;
    if (storage == NULL || profile == NULL || storage->identity == NULL ||
        storage->transport == NULL || storage->encode == NULL || storage->notice == NULL ||
        storage->transport->submit == NULL || storage->transport->cancel == NULL) {
        return DMP_INVALID_ARGUMENT;
    }
    if (profile->peers == 0U || profile->encoded_mtu == 0U || max_core_mtu(profile) == 0U ||
        profile->default_service == 0U || !service_allowed(profile, profile->default_service)) {
        return DMP_INVALID_ARGUMENT;
    }
    if (storage->sender_capacity < profile->sender_slots ||
        storage->result_capacity < profile->result_slots ||
        storage->history_capacity < profile->history_slots ||
        storage->correlation_capacity < profile->correlation_slots ||
        storage->adapter_capacity < profile->adapter_slots) {
        return DMP_INVALID_ARGUMENT;
    }
    status = check_minimum_capacity(profile->sender_slots, profile->message_bytes,
                                    storage->sender_payload_capacity);
    if (status != DMP_OK) {
        return status;
    }
    status = check_minimum_capacity(profile->result_slots, profile->message_bytes,
                                    storage->result_payload_capacity);
    if (status != DMP_OK) {
        return status;
    }
    status = check_minimum_capacity(profile->history_slots,
                                    (uint32_t)DMP_RELIABILITY_METADATA_BYTES,
                                    storage->history_metadata_capacity);
    if (status != DMP_OK) {
        return status;
    }
    status = check_minimum_capacity(profile->correlation_slots,
                                    (uint32_t)DMP_RELIABILITY_METADATA_BYTES,
                                    storage->correlation_metadata_capacity);
    if (status != DMP_OK) {
        return status;
    }
    status = check_minimum_capacity(profile->adapter_slots, profile->encoded_mtu,
                                    storage->frame_capacity);
    if (status != DMP_OK) {
        return status;
    }
    status = require_array(storage->sender_capacity, storage->senders);
    if (status != DMP_OK) {
        return status;
    }
    status = require_array(storage->sender_payload_capacity, storage->sender_payload);
    if (status != DMP_OK) {
        return status;
    }
    status = require_array(storage->result_capacity, storage->results);
    if (status != DMP_OK) {
        return status;
    }
    status = require_array(storage->result_payload_capacity, storage->result_payload);
    if (status != DMP_OK) {
        return status;
    }
    status = require_array(storage->history_capacity, storage->history);
    if (status != DMP_OK) {
        return status;
    }
    status = require_array(storage->correlation_capacity, storage->correlations);
    if (status != DMP_OK) {
        return status;
    }
    status = require_array(storage->history_metadata_capacity, storage->history_metadata);
    if (status != DMP_OK) {
        return status;
    }
    status = require_array(storage->correlation_metadata_capacity, storage->correlation_metadata);
    if (status != DMP_OK) {
        return status;
    }
    status = require_array(storage->adapter_capacity, storage->adapters);
    if (status != DMP_OK) {
        return status;
    }
    status = require_array(storage->frame_capacity, storage->frames);
    if (status != DMP_OK) {
        return status;
    }
    if ((profile->tx_borrow ? 1 : 0) !=
            (storage->transport->caps.ownership == DMP_TX_BORROW ? 1 : 0) ||
        profile->synchronous_completion != storage->transport->caps.synchronous_completion ||
        storage->transport->caps.max_frame_bytes < max_core_mtu(profile)) {
        return DMP_INVALID_ARGUMENT;
    }
    reserve = control_reserve(profile);
    if (reserve == 0U || profile->adapter_slots <= reserve) {
        return DMP_UNSUPPORTED;
    }
    return DMP_OK;
}

dmp_status dmp_reliability_init(dmp_reliability *engine, const dmp_reliability_storage *storage)
{
    const dmp_admitted_profile *profile;
    dmp_status status;
    if (engine == NULL) {
        return DMP_INVALID_ARGUMENT;
    }
    if (engine->initialized) {
        return DMP_INVALID_ARGUMENT;
    }
    if (storage == NULL || storage->profile == NULL) {
        return DMP_INVALID_ARGUMENT;
    }
    profile = storage->profile;
    status = validate_storage(storage, profile);
    if (status != DMP_OK) {
        return status;
    }
    if (profile->peers == 1U) {
        status = dmp_identity_context_retain(storage->identity, storage->context);
        if (status != DMP_OK) {
            return status;
        }
    }
    memset(engine, 0, sizeof *engine);
    engine->storage = *storage;
    engine->profile = *profile;
    engine->transport = *storage->transport;
    engine->storage.profile = &engine->profile;
    engine->storage.transport = &engine->transport;
    engine->selected_peer.slot = 0U;
    engine->selected_peer.generation = 1U;
    engine->selected_context = storage->context;
    engine->route_selected = engine->profile.peers == 1U ? 1U : 0U;
    /* Extra caller-provided storage is accepted but must not raise admitted quotas. */
    engine->storage.sender_capacity = engine->profile.sender_slots;
    engine->storage.result_capacity = engine->profile.result_slots;
    engine->storage.history_capacity = engine->profile.history_slots;
    engine->storage.correlation_capacity = engine->profile.correlation_slots;
    engine->storage.adapter_capacity = engine->profile.adapter_slots;
    engine->generation = 1U;
    engine->context_retained = engine->profile.peers == 1U ? 1U : 0U;
    if (engine->storage.sender_capacity != 0U) {
        memset(engine->storage.senders, 0,
               engine->storage.sender_capacity * sizeof *engine->storage.senders);
    }
    if (engine->storage.result_capacity != 0U) {
        memset(engine->storage.results, 0,
               engine->storage.result_capacity * sizeof *engine->storage.results);
    }
    if (engine->storage.history_capacity != 0U) {
        memset(engine->storage.history, 0,
               engine->storage.history_capacity * sizeof *engine->storage.history);
    }
    if (engine->storage.correlation_capacity != 0U) {
        memset(engine->storage.correlations, 0,
               engine->storage.correlation_capacity * sizeof *engine->storage.correlations);
    }
    if (engine->storage.adapter_capacity != 0U) {
        memset(engine->storage.adapters, 0,
               engine->storage.adapter_capacity * sizeof *engine->storage.adapters);
    }
    engine->initialized = 1U;
    return DMP_OK;
}

dmp_status dmp_reliability_select_route(dmp_reliability *engine, dmp_peer_handle peer,
                                        dmp_identity_handle context)
{
    return select_route_internal(engine, peer, context);
}

dmp_status dmp_reliability_close(dmp_reliability *engine, dmp_time_ms now)
{
    dmp_status status;
    (void)now;
    if (!ready(engine)) {
        return DMP_INVALID_ARGUMENT;
    }
    if (any_live(engine)) {
        return DMP_BUSY;
    }
    if (engine->context_retained != 0U) {
        status = dmp_identity_context_release(engine->storage.identity, engine->storage.context);
        if (status != DMP_OK) {
            return status;
        }
    }
    engine->context_retained = 0U;
    engine->initialized = 0U;
    return DMP_OK;
}

static dmp_status submit_outbound(dmp_reliability *engine, uint32_t service_id,
                                  dmp_bytes payload, dmp_bytes token, dmp_time_ms now,
                                  uint32_t jitter_ms, uint8_t kind, uint8_t message_type,
                                  const uint32_t *measured_fragments, dmp_reliability_handle *out)
{
    const dmp_identity_slot *slot;
    dmp_reliability_sender_slot *sender;
    dmp_reliability_correlation_slot *correlation = NULL;
    dmp_time_ms queue_deadline;
    dmp_time_ms send_deadline;
    dmp_time_ms result_deadline;
    dmp_time_ms correlation_deadline;
    dmp_time_ms tombstone_deadline;
    uint64_t sender_gen;
    uint64_t correlation_gen = 0U;
    uint32_t seq = 0U;
    uint32_t data_fragment_count = 0U;
    uint8_t data_retained = 0U;
    int sender_index;
    int correlation_index = -1;
    dmp_status status;
    if (!ready(engine) || engine->route_selected == 0U || out == NULL || !dmp_bytes_valid(payload) || !dmp_bytes_valid(token) ||
        (kind != KIND_REQ && kind != KIND_DATA) ||
        (message_type != DMP_TYPE_REQ && message_type != DMP_TYPE_DATA &&
         message_type != DMP_TYPE_EVENT) ||
        ((kind == KIND_REQ) != (message_type == DMP_TYPE_REQ))) {
        return DMP_INVALID_ARGUMENT;
    }
    if (!service_allowed(&engine->profile, service_id) || jitter_ms > engine->profile.jitter_ms ||
        payload.size > engine->profile.message_bytes ||
        (token.size != 0U && token.size != 16U) ||
        (service_requires_freshness(&engine->profile, service_id) && token.size != 16U) ||
        (token.size != 0U && !service_requires_freshness(&engine->profile, service_id)) ||
        (service_id == 0U && token.size != 0U)) {
        return DMP_INVALID_ARGUMENT;
    }
    slot = bound(engine);
    if (slot == NULL) {
        return DMP_STALE_HANDLE;
    }
    if (operations_used(engine, engine->selected_peer, service_id) >= engine->profile.operations_per_service ||
        queued_application(engine) >= engine->profile.application_queue_slots) {
        return DMP_BUSY;
    }
    sender_index = find_unused_sender(engine);
    if (kind == KIND_REQ) {
        correlation_index = find_unused_correlation(engine);
    }
    if (sender_index < 0 || (kind == KIND_REQ && correlation_index < 0)) {
        return DMP_QUOTA_EXHAUSTED;
    }
    status = dmp_deadline_after(now, engine->profile.queue_ms, &queue_deadline);
    if (status != DMP_OK) {
        return status;
    }
    status = dmp_deadline_after(now, engine->profile.send_horizon_ms, &send_deadline);
    if (status != DMP_OK) {
        return status;
    }
    status = dmp_deadline_after(now, engine->profile.result_deadline_ms, &result_deadline);
    if (status != DMP_OK) {
        return status;
    }
    if (kind == KIND_REQ) {
        status = dmp_deadline_after(now, engine->profile.correlation_ms, &correlation_deadline);
        if (status != DMP_OK) {
            return status;
        }
        status = dmp_deadline_after(now, engine->profile.tombstone_ms, &tombstone_deadline);
        if (status != DMP_OK) {
            return status;
        }
    } else {
        correlation_deadline = 0U;
        tombstone_deadline = result_deadline;
    }
    sender = &engine->storage.senders[sender_index];
    status = dmp_generation_next(sender->generation, &sender_gen);
    if (status != DMP_OK) {
        return status;
    }
    if (kind == KIND_REQ) {
        correlation = &engine->storage.correlations[correlation_index];
        status = dmp_generation_next(correlation->generation, &correlation_gen);
        if (status != DMP_OK) {
            return status;
        }
    }
    if (message_type == DMP_TYPE_DATA) {
        if (measured_fragments != NULL) {
            data_fragment_count = *measured_fragments;
        } else {
            status = measure_data_fragments(engine, service_id, slot->local, payload, token,
                                            &data_fragment_count);
            if (status != DMP_OK) {
                return status;
            }
        }
        status = retain_context(engine, engine->selected_context, &data_retained);
        if (status != DMP_OK) {
            return status;
        }
    }
    status = dmp_identity_next_seq(engine->storage.identity, engine->selected_context, &seq);
    if (status != DMP_OK) {
        if (data_retained != 0U) {
            (void)dmp_identity_context_release(engine->storage.identity, engine->selected_context);
        }
        return status;
    }
    memset(sender, 0, sizeof *sender);
    if (correlation != NULL) {
        memset(correlation, 0, sizeof *correlation);
        correlation->generation = correlation_gen;
        correlation->peer = engine->selected_peer;
        correlation->context = engine->selected_context;
    }
    sender->generation = sender_gen;
    sender->peer = engine->selected_peer;
    sender->context = engine->selected_context;
    if (payload.size != 0U) {
        memcpy(sender_bytes(engine, (size_t)sender_index), payload.data, payload.size);
    }
    if (token.size != 0U) {
        memcpy(sender->freshness_token, token.data, sizeof sender->freshness_token);
        sender->freshness_live = 1U;
    }
    sender->live = 1U;
    sender->phase = DMP_REL_PHASE_QUEUED;
    sender->kind = kind;
    sender->message_type = message_type;
    sender->service_id = service_id;
    sender->own.origin = slot->local;
    sender->own.seq = seq;
    sender->queue_deadline = queue_deadline;
    sender->send_deadline = send_deadline;
    sender->result_deadline = result_deadline;
    sender->retain_deadline = tombstone_deadline;
    sender->next_attempt = now;
    sender->jitter_ms = jitter_ms;
    sender->payload_len = (uint32_t)payload.size;
    sender->context_retained = data_retained;
    if (message_type == DMP_TYPE_DATA) {
        set_sender_fragments(engine, sender, payload.size, data_fragment_count);
    } else {
        status = arm_saved_fragments(engine, sender, payload.size);
        if (status != DMP_OK) {
            if (kind == KIND_REQ) {
                /* Admission failed before the request handle was published. */
                reset_slot(sender, sizeof *sender, sender_gen);
            } else {
                sender->phase = DMP_REL_PHASE_TERMINAL;
                settle_sender(engine, sender);
            }
            return status;
        }
    }
    if (correlation != NULL) {
        sender->related_slot = (uint32_t)correlation_index;
        sender->related_generation = correlation_gen;
        correlation->live = 1U;
        correlation->request.slot = (uint32_t)sender_index;
        correlation->request.generation = sender_gen;
        correlation->request.peer = engine->selected_peer;
        correlation->request_key = sender->own;
        correlation->service_id = service_id;
        correlation->correlation_deadline = correlation_deadline;
        correlation->tombstone_deadline = tombstone_deadline;
    }
    if (data_retained == 0U) {
        status = retain_context(engine, sender->context, &sender->context_retained);
        if (status != DMP_OK) {
            release_sender(engine, sender);
            if (correlation != NULL) {
                release_correlation(engine, correlation);
            }
            return status;
        }
    }
    if (correlation != NULL) {
        status = retain_context(engine, correlation->context, &correlation->context_retained);
        if (status != DMP_OK) {
            release_sender(engine, sender);
            release_correlation(engine, correlation);
            return status;
        }
    }
    out->slot = (uint32_t)sender_index;
    out->generation = sender_gen;
    out->peer = engine->selected_peer;
    return DMP_OK;
}

dmp_status dmp_reliability_submit_req(dmp_reliability *engine, uint32_t service_id,
                                      dmp_bytes payload, dmp_time_ms now, uint32_t jitter_ms,
                                      dmp_reliability_handle *out)
{
    dmp_bytes empty = {NULL, 0U};
    return submit_outbound(engine, service_id, payload, empty, now, jitter_ms, KIND_REQ,
                           DMP_TYPE_REQ, NULL, out);
}

dmp_status dmp_reliability_submit_req_fresh(dmp_reliability *engine, uint32_t service_id,
                                            dmp_bytes payload, dmp_bytes token,
                                            dmp_time_ms now, uint32_t jitter_ms,
                                            dmp_reliability_handle *out)
{
    return submit_outbound(engine, service_id, payload, token, now, jitter_ms, KIND_REQ,
                           DMP_TYPE_REQ, NULL, out);
}

dmp_status dmp_reliability_submit_data(dmp_reliability *engine, uint32_t service_id,
                                       dmp_bytes payload, dmp_time_ms now,
                                       dmp_reliability_handle *out)
{
    dmp_bytes empty = {NULL, 0U};
    return submit_outbound(engine, service_id, payload, empty, now, 0U, KIND_DATA,
                           DMP_TYPE_DATA, NULL, out);
}

dmp_status dmp_reliability_submit_data_fresh(dmp_reliability *engine, uint32_t service_id,
                                             dmp_bytes payload, dmp_bytes token,
                                             dmp_time_ms now,
                                             dmp_reliability_handle *out)
{
    return submit_outbound(engine, service_id, payload, token, now, 0U, KIND_DATA,
                           DMP_TYPE_DATA, NULL, out);
}

dmp_status dmp_reliability_submit_measured_data(dmp_reliability *engine, uint32_t service_id,
                                               dmp_bytes payload, dmp_bytes token,
                                               uint32_t fragment_count, dmp_time_ms now,
                                               dmp_reliability_handle *out)
{
    return submit_outbound(engine, service_id, payload, token, now, 0U, KIND_DATA,
                           DMP_TYPE_DATA, &fragment_count, out);
}

dmp_status dmp_reliability_submit_event(dmp_reliability *engine, uint32_t service_id,
                                        dmp_bytes payload, dmp_time_ms now,
                                        dmp_reliability_handle *out)
{
    dmp_bytes empty = {NULL, 0U};
    return submit_outbound(engine, service_id, payload, empty, now, 0U, KIND_DATA,
                           DMP_TYPE_EVENT, NULL, out);
}

dmp_status dmp_reliability_submit_event_fresh(dmp_reliability *engine, uint32_t service_id,
                                              dmp_bytes payload, dmp_bytes token,
                                              dmp_time_ms now,
                                              dmp_reliability_handle *out)
{
    return submit_outbound(engine, service_id, payload, token, now, 0U, KIND_DATA,
                           DMP_TYPE_EVENT, NULL, out);
}

dmp_status dmp_reliability_cancel(dmp_reliability *engine, dmp_reliability_handle handle,
                                  dmp_time_ms now)
{
    dmp_reliability_sender_slot *sender;
    (void)now;
    if (!ready(engine)) {
        return DMP_INVALID_ARGUMENT;
    }
    if (handle.slot >= engine->storage.sender_capacity) {
        return DMP_STALE_HANDLE;
    }
    sender = &engine->storage.senders[handle.slot];
    if (sender->live == 0U || sender->generation != handle.generation ||
        !dmp_peer_handle_equal(sender->peer, handle.peer) ||
        (sender->kind != KIND_REQ && sender->kind != KIND_DATA)) {
        return DMP_STALE_HANDLE;
    }
    engine->selected_peer = sender->peer;
    engine->selected_context = sender->context;
    engine->route_selected = 1U;
    if (sender->phase == DMP_REL_PHASE_TERMINAL) {
        return DMP_OK;
    }
    sender->phase = DMP_REL_PHASE_TERMINAL;
    if (sender->tx_live) {
        cancel_tx(engine, sender);
        consume(engine);
    } else {
        settle_sender(engine, sender);
    }
    return DMP_OK;
}

dmp_status dmp_reliability_poll(dmp_reliability *engine, dmp_time_ms now)
{
    dmp_status status = DMP_OK;
    size_t guard;
    size_t pass;
    if (!ready(engine)) {
        return DMP_INVALID_ARGUMENT;
    }
    guard = engine->storage.sender_capacity + engine->storage.adapter_capacity + 2U;
    for (pass = 0U; pass < guard; pass++) {
        consume(engine);
        expire(engine, now);
        if (engine->profile.peers > 1U) {
            if (pass == 0U) {
                (void)send_multi_peer(engine, now, &status);
            }
        } else {
            /* Application senders can advance several slices on inline COPY
             * completion. A BUSY receipt gets one offer per poll. */
            if (pass == 0U) {
                (void)send_due_receipts(engine, now, &status, 0, 0U, 0U, 0);
            }
            (void)send_ready(engine, now, &status, 0, 0U, 0U, 0);
        }
    }
    return status;
}

dmp_status dmp_reliability_maintain(dmp_reliability *engine, dmp_time_ms now)
{
    size_t guard;
    size_t pass;
    if (!ready(engine)) {
        return DMP_INVALID_ARGUMENT;
    }
    guard = engine->storage.sender_capacity + engine->storage.adapter_capacity + 2U;
    for (pass = 0U; pass < guard; pass++) {
        consume(engine);
        /* Expiry can settle a borrowed result inline or drop an unfinished
         * result. Either can unblock work already checked by this pass. */
        if (!expire(engine, now)) {
            break;
        }
    }
    return DMP_OK;
}

dmp_status dmp_reliability_poll_peer(dmp_reliability *engine, dmp_time_ms now,
                                     dmp_peer_handle peer, bool *accepted)
{
    dmp_status status = DMP_OK;
    if (!ready(engine) || accepted == NULL || peer.generation == 0U ||
        peer.slot >= engine->profile.peers) {
        return DMP_INVALID_ARGUMENT;
    }
    *accepted = false;
    *accepted = send_due_receipts(engine, now, &status, 1, peer.slot,
                                  peer.generation, 1) != 0;
    if (!*accepted) {
        *accepted = send_ready(engine, now, &status, 1, peer.slot,
                               peer.generation, 1) != 0;
    }
    return status;
}

static dmp_status resolve_rx_own(const dmp_reliability *engine,
                                const dmp_reliability_input *input,
                                dmp_time_ms now, dmp_message_key *source,
                                uint32_t *service)
{
    const dmp_frame_view *frame = input->frame;
    dmp_status status;

    status = dmp_identity_source_key(frame, engine->storage.identity,
                                     engine->selected_context, now, source);
    return status == DMP_OK ? resolve_service(engine, frame, input->service_id, service)
                            : status;
}

dmp_status dmp_reliability_own_is_retained(const dmp_reliability *engine,
                                           const dmp_reliability_input *input,
                                           bool *retained_rejection, dmp_time_ms now)
{
    dmp_message_key source;
    uint32_t service = 0U;
    dmp_status status;

    if (!ready(engine) || engine->route_selected == 0U || input == NULL ||
        input->frame == NULL || !dmp_bytes_valid(input->immutable_metadata)) {
        return DMP_INVALID_ARGUMENT;
    }
    if (retained_rejection != NULL) {
        *retained_rejection = false;
    }
    if (input->immutable_metadata.size > DMP_RELIABILITY_METADATA_BYTES) {
        return DMP_LIMIT_EXHAUSTED;
    }
    if ((input->frame->fields.options & DMP_OPT_SEQ) == 0U) {
        return DMP_OK;
    }
    status = resolve_rx_own(engine, input, now, &source, &service);
    if (status != DMP_OK) {
        return status;
    }
    return retained_own_key(engine, input, source, service, retained_rejection, NULL, now);
}

dmp_status dmp_reliability_req_is_retained(dmp_reliability *engine,
                                           const dmp_reliability_input *input,
                                           bool *retained_rejection, dmp_time_ms now)
{
    if (input == NULL || input->frame == NULL || retained_rejection == NULL ||
        !dmp_bytes_valid(input->plaintext)) {
        return DMP_INVALID_ARGUMENT;
    }
    if (input->frame->fields.type != DMP_TYPE_REQ) {
        return DMP_UNSUPPORTED;
    }
    return dmp_reliability_own_is_retained(engine, input, retained_rejection, now);
}

typedef struct {
    dmp_message_key source;
    uint32_t service;
    int history_index;
    dmp_time_ms deadline;
    uint64_t generation;
} data_admission;

static dmp_status preflight_data_receive(const dmp_reliability *engine,
                                         const dmp_reliability_input *input,
                                         dmp_time_ms now, data_admission *admission)
{
    const dmp_frame_view *frame;
    const dmp_identity_slot *context;
    dmp_status status;
    size_t i;

    if (!ready(engine) || engine->route_selected == 0U || input == NULL ||
        input->frame == NULL || !dmp_bytes_valid(input->plaintext) ||
        !dmp_bytes_valid(input->immutable_metadata)) {
        return DMP_INVALID_ARGUMENT;
    }
    frame = input->frame;
    if ((frame->fields.type != DMP_TYPE_DATA && frame->fields.type != DMP_TYPE_EVENT) ||
        (frame->fields.options & DMP_OPT_ACK_REQ) == 0U) {
        return DMP_UNSUPPORTED;
    }
    if (input->immutable_metadata.size > DMP_RELIABILITY_METADATA_BYTES) {
        return DMP_LIMIT_EXHAUSTED;
    }
    status = resolve_rx_own(engine, input, now, &admission->source, &admission->service);
    if (status != DMP_OK) {
        return status;
    }
    status = retained_own_key(engine, input, admission->source, admission->service, NULL,
                              &admission->history_index, now);
    if (status != DMP_OK) {
        return status;
    }
    if (input->plaintext.size > engine->profile.message_bytes) {
        return DMP_LIMIT_EXHAUSTED;
    }
    if ((frame->fields.options & DMP_OPT_FRAG) != 0U &&
        input->plaintext.size != frame->fields.fragment.total_size) {
        return DMP_INCOMPLETE;
    }
    if ((frame->fields.options & DMP_OPT_FRAG) == 0U &&
        input->plaintext.size != frame->payload.size) {
        return DMP_MALFORMED;
    }
    context = bound(engine);
    if (context == NULL || context->retained == UINT32_MAX) {
        return context == NULL ? DMP_STALE_HANDLE : DMP_LIMIT_EXHAUSTED;
    }
    status = dmp_deadline_after(now, engine->profile.dedup_ms, &admission->deadline);
    if (status != DMP_OK) {
        return status;
    }
    for (i = 0U; i < engine->storage.history_capacity; i++) {
        const dmp_reliability_history_slot *history = &engine->storage.history[i];
        if (history->live != 0U && (!dmp_deadline_reached(now, history->deadline) ||
                                   history_retained_by_result(engine, history, now))) {
            continue;
        }
        if (dmp_generation_next(history->generation, &admission->generation) == DMP_OK) {
            admission->history_index = (int)i;
            return DMP_OK;
        }
    }
    return DMP_QUOTA_EXHAUSTED;
}

dmp_status dmp_reliability_data_can_accept(const dmp_reliability *engine,
                                           const dmp_reliability_input *input,
                                           dmp_time_ms now)
{
    data_admission admission = {0};
    if (input != NULL && input->frame != NULL && input->frame->fields.type != DMP_TYPE_DATA) {
        return DMP_UNSUPPORTED;
    }
    return preflight_data_receive(engine, input, now, &admission);
}

dmp_status dmp_reliability_repeat_data_receipt(dmp_reliability *engine,
                                               const dmp_reliability_input *input,
                                               dmp_time_ms now)
{
    dmp_message_key source;
    uint32_t service = 0U;
    dmp_status status;
    int history_index;
    if (!ready(engine) || engine->route_selected == 0U || input == NULL ||
        input->frame == NULL || !dmp_bytes_valid(input->immutable_metadata)) {
        return DMP_INVALID_ARGUMENT;
    }
    if (input->frame->fields.type != DMP_TYPE_DATA ||
        (input->frame->fields.options & DMP_OPT_ACK_REQ) == 0U) {
        return DMP_UNSUPPORTED;
    }
    if (input->immutable_metadata.size > DMP_RELIABILITY_METADATA_BYTES) {
        return DMP_LIMIT_EXHAUSTED;
    }
    status = resolve_rx_own(engine, input, now, &source, &service);
    if (status != DMP_OK) {
        return status;
    }
    status = retained_own_key(engine, input, source, service, NULL, &history_index, now);
    if (status != DMP_DUPLICATE || history_index < 0) {
        return status;
    }
    status = resend_receipt(engine, &engine->storage.history[history_index], now);
    return status == DMP_OK ? DMP_DUPLICATE : status;
}

dmp_status dmp_reliability_on_rx_validate_result(dmp_reliability *engine,
                                                 const dmp_reliability_input *input,
                                                 dmp_time_ms now,
                                                 dmp_reliability_result_validation *validation)
{
    const dmp_frame_view *frame;
    dmp_message_key source = {0};
    uint32_t service = 0U;
    int ack_req;
    int unacknowledged_request;
    bool retained_rejection = false;
    const bool retained_fragment = validation != NULL && validation->retained_fragment;
    dmp_status status;
    if (!ready(engine) || engine->route_selected == 0U || input == NULL ||
        input->frame == NULL || !dmp_bytes_valid(input->plaintext) ||
        !dmp_bytes_valid(input->immutable_metadata)) {
        return DMP_INVALID_ARGUMENT;
    }
    if (input->immutable_metadata.size > DMP_RELIABILITY_METADATA_BYTES) {
        return DMP_LIMIT_EXHAUSTED;
    }
    frame = input->frame;
    ack_req = (frame->fields.options & DMP_OPT_ACK_REQ) != 0U;
    if (validation != NULL) {
        validation->accepted = false;
        validation->rejected = false;
    }
    if (retained_fragment && !fragmented_exchange(frame)) {
        return DMP_INVALID_ARGUMENT;
    }
    if (frame->fields.type == DMP_TYPE_DATA || frame->fields.type == DMP_TYPE_EVENT) {
        data_admission admission = {0};
        status = preflight_data_receive(engine, input, now, &admission);
        if (status == DMP_DUPLICATE && admission.history_index >= 0) {
            return resend_receipt(engine, &engine->storage.history[admission.history_index], now);
        }
        if (status != DMP_OK) {
            return status;
        }
        return accept_data(engine, input, admission.source, admission.service,
                           admission.history_index, admission.deadline, admission.generation, now);
    }
    if ((frame->fields.options & DMP_OPT_SEQ) != 0U) {
        status = resolve_rx_own(engine, input, now, &source, &service);
        if (status != DMP_OK) {
            return status;
        }
        status = retained_own_key(engine, input, source, service, &retained_rejection, NULL, now);
        if (status != DMP_OK && status != DMP_DUPLICATE) {
            return status;
        }
        if (retained_fragment && status != DMP_DUPLICATE) {
            return DMP_INCOMPLETE;
        }
    }
    if (frame->fields.type == DMP_TYPE_FRAG_STATUS) {
        dmp_message_key reply;
        dmp_reliability_sender_slot *sender;
        uint32_t mask;
        uint32_t all;
        uint32_t service_id = 0U;
        if (input->plaintext.size != 4U || input->plaintext.data == NULL) {
            return DMP_OK;
        }
        status = resolve_service(engine, frame, input->service_id, &service_id);
        if (status != DMP_OK || !selective_service(&engine->profile, service_id)) {
            return status == DMP_OK ? DMP_OK : status;
        }
        status = dmp_identity_reply_to(frame, engine->storage.identity, engine->selected_context, now,
                                       &reply);
        if (status != DMP_OK) {
            return DMP_OK;
        }
        sender = find_sender_by_reply(engine, reply, service_id, true);
        if (sender == NULL || sender->frag_count < 2U || sender->phase == DMP_REL_PHASE_TERMINAL ||
            sender->result_seen || (sender->kind == KIND_REQ && sender->receipt_seen)) {
            return DMP_OK;
        }
        mask = dmp_load_le32(input->plaintext.data);
        all = fragment_mask(sender->frag_count);
        if (mask == 0U || mask == all || (mask & ~all) != 0U) {
            return DMP_OK;
        }
        if (sender->feedback_valid != 0U && frame->fields.seq <= sender->feedback_seq) {
            return DMP_OK;
        }
        sender->feedback_seq = frame->fields.seq;
        sender->feedback_valid = 1U;
        if (sender->burst_inflight != 0U) {
            sender->repair_mask = mask;
            return DMP_OK;
        }
        sender->repair_mask = 0U;
        sender->active_mask = mask;
        sender->probe_burst = 0U;
        sender->phase = DMP_REL_PHASE_QUEUED;
        sender->next_attempt = now;
        return DMP_OK;
    }
    if (frame->fields.type != DMP_TYPE_REQ && frame->fields.type != DMP_TYPE_RSP &&
        frame->fields.type != DMP_TYPE_ERR && frame->fields.type != DMP_TYPE_ACK) {
        return DMP_UNSUPPORTED;
    }
    if ((frame->fields.options & DMP_OPT_FRAG) != 0U &&
        input->plaintext.size != frame->fields.fragment.total_size &&
        !retained_rejection && !retained_fragment) {
        return DMP_INCOMPLETE;
    }
    unacknowledged_request = frame->fields.type == DMP_TYPE_REQ && !ack_req;
    if ((frame->fields.options & DMP_OPT_SEQ) == 0U) {
        status = resolve_rx_own(engine, input, now, &source, &service);
        if (status != DMP_OK) {
            return status;
        }
    }
    expire(engine, now);
    if (unacknowledged_request) {
        if (retained_rejection) {
            return handle_request(engine, input, source, service, now, validation);
        }
        return DMP_UNSUPPORTED;
    }
    if (input->plaintext.size > engine->profile.message_bytes) {
        if (frame->fields.type == DMP_TYPE_REQ &&
            (find_history_key(engine, source, now) >= 0 || find_result_key(engine, source) >= 0)) {
            return handle_request(engine, input, source, service, now, validation);
        }
        return DMP_LIMIT_EXHAUSTED;
    }
    if (frame->fields.type == DMP_TYPE_REQ) {
        return handle_request(engine, input, source, service, now, validation);
    }
    if (frame->fields.type == DMP_TYPE_ACK && (ack_req || frame->payload.size != 0U)) {
        return DMP_MALFORMED;
    }
    {
        dmp_message_key reply;
        int status_present = 0;
        uint32_t wire_status = 0U;
        status = read_wire_status(frame, &status_present, &wire_status);
        if (status != DMP_OK) {
            return status;
        }
        if (frame->fields.type == DMP_TYPE_ACK && status_present) {
            return DMP_MALFORMED;
        }
        status = dmp_identity_reply_to(frame, engine->storage.identity, engine->selected_context,
                                       now, &reply);
        if (status != DMP_OK) {
            return status;
        }
        if (frame->fields.type == DMP_TYPE_ACK) {
            return handle_ack(engine, reply, service);
        }
        return handle_reply(engine, frame, reply, source, service, input->plaintext,
                            input->immutable_metadata, status_present, wire_status, now, validation);
    }
}

dmp_status dmp_reliability_on_rx(dmp_reliability *engine, const dmp_reliability_input *input,
                                 dmp_time_ms now)
{
    return dmp_reliability_on_rx_validate_result(engine, input, now, NULL);
}

dmp_status dmp_reliability_reject_req(dmp_reliability *engine, const dmp_reliability_input *input,
                                      uint32_t protocol_status, dmp_time_ms now)
{
    const dmp_frame_view *frame;
    dmp_message_key source;
    uint32_t service = 0U;
    dmp_time_ms deadline;
    int history_index;
    dmp_status status;
    if (!ready(engine) || engine->route_selected == 0U || input == NULL || input->frame == NULL ||
        !dmp_bytes_valid(input->immutable_metadata)) {
        return DMP_INVALID_ARGUMENT;
    }
    if (protocol_status < 1U || protocol_status > 7U) {
        return DMP_INVALID_ARGUMENT;
    }
    frame = input->frame;
    if (frame->fields.type != DMP_TYPE_REQ) {
        return DMP_UNSUPPORTED;
    }
    if (input->immutable_metadata.size > DMP_RELIABILITY_METADATA_BYTES) {
        return DMP_LIMIT_EXHAUSTED;
    }
    status = resolve_rx_own(engine, input, now, &source, &service);
    if (status != DMP_OK) {
        return status;
    }
    status = retained_own_key(engine, input, source, service, NULL, NULL, now);
    if (status != DMP_OK) {
        return status;
    }
    expire(engine, now);
    status = dmp_deadline_after(now, engine->profile.rejection_ms, &deadline);
    if (status != DMP_OK) {
        return status;
    }
    history_index = find_unused_history(engine);
    if (history_index < 0 || find_unused_sender(engine) < 0) {
        return DMP_QUOTA_EXHAUSTED;
    }
    {
        dmp_reliability_history_slot *history = &engine->storage.history[history_index];
        uint64_t generation;
        status = dmp_generation_next(history->generation, &generation);
        if (status != DMP_OK) {
            return status;
        }
        reset_slot(history, sizeof *history, generation);
        history->peer = engine->selected_peer;
        history->context = engine->selected_context;
        status = retain_context(engine, history->context, &history->context_retained);
        if (status != DMP_OK) {
            return status;
        }
        history->decision = DMP_REL_HISTORY_REJECTED;
        history->wire_status = protocol_status;
        history->result_slot = UINT32_MAX;
        store_history(engine, history, input, source, service, deadline);
        status = queue_rejection_sender(engine, history_index, now);
        if (status != DMP_OK) {
            release_history(engine, history);
            return status;
        }
    }
    return DMP_OK;
}

dmp_status dmp_reliability_complete_for_lifetime(
    dmp_reliability *engine, dmp_reliability_handle request, bool application_err,
    uint32_t wire_status, dmp_bytes payload, uint32_t result_lifetime_ms, dmp_time_ms now)
{
    dmp_reliability_history_slot *history;
    dmp_reliability_result_slot *result;
    dmp_reliability_sender_slot *sender;
    const dmp_identity_slot *slot;
    dmp_time_ms cache_deadline;
    uint32_t seq = 0U;
    int suppress;
    int defer_sequence;
    dmp_status status;
    if (!ready(engine) || !dmp_bytes_valid(payload) || result_lifetime_ms == 0U ||
        result_lifetime_ms > engine->profile.result_cache_ms) {
        return DMP_INVALID_ARGUMENT;
    }
    if (request.slot >= engine->storage.history_capacity) {
        return DMP_STALE_HANDLE;
    }
    history = &engine->storage.history[request.slot];
    if (history->live == 0U || dmp_deadline_reached(now, history->deadline) ||
        history->generation != request.generation ||
        !dmp_peer_handle_equal(history->peer, request.peer) || history->decision != 0U) {
        return DMP_STALE_HANDLE;
    }
    engine->selected_peer = history->peer;
    engine->selected_context = history->context;
    engine->route_selected = 1U;
    result = result_of_history(engine, history);
    if (result == NULL) {
        return DMP_STALE_HANDLE;
    }
    if (result->deadline != 0U) {
        return DMP_DUPLICATE;
    }
    sender = sender_of_result(engine, result);
    if (sender == NULL || sender->kind != KIND_RESULT) {
        return DMP_STALE_HANDLE;
    }
    if (application_err) {
        if (wire_status < 64U) {
            return DMP_INVALID_ARGUMENT;
        }
    } else if (wire_status >= 1U && wire_status <= 63U) {
        return DMP_INVALID_ARGUMENT;
    }
    if (payload.size > engine->profile.message_bytes) {
        return DMP_INVALID_ARGUMENT;
    }
    slot = bound(engine);
    if (slot == NULL) {
        return DMP_STALE_HANDLE;
    }
    status = dmp_deadline_after(now, result_lifetime_ms, &cache_deadline);
    if (status != DMP_OK) {
        return status;
    }
    suppress = history->receipt.count == 0U && !sender->receipt_seen &&
               !dmp_deadline_reached(now, sender->next_attempt);
    defer_sequence = history->receipt.count == 0U && !sender->receipt_seen && !suppress &&
                     history->receipt.count < engine->profile.receipt_limit;
    if (!defer_sequence) {
        status = dmp_identity_next_seq(engine->storage.identity, engine->selected_context, &seq);
        if (status != DMP_OK) {
            return status;
        }
    }
    if (payload.size != 0U) {
        memcpy(result_bytes(engine, history->result_slot), payload.data, payload.size);
    }
    result->application_err = application_err ? 1U : 0U;
    result->wire_status = wire_status;
    result->payload_len = (uint32_t)payload.size;
    if (defer_sequence) {
        memset(&result->result, 0, sizeof result->result);
        result->reserved = 0U;
    } else {
        result->result.origin = slot->local;
        result->result.seq = seq;
        result->reserved = 1U;
    }
    sender->own = result->result;
    sender->payload_len = result->payload_len;
    status = arm_saved_fragments(engine, sender, payload.size);
    if (status != DMP_OK) {
        /* No result frame. Drop the sender; the deadline stays unset so this
         * is not reported as a duplicate completion. */
        sender->phase = DMP_REL_PHASE_TERMINAL;
        release_sender(engine, sender);
        return status;
    }
    result->fragmented = sender->frag_count != 0U ? 1U : 0U;
    result->deadline = cache_deadline;
    engine->sender_credit_pending = true;
    sender->repair_mask = 0U;
    sender->feedback_seq = 0U;
    sender->packet_count = 0U;
    sender->probe_count = 0U;
    sender->sending_index = 0U;
    sender->feedback_valid = 0U;
    sender->burst_inflight = 0U;
    sender->burst_counted = 0U;
    sender->probe_burst = 0U;
    sender->phase = DMP_REL_PHASE_QUEUED;
    sender->next_attempt = now;
    sender->send_deadline = cache_deadline;
    sender->queue_deadline = cache_deadline;
    sender->retain_deadline = cache_deadline;
    sender->result_deadline = cache_deadline;
    sender->jitter_ms = 0U;
    sender->attempts = 0U;
    sender->possibly_sent = 0U;
    if (suppress) {
        sender->receipt_seen = true;
    }
    return DMP_OK;
}

dmp_status dmp_reliability_complete(dmp_reliability *engine, dmp_reliability_handle request,
                                    bool application_err, uint32_t wire_status, dmp_bytes payload,
                                    dmp_time_ms now)
{
    if (!ready(engine)) {
        return DMP_INVALID_ARGUMENT;
    }
    return dmp_reliability_complete_for_lifetime(
        engine, request, application_err, wire_status, payload,
        engine->profile.result_cache_ms, now);
}

dmp_status dmp_reliability_abandon_request(dmp_reliability *engine,
                                           dmp_reliability_handle request)
{
    dmp_reliability_history_slot *history;
    dmp_reliability_result_slot *result;
    dmp_reliability_sender_slot *sender;

    if (!ready(engine)) {
        return DMP_INVALID_ARGUMENT;
    }
    if (request.slot >= engine->storage.history_capacity) {
        return DMP_STALE_HANDLE;
    }
    history = &engine->storage.history[request.slot];
    if (history->live == 0U || history->generation != request.generation ||
        !dmp_peer_handle_equal(history->peer, request.peer) ||
        history->decision != 0U || history->shape.type != DMP_TYPE_REQ) {
        return DMP_STALE_HANDLE;
    }
    result = result_of_history(engine, history);
    if (result == NULL || result->deadline != 0U) {
        return DMP_STALE_HANDLE;
    }
    sender = sender_of_result(engine, result);
    if (sender == NULL || sender->kind != KIND_RESULT ||
        sender->phase != DMP_REL_PHASE_AWAIT_RESULT || sender->tx_live ||
        sender->burst_inflight != 0U) {
        return DMP_BUSY;
    }

    engine->selected_peer = history->peer;
    engine->selected_context = history->context;
    engine->route_selected = 1U;

    release_sender(engine, sender);
    release_result(engine, result);
    release_history(engine, history);
    return DMP_OK;
}
