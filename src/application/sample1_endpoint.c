#include "sample1_endpoint.h"

#include "../core/little_endian.h"
#include "../identity/compare.h"

#include <string.h>
#include <stdint.h>

static dmp_sample1_port_result from_endpoint(dmp_status status)
{
    if (status == DMP_OK) {
        return DMP_SAMPLE1_PORT_ACCEPTED;
    }
    if (status == DMP_BUSY || status == DMP_QUOTA_EXHAUSTED) {
        return DMP_SAMPLE1_PORT_FAILED;
    }
    return DMP_SAMPLE1_PORT_UNKNOWN;
}

static bool try_enter(void *user)
{
    dmp_sample1_endpoint *sample = user;
    return sample->hooks.try_enter(sample->hooks.user);
}

static dmp_sample1_peer_epoch *peer_record(dmp_sample1_endpoint *sample,
                                           dmp_peer_handle peer)
{
    dmp_sample1_peer_epoch *record;
    if (sample == NULL || sample->endpoint == NULL || sample->peers == NULL ||
        peer.generation == 0U || peer.slot >= sample->endpoint->profile.peers ||
        peer.slot >= sample->peer_capacity) {
        return NULL;
    }
    record = &sample->peers[peer.slot];
    if (record->live != 0U && !dmp_peer_handle_equal(record->peer, peer)) {
        const dmp_endpoint_peer_state *current =
            &sample->endpoint->peers[peer.slot];
        uint32_t i;
        /* A NONE context replacement retires the endpoint association before
         * SAMPLE-1 is told to activate the new generation. Reclaim the old
         * slot only after the endpoint has installed that generation and no
         * accepted application result still refers to the retired handle. */
        if (current->live == 0U || current->revoked != 0U ||
            !dmp_peer_handle_equal(current->handle, peer)) {
            return NULL;
        }
        for (i = 0U; i < sample->result_capacity; i++) {
            if (sample->results[i].live != 0U &&
                dmp_peer_handle_equal(sample->results[i].request_handle.peer,
                             record->peer)) {
                return NULL;
            }
        }
        (void)memset(record, 0, sizeof(*record));
    }
    return record;
}

static dmp_sample1_peer_epoch *association_record(dmp_sample1_endpoint *sample,
                                                   dmp_identity_handle association,
                                                   uint64_t sample_epoch)
{
    uint32_t i;
    for (i = 0U; i < sample->endpoint->profile.peers; i++) {
        dmp_sample1_peer_epoch *record = &sample->peers[i];
        if (record->live == 0U) {
            continue;
        }
        if (dmp_identity_handle_equal(record->active_association, association) &&
            record->active_epoch == sample_epoch) {
            return record;
        }
        if (dmp_identity_handle_equal(record->draining_association, association) &&
            record->draining_epoch == sample_epoch) {
            return record;
        }
    }
    return NULL;
}

static void leave(void *user)
{
    dmp_sample1_endpoint *sample = user;
    sample->hooks.leave(sample->hooks.user);
}

static dmp_sample1_port_result reserve_next(void *user,
                                            dmp_sample1_principal principal,
                                            bool *has_previous,
                                            uint64_t *previous_epoch,
                                            uint64_t *reserved_epoch)
{
    dmp_sample1_endpoint *sample = user;
    return sample->hooks.reserve_next(sample->hooks.user, principal, has_previous,
                                      previous_epoch, reserved_epoch);
}

static dmp_sample1_port_result fence_epoch(void *user,
                                          dmp_sample1_principal principal,
                                          uint64_t old_epoch)
{
    dmp_sample1_endpoint *sample = user;
    uint32_t i;
    if (principal.namespace_id != sample->endpoint->profile.namespace_id ||
        principal.origin_id != sample->endpoint->mem.context.local.origin_id || old_epoch == 0U) {
        return DMP_SAMPLE1_PORT_FAILED;
    }
    for (i = 0U; i < sample->result_capacity; i++) {
        if (sample->results[i].live != 0U && sample->results[i].sample_epoch == old_epoch) {
            (void)memset(&sample->results[i], 0, sizeof(sample->results[i]));
        }
    }
    for (i = 0U; i < sample->endpoint->profile.peers; i++) {
        dmp_sample1_peer_epoch *record = &sample->peers[i];
        dmp_peer_handle peer;
        dmp_status status;
        if (record->live == 0U ||
            (record->active_epoch != old_epoch && record->draining_epoch != old_epoch)) {
            continue;
        }
        peer = record->peer;
        status = dmp_endpoint_revoke_peer(sample->endpoint, peer, sample->owner.now);
        if (status == DMP_STALE_HANDLE) {
            (void)memset(record, 0, sizeof(*record));
            continue;
        }
        if (status != DMP_OK) {
            return from_endpoint(status);
        }
        status = dmp_endpoint_peer_fence_status(sample->endpoint, peer);
        if (status == DMP_BUSY) {
            return DMP_SAMPLE1_PORT_BUSY;
        }
        if (status == DMP_STALE_HANDLE) {
            (void)memset(record, 0, sizeof(*record));
            continue;
        }
        if (status != DMP_OK) {
            return from_endpoint(status);
        }
        (void)memset(record, 0, sizeof(*record));
    }
    return DMP_SAMPLE1_PORT_ACCEPTED;
}

static dmp_sample1_port_result activate_epoch(void *user,
                                             dmp_sample1_principal principal,
                                             uint64_t new_epoch)
{
    dmp_sample1_endpoint *sample = user;
    uint32_t i;
    if (principal.namespace_id != sample->endpoint->profile.namespace_id ||
        principal.origin_id != sample->endpoint->mem.context.local.origin_id || new_epoch == 0U) {
        return DMP_SAMPLE1_PORT_FAILED;
    }
    for (i = 0U; i < sample->endpoint->profile.peers; i++) {
        if (sample->peers[i].live != 0U) {
            return DMP_SAMPLE1_PORT_UNKNOWN;
        }
    }
    for (i = 0U; i < sample->result_capacity; i++) {
        if (sample->results[i].live != 0U) {
            return DMP_SAMPLE1_PORT_UNKNOWN;
        }
    }
    return DMP_SAMPLE1_PORT_ACCEPTED;
}

static dmp_sample1_port_result activate_association(void *user,
                                                    dmp_sample1_principal principal,
                                                    dmp_identity_handle association,
                                                    uint64_t sample_epoch)
{
    dmp_sample1_endpoint *sample = user;
    dmp_sample1_peer_epoch *record;
    if (principal.namespace_id != sample->endpoint->profile.namespace_id ||
        principal.origin_id != sample->endpoint->mem.context.local.origin_id ||
        sample_epoch == 0U) {
        return DMP_SAMPLE1_PORT_FAILED;
    }
    record = association_record(sample, association, sample_epoch);
    return record != NULL ? DMP_SAMPLE1_PORT_ACCEPTED : DMP_SAMPLE1_PORT_FAILED;
}

static dmp_sample1_port_result queue_read_result(void *user,
                                                dmp_sample1_principal principal,
                                                dmp_identity_handle association,
                                                dmp_reliability_handle request_handle,
                                                dmp_message_key request,
                                                uint32_t wire_status,
                                                const uint8_t *payload,
                                                size_t payload_len)
{
    dmp_sample1_endpoint *sample = user;
    dmp_sample1_peer_epoch *record;
    bool status_without_epoch;
    uint32_t i;

    if (principal.namespace_id != sample->endpoint->profile.namespace_id ||
        principal.origin_id != sample->endpoint->mem.context.local.origin_id ||
        association.generation == 0U || payload_len > DMP_SAMPLE1_READ_BYTES ||
        (payload_len != 0U && payload == NULL) ||
        request_handle.peer.slot >= sample->endpoint->profile.peers ||
        request_handle.peer.slot >= sample->peer_capacity ||
        request_handle.peer.generation == 0U) {
        return DMP_SAMPLE1_PORT_FAILED;
    }
    status_without_epoch = sample->owner.epoch == 0U && !sample->owner.active &&
                          !sample->owner.stopped && wire_status == 0U &&
                          payload_len == DMP_SAMPLE1_STATUS_BYTES && payload != NULL &&
                          payload[0] == DMP_SAMPLE1_STATUS_OPCODE && payload[1] == 0U;
    record = peer_record(sample, request_handle.peer);
    if ((!status_without_epoch &&
         (record == NULL || record->live == 0U ||
          !dmp_peer_handle_equal(record->peer, request_handle.peer) ||
          association_record(sample, association, sample->owner.epoch) != record)) ||
        dmp_endpoint_validate_association(sample->endpoint, association,
                                           sample->owner.principal.namespace_id,
                                           sample->owner.principal.origin_id) != DMP_OK) {
        return DMP_SAMPLE1_PORT_REJECTED;
    }
    for (i = 0U; i < sample->result_capacity; i++) {
        dmp_sample1_queued_result *queued = &sample->results[i];
        if (queued->live != 0U) {
            continue;
        }
        queued->request_handle = request_handle;
        queued->association = association;
        queued->request = request;
        queued->sample_epoch = sample->owner.epoch;
        queued->wire_status = wire_status;
        queued->payload_len = (uint8_t)payload_len;
        if (payload_len != 0U) {
            (void)memcpy(queued->payload, payload, payload_len);
        }
        queued->live = 1U;
        return DMP_SAMPLE1_PORT_ACCEPTED;
    }
    return DMP_SAMPLE1_PORT_FAILED;
}

static void schedule_flush(dmp_sample1_endpoint *sample)
{
    if (sample->hooks.schedule_flush != NULL) {
        sample->hooks.schedule_flush(sample->hooks.user);
    }
}

static void record_release(dmp_sample1_endpoint *sample, const dmp_endpoint_notice *notice)
{
    dmp_sample1_peer_epoch *record;

    if (notice->service_id != 1U || notice->peer.slot >= sample->endpoint->profile.peers ||
        notice->request.generation == 0U ||
        !dmp_peer_handle_equal(notice->peer, notice->request.peer)) {
        return;
    }
    record = &sample->peers[notice->peer.slot];
    if (record->live == 0U || !dmp_peer_handle_equal(record->peer, notice->peer) ||
        !dmp_identity_handle_equal(record->active_association, notice->association) ||
        record->publication_slot != notice->request.slot ||
        record->publication_generation != notice->request.generation ||
        record->release_pending != 0U) {
        return;
    }
    /* The endpoint owner serializes this mailbox with activation and flush.
     * One transfer per record guarantees space for its terminal outcome. */
    record->release_unsent = notice->data_local_outcome == DMP_DATA_LOCAL_UNSENT;
    record->release_pending = 1U;
    schedule_flush(sample);
}

static void flush_publications(dmp_sample1_endpoint *sample, dmp_time_ms now)
{
    uint8_t payload[DMP_SAMPLE1_TELEM_BYTES];
    dmp_bytes bytes = {payload, sizeof payload};
    uint64_t epoch = sample->owner.epoch;
    uint32_t index = sample->owner.sample_index;
    bool encoded = false;
    uint32_t i;

    if (!sample->owner.active || sample->owner.stopped || !sample->owner.have_sample) {
        return;
    }
    for (i = 0U; i < sample->endpoint->profile.peers; i++) {
        dmp_sample1_peer_epoch *record = &sample->peers[i];
        dmp_identity_handle association;
        dmp_reliability_handle publication;

        if (record->live == 0U || record->active_epoch != epoch) {
            continue;
        }
        if (record->release_pending != 0U) {
            record->publication_generation = 0U;
            record->release_pending = 0U;
            record->retry_unsent = record->release_unsent;
        }
        if (record->publication_generation != 0U ||
            (record->last_admitted_index == index && record->retry_unsent == 0U) ||
            !dmp_endpoint_best_effort_available(sample->endpoint, record->peer) ||
            dmp_endpoint_peer_association(sample->endpoint, record->peer, &association) != DMP_OK ||
            !dmp_identity_handle_equal(record->active_association, association)) {
            continue;
        }
        if (!encoded) {
            dmp_sample1_encode_sample(payload, epoch, index, sample->owner.sample_value);
            encoded = true;
        }
        if (dmp_endpoint_submit_data_to(sample->endpoint, record->peer, 1U, false, bytes,
                                       (dmp_bytes){0}, now, &publication) == DMP_OK) {
            record->publication_generation = publication.generation;
            record->publication_slot = publication.slot;
            record->last_admitted_index = index;
            record->retry_unsent = 0U;
        }
    }
}

dmp_sample1_owner_result dmp_sample1_endpoint_init(
    dmp_sample1_endpoint *sample, dmp_endpoint *endpoint,
    dmp_sample1_principal principal, const dmp_sample1_endpoint_hooks *hooks)
{
    return dmp_sample1_endpoint_init_with_peer_storage(
        sample, endpoint, principal, hooks,
        sample != NULL ? sample->default_peers : NULL, DMP_PROFILE_MAX_PEERS);
}

dmp_sample1_owner_result dmp_sample1_endpoint_init_with_peer_storage(
    dmp_sample1_endpoint *sample, dmp_endpoint *endpoint,
    dmp_sample1_principal principal, const dmp_sample1_endpoint_hooks *hooks,
    dmp_sample1_peer_epoch *peer_storage, size_t peer_capacity)
{
    return dmp_sample1_endpoint_init_with_storage(
        sample, endpoint, principal, hooks, peer_storage, peer_capacity,
        sample != NULL ? sample->default_results : NULL,
        DMP_SAMPLE1_ENDPOINT_RESULT_SLOTS);
}

dmp_sample1_owner_result dmp_sample1_endpoint_init_with_storage(
    dmp_sample1_endpoint *sample, dmp_endpoint *endpoint,
    dmp_sample1_principal principal, const dmp_sample1_endpoint_hooks *hooks,
    dmp_sample1_peer_epoch *peer_storage, size_t peer_capacity,
    dmp_sample1_queued_result *result_storage, size_t result_capacity)
{
    dmp_sample1_epoch_owner_ports ports;
    uint64_t required_results;

    if (sample == NULL || endpoint == NULL || endpoint->initialized == 0U || hooks == NULL ||
        endpoint->profile.operations_per_service == 0U ||
        (uint64_t)endpoint->profile.peers * endpoint->profile.operations_per_service >
            SIZE_MAX ||
        hooks->try_enter == NULL || hooks->leave == NULL || hooks->reserve_next == NULL ||
        peer_storage == NULL ||
        peer_capacity < endpoint->profile.peers ||
        peer_capacity > SIZE_MAX / sizeof(*peer_storage) ||
        result_storage == NULL || result_capacity == 0U ||
        result_capacity > SIZE_MAX / sizeof(*result_storage) ||
        principal.namespace_id != endpoint->profile.namespace_id ||
        principal.origin_id != endpoint->mem.context.local.origin_id) {
        return DMP_SAMPLE1_OWNER_INVALID;
    }
    required_results = (uint64_t)endpoint->profile.peers *
                       endpoint->profile.operations_per_service;
    if (result_capacity < required_results) {
        return DMP_SAMPLE1_OWNER_INVALID;
    }

    (void)memset(sample, 0, sizeof(*sample));
    sample->endpoint = endpoint;
    sample->hooks = *hooks;
    sample->peers = peer_storage;
    sample->peer_capacity = peer_capacity;
    sample->results = result_storage;
    sample->result_capacity = result_capacity;
    (void)memset(peer_storage, 0, peer_capacity * sizeof(*peer_storage));
    (void)memset(result_storage, 0, result_capacity * sizeof(*result_storage));
    (void)memset(&ports, 0, sizeof ports);
    ports.user = sample;
    ports.try_enter = try_enter;
    ports.leave = leave;
    ports.reserve_next = reserve_next;
    ports.fence_epoch = fence_epoch;
    ports.activate_epoch = activate_epoch;
    ports.activate_association = activate_association;
    ports.queue_read_result = queue_read_result;
    if (dmp_sample1_epoch_owner_init(&sample->owner, principal, &ports) !=
        DMP_SAMPLE1_OWNER_OK) {
        return DMP_SAMPLE1_OWNER_INVALID;
    }
    sample->initialized = 1U;
    return DMP_SAMPLE1_OWNER_OK;
}

dmp_sample1_owner_result dmp_sample1_endpoint_begin_epoch(dmp_sample1_endpoint *sample,
                                                          dmp_time_ms now)
{
    if (sample == NULL || sample->initialized == 0U) {
        return DMP_SAMPLE1_OWNER_INVALID;
    }
    return dmp_sample1_epoch_owner_begin_epoch(&sample->owner, now);
}

static dmp_sample1_owner_result activate_peer_locked(
    dmp_sample1_endpoint *sample, dmp_peer_handle peer)
{
    dmp_identity_handle association;
    dmp_sample1_peer_epoch *record;
    dmp_status status;

    if (!sample->owner.active || sample->owner.stopped) {
        return sample->owner.stopped ? DMP_SAMPLE1_OWNER_STOPPED : DMP_SAMPLE1_OWNER_NOT_READY;
    }
    record = peer_record(sample, peer);
    if (record == NULL) {
        return DMP_SAMPLE1_OWNER_NOT_READY;
    }
    status = dmp_endpoint_peer_association(sample->endpoint, peer, &association);
    if (status != DMP_OK) {
        return DMP_SAMPLE1_OWNER_NOT_READY;
    }
    if (dmp_endpoint_validate_association(sample->endpoint, association,
                                          sample->owner.principal.namespace_id,
                                          sample->owner.principal.origin_id) != DMP_OK) {
        return DMP_SAMPLE1_OWNER_NOT_READY;
    }
    if (record->live != 0U && dmp_peer_handle_equal(record->peer, peer) &&
        !dmp_identity_handle_equal(record->active_association, association)) {
        if (record->draining_epoch != 0U) {
            status = dmp_endpoint_validate_association(sample->endpoint,
                                                       record->draining_association,
                                                       sample->owner.principal.namespace_id,
                                                       sample->owner.principal.origin_id);
            if (status == DMP_OK) {
                return DMP_SAMPLE1_OWNER_BUSY;
            }
        }
        record->draining_association = record->active_association;
        record->draining_epoch = record->active_epoch;
        record->publication_generation = 0U;
        record->last_admitted_index = 0U;
        record->release_pending = 0U;
        record->retry_unsent = 0U;
    }
    record->peer = peer;
    record->active_association = association;
    record->active_epoch = sample->owner.epoch;
    record->live = 1U;
    return DMP_SAMPLE1_OWNER_OK;
}

dmp_sample1_owner_result dmp_sample1_endpoint_activate_peer(
    dmp_sample1_endpoint *sample, dmp_peer_handle peer)
{
    dmp_sample1_owner_result result;

    if (sample == NULL || sample->initialized == 0U) {
        return DMP_SAMPLE1_OWNER_INVALID;
    }
    if (!sample->hooks.try_enter(sample->hooks.user)) {
        return DMP_SAMPLE1_OWNER_BUSY;
    }
    result = activate_peer_locked(sample, peer);
    sample->hooks.leave(sample->hooks.user);
    if (result == DMP_SAMPLE1_OWNER_OK) {
        schedule_flush(sample);
    }
    return result;
}

dmp_sample1_owner_result dmp_sample1_endpoint_handle_notice(
    dmp_sample1_endpoint *sample, const dmp_endpoint_notice *notice, dmp_time_ms now)
{
    dmp_sample1_port_result queued;
    dmp_sample1_owner_result result;

    if (sample == NULL || sample->initialized == 0U || notice == NULL) {
        return DMP_SAMPLE1_OWNER_INVALID;
    }
    if (notice->event == DMP_ENDPOINT_DATA_RELEASED) {
        record_release(sample, notice);
        return DMP_SAMPLE1_OWNER_OK;
    }
    if (notice->event == DMP_ENDPOINT_DATA_CREDIT) {
        schedule_flush(sample);
        return DMP_SAMPLE1_OWNER_OK;
    }
    if (notice->event != DMP_ENDPOINT_REQUEST || notice->service_id != 1U ||
        notice->payload.data == NULL || notice->payload.size != 1U ||
        notice->association.generation == 0U ||
        notice->request.peer.slot != notice->peer.slot ||
        notice->request.peer.generation != notice->peer.generation) {
        return DMP_SAMPLE1_OWNER_NOT_READY;
    }
    if (notice->payload.data[0] == DMP_SAMPLE1_STATUS_OPCODE) {
        uint8_t payload[DMP_SAMPLE1_STATUS_BYTES];
        bool ready;
        if (!sample->hooks.try_enter(sample->hooks.user)) {
            return DMP_SAMPLE1_OWNER_BUSY;
        }
        ready = sample->owner.active && !sample->owner.stopped;
        payload[0] = DMP_SAMPLE1_STATUS_OPCODE;
        payload[1] = ready ? 1U : 0U;
        queued = queue_read_result(sample, sample->owner.principal,
                                   notice->association, notice->request,
                                   notice->source, 0U, payload, sizeof payload);
        sample->hooks.leave(sample->hooks.user);
        if (queued == DMP_SAMPLE1_PORT_ACCEPTED) {
            schedule_flush(sample);
            return DMP_SAMPLE1_OWNER_OK;
        }
        return queued == DMP_SAMPLE1_PORT_FAILED ? DMP_SAMPLE1_OWNER_BUSY
                                                   : DMP_SAMPLE1_OWNER_NOT_READY;
    }
    if (notice->payload.data[0] != DMP_SAMPLE1_READ_OPCODE) {
        return DMP_SAMPLE1_OWNER_NOT_READY;
    }
    result = dmp_sample1_epoch_owner_accept_read(&sample->owner, notice->association,
                                                notice->request, notice->source, now);
    if (result == DMP_SAMPLE1_OWNER_OK) {
        schedule_flush(sample);
    }
    return result;
}

dmp_sample1_owner_result dmp_sample1_endpoint_flush(dmp_sample1_endpoint *sample,
                                                    dmp_time_ms now)
{
    uint32_t i;
    dmp_sample1_owner_result result = DMP_SAMPLE1_OWNER_OK;
    if (sample == NULL || sample->initialized == 0U) {
        return DMP_SAMPLE1_OWNER_INVALID;
    }
    if (!sample->hooks.try_enter(sample->hooks.user)) {
        return DMP_SAMPLE1_OWNER_BUSY;
    }
    for (i = 0U; i < sample->result_capacity; i++) {
        dmp_sample1_queued_result *queued = &sample->results[i];
        dmp_sample1_peer_epoch *record;
        dmp_bytes payload;
        dmp_status status;
        if (queued->live == 0U) {
            continue;
        }
        record = peer_record(sample, queued->request_handle.peer);
        {
            bool status_without_epoch = queued->sample_epoch == 0U &&
                                        queued->wire_status == 0U &&
                                        queued->payload_len == DMP_SAMPLE1_STATUS_BYTES &&
                                        queued->payload[0] == DMP_SAMPLE1_STATUS_OPCODE &&
                                        queued->payload[1] == 0U;
            if (!status_without_epoch &&
                (queued->sample_epoch != sample->owner.epoch || record == NULL ||
                 record->live == 0U ||
                 (!dmp_identity_handle_equal(record->active_association, queued->association) &&
                  !dmp_identity_handle_equal(record->draining_association, queued->association)))) {
                (void)memset(queued, 0, sizeof(*queued));
                result = DMP_SAMPLE1_OWNER_NOT_READY;
                continue;
            }
        }
        status = dmp_endpoint_validate_association(sample->endpoint, queued->association,
                                                   sample->owner.principal.namespace_id,
                                                   sample->owner.principal.origin_id);
        if (status != DMP_OK) {
            (void)memset(queued, 0, sizeof(*queued));
            result = DMP_SAMPLE1_OWNER_NOT_READY;
            continue;
        }
        payload.data = queued->payload_len != 0U ? queued->payload : NULL;
        payload.size = queued->payload_len;
        status = dmp_endpoint_complete(sample->endpoint, queued->request_handle,
                                       queued->wire_status >= 64U, queued->wire_status,
                                       payload, now);
        if (status == DMP_OK) {
            (void)memset(queued, 0, sizeof(*queued));
        } else if (status == DMP_BUSY || status == DMP_QUOTA_EXHAUSTED) {
            result = DMP_SAMPLE1_OWNER_BUSY;
            break;
        } else {
            (void)memset(queued, 0, sizeof(*queued));
            result = DMP_SAMPLE1_OWNER_NOT_READY;
        }
    }
    flush_publications(sample, now);
    sample->hooks.leave(sample->hooks.user);
    return result;
}

dmp_sample1_owner_result dmp_sample1_endpoint_publish(
    dmp_sample1_endpoint *sample, uint32_t value, dmp_time_ms now)
{
    dmp_sample1_owner_result result;

    if (sample == NULL || sample->initialized == 0U) {
        return DMP_SAMPLE1_OWNER_INVALID;
    }
    result = dmp_sample1_epoch_owner_publish(&sample->owner, value, now);
    if (result == DMP_SAMPLE1_OWNER_OK) {
        schedule_flush(sample);
    }
    return result;
}

bool dmp_sample1_validate_data(void *user, uint32_t service_id,
                              dmp_message_key source, dmp_bytes plaintext)
{
    (void)user;
    (void)source;
    return service_id == 1U && plaintext.data != NULL && plaintext.size == DMP_SAMPLE1_TELEM_BYTES;
}

bool dmp_sample1_result_valid(uint8_t request_opcode, const dmp_frame_view *frame,
                              dmp_bytes plaintext)
{
    enum { STATUS_EXTENSION_TAG = 0x15U };
    size_t cursor = 0U;
    dmp_extension_view extension;

    if ((frame->fields.options & DMP_OPT_PAYLOAD_DESC) != 0U) {
        return false;
    }
    while (dmp_extension_next(frame->extensions, &cursor, &extension) == DMP_OK) {
        if (extension.tag == STATUS_EXTENSION_TAG) {
            return frame->fields.type == DMP_TYPE_ERR &&
                   request_opcode == DMP_SAMPLE1_READ_OPCODE && plaintext.size == 0U &&
                   extension.value.size == 1U && extension.value.data[0] == DMP_SAMPLE1_NO_SAMPLE_STATUS;
        }
    }
    if (frame->fields.type != DMP_TYPE_RSP || plaintext.data == NULL || plaintext.size == 0U ||
        plaintext.data[0] != request_opcode) {
        return false;
    }
    if (request_opcode == DMP_SAMPLE1_STATUS_OPCODE) {
        return plaintext.size == DMP_SAMPLE1_STATUS_BYTES && plaintext.data[1] <= 1U;
    }
    return request_opcode == DMP_SAMPLE1_READ_OPCODE && plaintext.size == DMP_SAMPLE1_READ_BYTES &&
           dmp_load_le64(plaintext.data + 1U) != 0U && dmp_load_le32(plaintext.data + 9U) != 0U;
}
