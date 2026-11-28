#include "dmp/reassembly.h"
#include "pending_acceptance.h"

#include "../core/byte_span.h"
#include "../core/extension_values.h"
#include "../identity/compare.h"

#include <stdint.h>
#include <string.h>

/* Fixed-stride reassembly. The caller has already authenticated each frame and
 * resolved authorization. This module copies plaintext and canonical immutable
 * metadata into caller-owned slots. It does not allocate, ACK, or dispatch a
 * partial message. One owner serializes every call.
 *
 * The first accepted slice reserves one assembly slot, its full payload and
 * metadata rows, one identity retain, and one RESERVED tombstone. That
 * tombstone becomes an EXPIRED no-reopen fence from poll or a REJECTED fence
 * after terminal application rejection. Best-effort DATA also reserves a
 * completion row, which keeps a successful fence until its duplicate horizon.
 * Other successes return the RESERVED tombstone. Expiry/rejection fences are
 * cleared only after identity context retirement. */

_Static_assert(sizeof(dmp_reassembly_tombstone) == 48,
               "profile assembly_tombstone charge is 48 bytes");
_Static_assert(sizeof(dmp_reassembly_slot) + DMP_REASSEMBLY_METADATA_BYTES <= 512,
               "manifest assembly metadata reserve is 512 bytes");

typedef struct {
    dmp_message_key key;
    size_t slot;
    size_t tombstone;
    uint32_t completion; /* One-based index; zero means no completion row. */
    dmp_time_ms deadline;
    uint64_t generation;
    uint32_t count;
    uint32_t offset;
} fragment_admission;

static int ready(const dmp_reassembly *engine)
{
    return engine != NULL && engine->initialized != 0U;
}

static uint32_t max_core_mtu(const dmp_admitted_profile *profile)
{
    return profile->forward_mtu > profile->return_mtu ? profile->forward_mtu
                                                       : profile->return_mtu;
}

/* Per-peer resource budgets span active and draining epochs. Message identity
 * still includes the epoch. */
static int stable_peer_eq(dmp_message_origin a, dmp_message_origin b)
{
    return a.namespace_id == b.namespace_id && a.origin_id == b.origin_id;
}

static int service_index(const dmp_admitted_profile *profile, uint32_t service)
{
    if (service != 0U && service == profile->service_id[0]) {
        return 0;
    }
    if (service != 0U && service == profile->service_id[1]) {
        return 1;
    }
    return -1;
}

static int selective_service(const dmp_admitted_profile *profile, uint32_t service)
{
    int index = service_index(profile, service);

    return index >= 0 && profile->recovery[index] == DMP_PROFILE_RECOVERY_SELECTIVE32;
}

static int best_effort_data(const dmp_header_fields *fields)
{
    return fields->type == DMP_TYPE_DATA && (fields->options & DMP_OPT_ACK_REQ) == 0U;
}

static uint32_t missing_mask(const dmp_reassembly_slot *slot)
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

/* R4.2. The due time is arrival plus burst_span+forward_delay+feedback_guard.
 * collect_ms is not this timer. A later slice does not move an armed due time.
 * A pending status is not a second timer. */
static void note_collection(dmp_reassembly_slot *slot, const dmp_admitted_profile *profile,
                            uint32_t service, dmp_time_ms now, int complete)
{
    uint32_t sum;
    uint32_t span;

    if (complete) {
        slot->collection_armed = 0U;
        slot->status_expected = 0U;
        return;
    }
    if ((slot->fields.options & DMP_OPT_ACK_REQ) == 0U ||
        !selective_service(profile, service) || slot->collection_armed != 0U ||
        slot->status_expected != 0U) {
        return;
    }
    if (profile->burst_span_ms > 0xFFFFFFFFU - profile->forward_delay_ms) {
        return;
    }
    sum = profile->burst_span_ms + profile->forward_delay_ms;
    if (sum > 0xFFFFFFFFU - profile->feedback_guard_ms) {
        return;
    }
    span = sum + profile->feedback_guard_ms;
    if (dmp_deadline_after(now, span, &slot->collection_due) != DMP_OK) {
        return;
    }
    slot->collection_armed = 1U;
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

static uint8_t *payload_ptr(dmp_reassembly *engine, size_t index)
{
    return engine->storage.payloads + index * (size_t)engine->profile.message_bytes;
}

static const uint8_t *payload_ptr_const(const dmp_reassembly *engine, size_t index)
{
    return engine->storage.payloads + index * (size_t)engine->profile.message_bytes;
}

static uint8_t *metadata_ptr(dmp_reassembly *engine, size_t index)
{
    return engine->storage.metadata + index * (size_t)DMP_REASSEMBLY_METADATA_BYTES;
}

static const uint8_t *metadata_ptr_const(const dmp_reassembly *engine, size_t index)
{
    return engine->storage.metadata + index * (size_t)DMP_REASSEMBLY_METADATA_BYTES;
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

static void clear_assembly(dmp_reassembly_slot *slot)
{
    uint64_t generation = slot->generation;

    memset(slot, 0, sizeof *slot);
    slot->generation = generation;
}

static void normalize_fields(const dmp_header_fields *in, dmp_header_fields *out)
{
    memset(out, 0, sizeof *out);
    out->type = in->type;
    out->options = (uint8_t)(in->options & (uint8_t) ~(uint8_t)DMP_OPT_FRAG);
    out->seq = in->seq;
    if ((out->options & DMP_OPT_ROUTE) != 0U) {
        out->route = in->route;
        /* Main §11: TTL may differ along a path and is not an immutable
         * reassembly field. Mode, source and destination still have to agree. */
        out->route.ttl = 0U;
    }
    if ((out->options & DMP_OPT_PAYLOAD_DESC) != 0U) {
        out->descriptor = in->descriptor;
    }
    if ((out->options & DMP_OPT_INTEGRITY) != 0U) {
        out->integrity = in->integrity;
    }
    if ((out->options & DMP_OPT_SECURITY) != 0U) {
        out->security.cipher = in->security.cipher;
        out->security.receive_cid = in->security.receive_cid;
    }
}

static int fields_match(const dmp_header_fields *stored, const dmp_header_fields *incoming)
{
    const uint8_t options = (uint8_t)(incoming->options & (uint8_t)~DMP_OPT_FRAG);

    /* Stored fields are normalized once when the first slice is admitted.
     * The route TTL and security PN can vary on subsequent frames. */
    return stored->type == incoming->type && stored->options == options &&
           stored->seq == incoming->seq &&
           ((options & DMP_OPT_ROUTE) == 0U ||
            (stored->route.mode == incoming->route.mode &&
             stored->route.source == incoming->route.source &&
             stored->route.destination == incoming->route.destination)) &&
           ((options & DMP_OPT_PAYLOAD_DESC) == 0U ||
            (stored->descriptor.flags == incoming->descriptor.flags &&
             stored->descriptor.codec == incoming->descriptor.codec &&
             stored->descriptor.schema == incoming->descriptor.schema &&
             stored->descriptor.schema_version == incoming->descriptor.schema_version)) &&
           ((options & DMP_OPT_INTEGRITY) == 0U || stored->integrity == incoming->integrity) &&
           ((options & DMP_OPT_SECURITY) == 0U ||
            (stored->security.cipher == incoming->security.cipher &&
             stored->security.receive_cid == incoming->security.receive_cid));
}

static dmp_status check_service(const dmp_reassembly *engine, const dmp_reassembly_input *input)
{
    size_t cursor = 0U;
    int seen = 0;
    uint32_t wire = 0U;
    dmp_bytes extensions = input->frame->extensions;

    if (extensions.size != 0U && extensions.data == NULL) {
        return DMP_INVALID_ARGUMENT;
    }
    while (cursor < extensions.size) {
        dmp_extension_view view;
        dmp_status status = dmp_extension_next(extensions, &cursor, &view);
        uint32_t id;

        if (status == DMP_INCOMPLETE) {
            break;
        }
        if (status != DMP_OK) {
            return status;
        }
        id = view.tag >> 2;
        if (id != 4U) {
            continue;
        }
        if (seen != 0 || (view.tag & 3U) != 1U ||
            !dmp_decode_extension_u32(view.value, &wire, NULL)) {
            return DMP_MALFORMED;
        }
        seen = 1;
    }
    if (seen) {
        if (wire != input->service_id || wire == engine->profile.default_service) {
            return DMP_MALFORMED;
        }
    } else if (input->service_id != engine->profile.default_service) {
        return DMP_MALFORMED;
    }
    if (service_index(&engine->profile, input->service_id) < 0) {
        return DMP_UNSUPPORTED;
    }
    return DMP_OK;
}

/* Geometry is in plaintext bytes. Invalid shapes are malformed; configured
 * ceilings are limit failures. Nothing here writes engine state. */
static dmp_status slice_geometry(const dmp_admitted_profile *profile, uint32_t index,
                                 uint32_t chunk, uint32_t total, size_t plaintext_len,
                                 uint32_t *count_out, uint32_t *offset_out)
{
    uint32_t count;
    uint64_t offset;
    uint32_t expect;

    if (chunk == 0U || chunk >= total) {
        return DMP_MALFORMED;
    }
    if (chunk > profile->chunk_bytes || total > profile->message_bytes ||
        chunk > max_core_mtu(profile) || plaintext_len > max_core_mtu(profile)) {
        return DMP_LIMIT_EXHAUSTED;
    }
    count = 1U + (total - 1U) / chunk;
    if (count < 2U) {
        return DMP_MALFORMED;
    }
    if (count > profile->fragments || count > 32U) {
        return DMP_LIMIT_EXHAUSTED;
    }
    if (index >= count) {
        return DMP_MALFORMED;
    }
    offset = (uint64_t)index * (uint64_t)chunk;
    if (offset >= total || offset > UINT32_MAX) {
        return DMP_MALFORMED;
    }
    expect = total - (uint32_t)offset;
    if (expect > chunk) {
        expect = chunk;
    }
    if (plaintext_len != (size_t)expect) {
        return DMP_MALFORMED;
    }
    *count_out = count;
    *offset_out = (uint32_t)offset;
    return DMP_OK;
}

static int find_assembly(const dmp_reassembly *engine, dmp_message_key key,
                         dmp_identity_handle context, size_t *out)
{
    size_t i;

    for (i = 0U; i < engine->storage.assembly_capacity; i++) {
        const dmp_reassembly_slot *slot = &engine->storage.assemblies[i];
        if (slot->live != 0U && dmp_message_key_equal(slot->source, key) && dmp_identity_handle_equal(slot->context, context)) {
            *out = i;
            return 1;
        }
    }
    return 0;
}

static int tombstone_live(const dmp_reassembly *engine,
                          const dmp_reassembly_tombstone *tomb, dmp_time_ms now)
{
    if (tomb->state == DMP_REASSEMBLY_TOMBSTONE_COMPLETED_DATA) {
        const dmp_reassembly_completion *completion =
            &engine->storage.data_completions[tomb->completion_slot - 1U];
        return !dmp_deadline_reached(now, completion->deadline);
    }
    return tomb->state != DMP_REASSEMBLY_TOMBSTONE_UNUSED;
}

static const dmp_reassembly_tombstone *find_terminal(const dmp_reassembly *engine,
                                                      dmp_message_key key,
                                                      dmp_identity_handle context,
                                                      dmp_time_ms now)
{
    size_t i;

    for (i = 0U; i < engine->storage.tombstone_capacity; i++) {
        const dmp_reassembly_tombstone *tomb = &engine->storage.tombstones[i];
        if (tomb->state != DMP_REASSEMBLY_TOMBSTONE_RESERVED &&
            dmp_message_key_equal(tomb->source, key) &&
            dmp_identity_handle_equal(tomb->context, context) &&
            tombstone_live(engine, tomb, now)) {
            return tomb;
        }
    }
    return NULL;
}

static size_t count_origin_assemblies(const dmp_reassembly *engine, dmp_message_origin origin)
{
    size_t i;
    size_t n = 0U;

    for (i = 0U; i < engine->storage.assembly_capacity; i++) {
        const dmp_reassembly_slot *slot = &engine->storage.assemblies[i];
        if (slot->live != 0U && stable_peer_eq(slot->source.origin, origin)) {
            n++;
        }
    }
    return n;
}

static size_t count_origin_tombstones(const dmp_reassembly *engine, dmp_message_origin origin,
                                      dmp_time_ms now)
{
    size_t i;
    size_t n = 0U;

    for (i = 0U; i < engine->storage.tombstone_capacity; i++) {
        const dmp_reassembly_tombstone *tomb = &engine->storage.tombstones[i];
        if (stable_peer_eq(tomb->source.origin, origin) && tombstone_live(engine, tomb, now)) {
            n++;
        }
    }
    return n;
}

static int find_free_assembly(const dmp_reassembly *engine, size_t *out)
{
    size_t i;

    for (i = 0U; i < engine->storage.assembly_capacity; i++) {
        if (engine->storage.assemblies[i].live == 0U) {
            *out = i;
            return 1;
        }
    }
    return 0;
}

static int find_free_tombstone(const dmp_reassembly *engine, dmp_time_ms now, size_t *out)
{
    size_t i;

    for (i = 0U; i < engine->storage.tombstone_capacity; i++) {
        if (!tombstone_live(engine, &engine->storage.tombstones[i], now)) {
            *out = i;
            return 1;
        }
    }
    return 0;
}

static int find_free_completion(const dmp_reassembly *engine, dmp_message_origin origin,
                                dmp_time_ms now, uint32_t *out)
{
    size_t i;
    size_t claimed = 0U;
    uint32_t free_slot = 0U;

    for (i = 0U; i < engine->storage.data_completion_capacity; i++) {
        const dmp_reassembly_completion *completion = &engine->storage.data_completions[i];
        if (completion->live != 0U &&
            tombstone_live(engine, &engine->storage.tombstones[completion->tombstone_slot], now)) {
            const dmp_reassembly_tombstone *tomb =
                &engine->storage.tombstones[completion->tombstone_slot];
            claimed += (size_t)stable_peer_eq(tomb->source.origin, origin);
        } else if (free_slot == 0U) {
            free_slot = (uint32_t)i + 1U;
        }
    }
    if (free_slot == 0U || claimed >= engine->profile.data_completions_per_peer) {
        return 0;
    }
    *out = free_slot;
    return 1;
}

static void clear_completion(dmp_reassembly *engine, dmp_reassembly_tombstone *tomb)
{
    if (tomb->completion_slot != 0U) {
        dmp_reassembly_completion *completion =
            &engine->storage.data_completions[tomb->completion_slot - 1U];
        memset(completion, 0, sizeof *completion);
        tomb->completion_slot = 0U;
    }
}

static void sweep_completions(dmp_reassembly *engine, dmp_time_ms now)
{
    size_t i;

    for (i = 0U; i < engine->storage.data_completion_capacity; i++) {
        const dmp_reassembly_completion *completion = &engine->storage.data_completions[i];
        if (completion->live != 0U) {
            dmp_reassembly_tombstone *tomb = &engine->storage.tombstones[completion->tombstone_slot];
            if (!tombstone_live(engine, tomb, now)) {
                clear_completion(engine, tomb);
                memset(tomb, 0, sizeof *tomb);
            }
        }
    }
}

static int immutable_match(const dmp_reassembly_input *input, const dmp_header_fields *fields,
                           uint32_t service, uint32_t chunk, uint32_t total, dmp_bytes metadata)
{
    const dmp_header_fields *incoming = &input->frame->fields;
    dmp_bytes supplied = input->immutable_metadata;

    return (incoming->options & DMP_OPT_FRAG) != 0U && fields_match(fields, incoming) &&
           input->service_id == service && incoming->fragment.chunk_size == chunk &&
           incoming->fragment.total_size == total && metadata.size == supplied.size &&
           (metadata.size == 0U || memcmp(metadata.data, supplied.data, metadata.size) == 0);
}

static dmp_status retained_key(const dmp_reassembly *engine, dmp_message_key key,
                              const dmp_reassembly_input *input, dmp_time_ms now,
                              size_t *slot_index)
{
    const dmp_reassembly_tombstone *tomb;

    if (find_assembly(engine, key, input->context, slot_index)) {
        const dmp_reassembly_slot *slot = &engine->storage.assemblies[*slot_index];
        dmp_bytes metadata = {metadata_ptr_const(engine, *slot_index), slot->metadata_len};

        if (!immutable_match(input, &slot->fields, slot->service_id, slot->chunk_size,
                             slot->total_size, metadata)) {
            return DMP_MALFORMED;
        }
        return (slot->complete == 0U || slot->pending_acceptance != 0U) &&
                       dmp_deadline_reached(now, slot->deadline)
                   ? DMP_DEADLINE_EXPIRED : DMP_INCOMPLETE;
    }
    tomb = find_terminal(engine, key, input->context, now);
    if (tomb == NULL) {
        return DMP_OK;
    }
    if (tomb->state == DMP_REASSEMBLY_TOMBSTONE_COMPLETED_DATA) {
        const dmp_reassembly_completion *completion =
            &engine->storage.data_completions[tomb->completion_slot - 1U];
        dmp_bytes metadata = {completion->metadata, completion->metadata_len};

        return immutable_match(input, &completion->fields, completion->service_id,
                               completion->fields.fragment.chunk_size,
                               completion->fields.fragment.total_size, metadata)
                   ? DMP_DUPLICATE : DMP_MALFORMED;
    }
    return tomb->state == DMP_REASSEMBLY_TOMBSTONE_EXPIRED
               ? DMP_DEADLINE_EXPIRED : DMP_CANCELLED;
}

static dmp_status accept_existing(dmp_reassembly *engine, const fragment_admission *admission,
                                  const dmp_reassembly_input *input, dmp_time_ms now,
                                  dmp_reassembly_handle *completed)
{
    dmp_reassembly_slot *slot = &engine->storage.assemblies[admission->slot];
    uint32_t bit = fragment_bit(input->frame->fields.fragment.index);
    uint32_t all = fragment_mask(admission->count);

    if ((slot->received_bitmap & bit) != 0U) {
        /* R4: after a feedback opportunity, a later probe re-arms collection.
         * An already armed timer does not move. A complete transfer does not. */
        if (slot->complete == 0U) {
            note_collection(slot, &engine->profile, slot->service_id, now, 0);
        }
        return DMP_DUPLICATE;
    }
    memcpy(payload_ptr(engine, admission->slot) + admission->offset,
           input->plaintext.data, input->plaintext.size);
    slot->received_bitmap |= bit;
    if ((slot->received_bitmap & all) == all) {
        slot->complete = 1U;
        note_collection(slot, &engine->profile, slot->service_id, now, 1);
        completed->slot = (uint32_t)admission->slot;
        completed->generation = slot->generation;
        return DMP_OK;
    }
    note_collection(slot, &engine->profile, slot->service_id, now, 0);
    return DMP_INCOMPLETE;
}

static dmp_status plan_new(const dmp_reassembly *engine, const dmp_reassembly_input *input,
                           dmp_time_ms now, fragment_admission *admission)
{
    const dmp_header_fields *fields = &input->frame->fields;
    dmp_message_origin origin = admission->key.origin;
    dmp_status status;

    admission->completion = 0U;
    if (best_effort_data(fields)) {
        const dmp_data_policy *policy = &engine->profile.data[service_index(&engine->profile,
                                                                          input->service_id)];
        if (!policy->best_effort_fragmentation) {
            return DMP_UNSUPPORTED;
        }
        if (fields->fragment.total_size > policy->max_bytes) {
            return DMP_LIMIT_EXHAUSTED;
        }
        if (!find_free_completion(engine, origin, now, &admission->completion)) {
            return DMP_QUOTA_EXHAUSTED;
        }
    }
    if (count_origin_assemblies(engine, origin) >= engine->profile.assemblies_per_peer ||
        !find_free_assembly(engine, &admission->slot) ||
        count_origin_tombstones(engine, origin, now) >=
            engine->profile.assembly_tombstones_per_peer ||
        !find_free_tombstone(engine, now, &admission->tombstone)) {
        return DMP_QUOTA_EXHAUSTED;
    }
    status = dmp_deadline_after(now, engine->profile.assembly_ms, &admission->deadline);
    if (status != DMP_OK) {
        return status;
    }
    /* Once admitted, even the latest possible completion fits the time
     * representation. Successful finalization must not run out of horizon. */
    if (admission->completion != 0U &&
        UINT64_MAX - admission->deadline < engine->profile.data_completion_ms) {
        return DMP_LIMIT_EXHAUSTED;
    }
    if (engine->storage.identity->slots[input->context.slot].retained == UINT32_MAX) {
        return DMP_LIMIT_EXHAUSTED;
    }
    return dmp_generation_next(engine->storage.assemblies[admission->slot].generation,
                               &admission->generation);
}

static dmp_status accept_new(dmp_reassembly *engine, const fragment_admission *admission,
                             const dmp_reassembly_input *input, dmp_time_ms now)
{
    const dmp_header_fields *fields = &input->frame->fields;
    size_t slot_index = admission->slot;
    dmp_reassembly_slot *slot = &engine->storage.assemblies[slot_index];
    dmp_reassembly_tombstone *tomb = &engine->storage.tombstones[admission->tombstone];
    dmp_status status = dmp_identity_context_retain(engine->storage.identity, input->context);

    if (status != DMP_OK) {
        return status;
    }
    sweep_completions(engine, now);
    if (admission->completion != 0U) {
        dmp_reassembly_completion *completion =
            &engine->storage.data_completions[admission->completion - 1U];
        completion->tombstone_slot = (uint32_t)admission->tombstone;
        completion->live = 1U;
    }
    /* The new bitmap gates unread slices and metadata_len bounds the
     * copied metadata. Retirement wipes both full arena strides. */
    memset(slot, 0, sizeof *slot);
    memset(tomb, 0, sizeof *tomb);
    tomb->source = admission->key;
    tomb->context = input->context;
    tomb->completion_slot = admission->completion;
    tomb->state = DMP_REASSEMBLY_TOMBSTONE_RESERVED;
    slot->generation = admission->generation;
    slot->source = admission->key;
    slot->context = input->context;
    normalize_fields(fields, &slot->fields);
    slot->deadline = admission->deadline;
    slot->service_id = input->service_id;
    slot->chunk_size = fields->fragment.chunk_size;
    slot->total_size = fields->fragment.total_size;
    slot->tombstone_slot = (uint32_t)admission->tombstone;
    slot->metadata_len = (uint16_t)input->immutable_metadata.size;
    slot->live = 1U;
    if (input->immutable_metadata.size != 0U) {
        memcpy(metadata_ptr(engine, slot_index), input->immutable_metadata.data,
               input->immutable_metadata.size);
    }
    /* The establishing slice starts the absolute lifetime; it is not rejected
     * for the deadline it just created. One slice cannot finish a transfer. */
    memcpy(payload_ptr(engine, slot_index) + admission->offset,
           input->plaintext.data, input->plaintext.size);
    slot->received_bitmap = fragment_bit(fields->fragment.index);
    note_collection(slot, &engine->profile, slot->service_id, now, 0);
    return DMP_INCOMPLETE;
}

dmp_status dmp_reassembly_init(dmp_reassembly *engine, const dmp_reassembly_storage *storage,
                               const dmp_admitted_profile *profile, dmp_identity_table *identity)
{
    uint64_t completion_count;
    dmp_status status;

    if (engine == NULL) {
        return DMP_INVALID_ARGUMENT;
    }
    if (engine->initialized != 0U) {
        return DMP_INVALID_ARGUMENT;
    }
    if (storage == NULL || profile == NULL || identity == NULL || storage->profile != profile ||
        storage->identity != identity ||
        (identity->capacity != 0U && identity->slots == NULL)) {
        return DMP_INVALID_ARGUMENT;
    }
    if (profile->fragments < 2U || profile->fragments > 32U || profile->message_bytes == 0U ||
        profile->chunk_bytes == 0U || profile->encoded_mtu == 0U || max_core_mtu(profile) == 0U) {
        return DMP_INVALID_ARGUMENT;
    }
    if (storage->assembly_capacity < profile->assembly_slots ||
        storage->tombstone_capacity < profile->assembly_tombstone_slots) {
        return DMP_INVALID_ARGUMENT;
    }
    completion_count = (uint64_t)profile->peers * profile->data_completions_per_peer;
    if ((completion_count == 0U) != (profile->data_completion_ms == 0U) ||
        completion_count > profile->assembly_tombstone_slots ||
        completion_count > SIZE_MAX / sizeof *storage->data_completions ||
        (completion_count != 0U && (storage->data_completion_capacity < completion_count ||
                                   storage->data_completions == NULL))) {
        return DMP_INVALID_ARGUMENT;
    }
    status = check_minimum_capacity(profile->assembly_slots, profile->message_bytes,
                                    storage->payload_capacity);
    if (status != DMP_OK) {
        return status;
    }
    status = check_minimum_capacity(profile->assembly_slots,
                                    (uint32_t)DMP_REASSEMBLY_METADATA_BYTES,
                                    storage->metadata_capacity);
    if (status != DMP_OK) {
        return status;
    }
    status = require_array(profile->assembly_slots, storage->assemblies);
    if (status != DMP_OK) {
        return status;
    }
    status = require_array(profile->assembly_tombstone_slots, storage->tombstones);
    if (status != DMP_OK) {
        return status;
    }
    status = require_array((size_t)profile->assembly_slots * (size_t)profile->message_bytes,
                           storage->payloads);
    if (status != DMP_OK) {
        return status;
    }
    status = require_array((size_t)profile->assembly_slots * (size_t)DMP_REASSEMBLY_METADATA_BYTES,
                           storage->metadata);
    if (status != DMP_OK) {
        return status;
    }

    memset(engine, 0, sizeof *engine);
    engine->storage = *storage;
    engine->profile = *profile;
    engine->storage.profile = &engine->profile;
    engine->storage.identity = identity;
    /* Extra caller storage is retained on the byte spans but must not raise quotas. */
    engine->storage.assembly_capacity = profile->assembly_slots;
    engine->storage.tombstone_capacity = profile->assembly_tombstone_slots;
    engine->storage.data_completion_capacity = (size_t)completion_count;
    engine->generation = 1U;
    if (profile->assembly_slots != 0U) {
        memset(engine->storage.assemblies, 0,
               (size_t)profile->assembly_slots * sizeof *engine->storage.assemblies);
    }
    if (profile->assembly_tombstone_slots != 0U) {
        memset(engine->storage.tombstones, 0,
               (size_t)profile->assembly_tombstone_slots * sizeof *engine->storage.tombstones);
    }
    if (completion_count != 0U) {
        memset(engine->storage.data_completions, 0,
               (size_t)completion_count * sizeof *engine->storage.data_completions);
    }
    engine->initialized = 1U;
    return DMP_OK;
}

dmp_status dmp_reassembly_preflight(const dmp_reassembly *engine, dmp_message_key key,
                                    const dmp_reassembly_input *input, dmp_time_ms now)
{
    size_t slot_index = 0U;

    if (!ready(engine) || input == NULL || input->frame == NULL ||
        !dmp_bytes_valid(input->immutable_metadata) ||
        (input->frame->fields.options & DMP_OPT_SEQ) == 0U ||
        input->frame->fields.seq != key.seq) {
        return DMP_INVALID_ARGUMENT;
    }
    return retained_key(engine, key, input, now, &slot_index);
}

static dmp_status inspect_fragment(const dmp_reassembly *engine, const dmp_reassembly_input *input,
                                   dmp_time_ms now, fragment_admission *admission)
{
    const dmp_fragment_fields *fragment;
    dmp_status retained;
    dmp_status status;

    if (!ready(engine) || input == NULL || input->frame == NULL ||
        !dmp_bytes_valid(input->plaintext) || !dmp_bytes_valid(input->immutable_metadata)) {
        return DMP_INVALID_ARGUMENT;
    }
    if ((input->frame->fields.options & DMP_OPT_FRAG) == 0U) {
        return DMP_MALFORMED;
    }
    if (input->frame->frame.size != 0U && input->frame->frame.data == NULL) {
        return DMP_INVALID_ARGUMENT;
    }
    if (input->plaintext.size > max_core_mtu(&engine->profile) ||
        input->frame->frame.size > max_core_mtu(&engine->profile)) {
        return DMP_LIMIT_EXHAUSTED;
    }
    status = dmp_identity_source_key(input->frame, engine->storage.identity, input->context, now,
                                     &admission->key);
    if (status != DMP_OK) {
        return status;
    }
    status = check_service(engine, input);
    if (status != DMP_OK) {
        return status;
    }
    retained = retained_key(engine, admission->key, input, now, &admission->slot);
    if (retained != DMP_OK && retained != DMP_INCOMPLETE && retained != DMP_DUPLICATE) {
        return retained;
    }
    fragment = &input->frame->fields.fragment;
    status = slice_geometry(&engine->profile, fragment->index, fragment->chunk_size,
                            fragment->total_size, input->plaintext.size,
                            &admission->count, &admission->offset);
    if (status != DMP_OK) {
        return status;
    }
    if (retained == DMP_INCOMPLETE) {
        const dmp_reassembly_slot *slot = &engine->storage.assemblies[admission->slot];

        if ((slot->complete == 0U || slot->pending_acceptance != 0U) &&
            (slot->received_bitmap & fragment_bit(fragment->index)) != 0U &&
            memcmp(payload_ptr_const(engine, admission->slot) + admission->offset,
                   input->plaintext.data, input->plaintext.size) != 0) {
            return DMP_MALFORMED;
        }
    }
    if (retained != DMP_OK) {
        return retained;
    }
    if (input->immutable_metadata.size > (size_t)DMP_REASSEMBLY_METADATA_BYTES) {
        return DMP_LIMIT_EXHAUSTED;
    }
    return plan_new(engine, input, now, admission);
}

dmp_status dmp_reassembly_can_accept_fragment(const dmp_reassembly *engine,
                                             const dmp_reassembly_input *input,
                                             dmp_time_ms now)
{
    fragment_admission admission;
    dmp_status status = inspect_fragment(engine, input, now, &admission);

    return status == DMP_INCOMPLETE ? DMP_OK : status;
}

dmp_status dmp_reassembly_on_fragment(dmp_reassembly *engine, const dmp_reassembly_input *input,
                                      dmp_time_ms now, dmp_reassembly_handle *completed)
{
    fragment_admission admission;
    dmp_status status;

    if (completed == NULL) {
        return DMP_INVALID_ARGUMENT;
    }
    status = inspect_fragment(engine, input, now, &admission);
    if (status == DMP_INCOMPLETE) {
        return accept_existing(engine, &admission, input, now, completed);
    }
    if (status == DMP_OK) {
        return accept_new(engine, &admission, input, now);
    }
    return status == DMP_CANCELLED ? DMP_DUPLICATE : status;
}

static dmp_status retire_assembly(dmp_reassembly *engine, size_t slot_index,
                                  dmp_reassembly_tombstone_state fence, dmp_time_ms now)
{
    dmp_reassembly_slot *slot = &engine->storage.assemblies[slot_index];
    dmp_reassembly_tombstone *tomb;
    dmp_reassembly_completion *completion = NULL;
    dmp_time_ms completion_deadline = 0U;
    dmp_status status;

    if ((size_t)slot->tombstone_slot >= engine->storage.tombstone_capacity) {
        return DMP_INVALID_ARGUMENT;
    }
    tomb = &engine->storage.tombstones[slot->tombstone_slot];
    if (tomb->state != DMP_REASSEMBLY_TOMBSTONE_RESERVED ||
        !dmp_message_key_equal(tomb->source, slot->source) ||
        !dmp_identity_handle_equal(tomb->context, slot->context)) {
        return DMP_INVALID_ARGUMENT;
    }
    if (fence == DMP_REASSEMBLY_TOMBSTONE_COMPLETED_DATA) {
        if (tomb->completion_slot == 0U ||
            (size_t)tomb->completion_slot > engine->storage.data_completion_capacity) {
            return DMP_INVALID_ARGUMENT;
        }
        completion = &engine->storage.data_completions[tomb->completion_slot - 1U];
        status = dmp_deadline_after(now, engine->profile.data_completion_ms, &completion_deadline);
        if (status != DMP_OK) {
            return status;
        }
    }
    status = dmp_identity_context_release(engine->storage.identity, slot->context);
    if (status != DMP_OK) {
        return status;
    }
    if (completion != NULL) {
        completion->fields = slot->fields;
        completion->fields.fragment.chunk_size = slot->chunk_size;
        completion->fields.fragment.total_size = slot->total_size;
        completion->deadline = completion_deadline;
        completion->service_id = slot->service_id;
        completion->metadata_len = slot->metadata_len;
        memcpy(completion->metadata, metadata_ptr_const(engine, slot_index), slot->metadata_len);
    } else {
        clear_completion(engine, tomb);
    }
    if (fence == DMP_REASSEMBLY_TOMBSTONE_UNUSED) {
        memset(tomb, 0, sizeof *tomb);
    } else {
        tomb->state = (uint8_t)fence;
    }
    memset(payload_ptr(engine, slot_index), 0, engine->profile.message_bytes);
    memset(metadata_ptr(engine, slot_index), 0, (size_t)DMP_REASSEMBLY_METADATA_BYTES);
    clear_assembly(slot);
    return DMP_OK;
}

dmp_status dmp_reassembly_poll(dmp_reassembly *engine, dmp_time_ms now, size_t *expired_count)
{
    size_t i;
    size_t expired = 0U;

    if (!ready(engine) || expired_count == NULL) {
        return DMP_INVALID_ARGUMENT;
    }
    sweep_completions(engine, now);
    for (i = 0U; i < engine->storage.assembly_capacity; i++) {
        dmp_reassembly_slot *slot = &engine->storage.assemblies[i];
        uint32_t missing;

        if (slot->live == 0U || slot->complete != 0U || slot->collection_armed == 0U ||
            dmp_deadline_reached(now, slot->deadline) ||
            !dmp_deadline_reached(now, slot->collection_due)) {
            continue;
        }
        slot->collection_armed = 0U;
        missing = missing_mask(slot);
        if (missing == 0U || slot->status_count >= engine->profile.max_status) {
            continue;
        }
        slot->status_count++;
        slot->status_mask = missing;
        slot->status_expected = 1U;
    }
    for (i = 0U; i < engine->storage.assembly_capacity; i++) {
        dmp_reassembly_slot *slot = &engine->storage.assemblies[i];
        dmp_status status;

        if (slot->live == 0U || (slot->complete != 0U && slot->pending_acceptance == 0U) ||
            !dmp_deadline_reached(now, slot->deadline)) {
            continue;
        }
        status = retire_assembly(engine, i, DMP_REASSEMBLY_TOMBSTONE_EXPIRED, now);
        if (status != DMP_OK) {
            return status;
        }
        expired++;
    }
    *expired_count = expired;
    return DMP_OK;
}

static const dmp_reassembly_slot *complete_slot(const dmp_reassembly *engine,
                                                dmp_reassembly_handle handle)
{
    const dmp_reassembly_slot *slot;

    if (!ready(engine) || handle.generation == 0U ||
        (size_t)handle.slot >= engine->storage.assembly_capacity) {
        return NULL;
    }
    slot = &engine->storage.assemblies[handle.slot];
    if (slot->live == 0U || slot->complete == 0U || slot->generation != handle.generation) {
        return NULL;
    }
    return slot;
}

dmp_status dmp_reassembly_defer_acceptance(dmp_reassembly *engine,
                                         dmp_reassembly_handle handle)
{
    if (complete_slot(engine, handle) == NULL) {
        return DMP_STALE_HANDLE;
    }
    engine->storage.assemblies[handle.slot].pending_acceptance = 1U;
    return DMP_OK;
}

dmp_status dmp_reassembly_get(const dmp_reassembly *engine, dmp_reassembly_handle handle,
                              dmp_reassembly_message *out)
{
    const dmp_reassembly_slot *slot = complete_slot(engine, handle);
    dmp_reassembly_message message;

    if (!ready(engine) || out == NULL) {
        return DMP_INVALID_ARGUMENT;
    }
    if (slot == NULL) {
        return DMP_STALE_HANDLE;
    }
    memset(&message, 0, sizeof message);
    message.source = slot->source;
    message.context = slot->context;
    message.service_id = slot->service_id;
    message.fields = slot->fields;
    message.payload.data = payload_ptr_const(engine, handle.slot);
    message.payload.size = slot->total_size;
    message.immutable_metadata.data = metadata_ptr_const(engine, handle.slot);
    message.immutable_metadata.size = slot->metadata_len;
    *out = message;
    return DMP_OK;
}

dmp_status dmp_reassembly_release(dmp_reassembly *engine, dmp_reassembly_handle handle)
{
    const dmp_reassembly_slot *slot = complete_slot(engine, handle);

    if (!ready(engine)) {
        return DMP_INVALID_ARGUMENT;
    }
    if (slot == NULL) {
        return DMP_STALE_HANDLE;
    }
    if (best_effort_data(&slot->fields)) {
        return DMP_INVALID_ARGUMENT;
    }
    return retire_assembly(engine, handle.slot, DMP_REASSEMBLY_TOMBSTONE_UNUSED, 0U);
}

dmp_status dmp_reassembly_finish_data(dmp_reassembly *engine, dmp_reassembly_handle handle,
                                     dmp_time_ms now)
{
    const dmp_reassembly_slot *slot = complete_slot(engine, handle);
    dmp_reassembly_tombstone_state fence;

    if (!ready(engine)) {
        return DMP_INVALID_ARGUMENT;
    }
    if (slot == NULL) {
        return DMP_STALE_HANDLE;
    }
    if (slot->fields.type != DMP_TYPE_DATA) {
        return DMP_INVALID_ARGUMENT;
    }
    fence = best_effort_data(&slot->fields) ? DMP_REASSEMBLY_TOMBSTONE_COMPLETED_DATA
                                          : DMP_REASSEMBLY_TOMBSTONE_UNUSED;
    return retire_assembly(engine, handle.slot, fence, now);
}

dmp_status dmp_reassembly_reject(dmp_reassembly *engine, dmp_reassembly_handle handle)
{
    if (!ready(engine)) {
        return DMP_INVALID_ARGUMENT;
    }
    if (complete_slot(engine, handle) == NULL) {
        return DMP_STALE_HANDLE;
    }
    return retire_assembly(engine, handle.slot, DMP_REASSEMBLY_TOMBSTONE_REJECTED, 0U);
}

dmp_status dmp_reassembly_context_retired(dmp_reassembly *engine, dmp_identity_handle context)
{
    dmp_identity_table *table;
    dmp_identity_slot *id;
    size_t i;

    if (!ready(engine)) {
        return DMP_INVALID_ARGUMENT;
    }
    table = engine->storage.identity;
    if (table == NULL || (table->capacity != 0U && table->slots == NULL)) {
        return DMP_INVALID_ARGUMENT;
    }
    if (context.generation == 0U || (size_t)context.slot >= table->capacity) {
        return DMP_STALE_HANDLE;
    }
    id = &table->slots[context.slot];
    if (id->generation != context.generation) {
        return DMP_STALE_HANDLE;
    }
    if (id->state != DMP_IDENTITY_SLOT_UNUSED) {
        return DMP_CONTEXT_REQUIRED;
    }
    for (i = 0U; i < engine->storage.tombstone_capacity; i++) {
        dmp_reassembly_tombstone *tomb = &engine->storage.tombstones[i];
        if ((tomb->state == DMP_REASSEMBLY_TOMBSTONE_EXPIRED ||
             tomb->state == DMP_REASSEMBLY_TOMBSTONE_REJECTED ||
             tomb->state == DMP_REASSEMBLY_TOMBSTONE_COMPLETED_DATA) &&
            dmp_identity_handle_equal(tomb->context, context)) {
            clear_completion(engine, tomb);
            memset(tomb, 0, sizeof *tomb);
        }
    }
    return DMP_OK;
}
