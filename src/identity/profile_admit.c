#include "dmp/identity.h"

#include "../core/byte_span.h"

#include <stddef.h>
#include <string.h>

/* Typed admission. Derived byte lengths, each checked for uint32 overflow:
 * sender_slots * message_bytes, result_slots * message_bytes, message_bytes,
 * history_slots * DMP_MAX_HEADER_BYTES, correlation_slots * DMP_MAX_HEADER_BYTES,
 * adapter_slots * encoded_mtu, assembly_slots * message_bytes,
 * assembly_slots * DMP_MAX_HEADER_BYTES.
 * peers * assembly_tombstones_per_peer is the tombstone-slot product.
 * The control reserve matches dmp_reliability_init: min(control_slots,
 * adapter_slots) must be non-zero and adapter_slots must be strictly greater.
 * It is the same rule, not a stricter one. */

static int product_fits(uint32_t left, uint32_t right)
{
    return ((uint64_t)left * (uint64_t)right) <= 0xFFFFFFFFULL;
}

static int service_selected(const dmp_config *in)
{
    return in->default_service == in->service_id[0] ||
           in->default_service == in->service_id[1];
}

/* Same branch as reliability control_reserve. Do not tighten it. */
static uint32_t control_reserve(const dmp_config *in)
{
    if (in->control_slots < in->adapter_slots) {
        return in->control_slots;
    }
    return in->adapter_slots;
}

static int add_u32(uint32_t left, uint32_t right, uint32_t *out)
{
    if (left > 0xFFFFFFFFU - right) {
        return 0;
    }
    *out = left + right;
    return 1;
}

/* R3 and main §11.1 only. The test-manifest symmetric max() is a profile
 * choice, not an extra admission limit. Retry-all is not checked here. */
static dmp_status admit_selective(const dmp_config *in)
{
    uint32_t twice;
    uint32_t floor;
    uint32_t life;
    uint32_t cover;
    int selective;

    selective = in->recovery[0] == DMP_PROFILE_RECOVERY_SELECTIVE32 ||
                in->recovery[1] == DMP_PROFILE_RECOVERY_SELECTIVE32;
    if (!selective) {
        return DMP_OK;
    }
    if (in->fragments < 2U || in->burst_span_ms == 0U || in->forward_delay_ms == 0U ||
        in->return_delay_ms == 0U || in->feedback_guard_ms == 0U ||
        in->feedback_delay_ms == 0U || in->record_margin_ms == 0U || in->max_probes == 0U ||
        in->max_status == 0U || in->max_bursts == 0U || in->return_mtu == 0U ||
        in->max_probes > in->max_bursts - 1U) {
        return DMP_UNSUPPORTED;
    }
    if (!add_u32(in->forward_delay_ms, in->forward_delay_ms, &twice) ||
        !add_u32(twice, in->burst_span_ms, &floor) ||
        !add_u32(floor, in->feedback_guard_ms, &floor) ||
        !add_u32(floor, in->feedback_delay_ms, &floor) ||
        !add_u32(floor, in->return_delay_ms, &floor) ||
        !add_u32(in->send_horizon_ms, in->forward_delay_ms, &life) ||
        !add_u32(life, in->record_margin_ms, &life) ||
        !add_u32(in->collect_ms, in->record_margin_ms, &cover)) {
        return DMP_INVALID_ARGUMENT;
    }
    if (in->response_timeout_ms < floor || in->assembly_ms < life || in->assembly_ms < cover) {
        return DMP_UNSUPPORTED;
    }
    return DMP_OK;
}

static dmp_status admit_freshness(const dmp_config *in)
{
    const uint8_t allowed = (uint8_t)((1U << DMP_PROFILE_SERVICE_COUNT) - 1U);

    if ((in->freshness_required_mask & (uint8_t)~allowed) != 0U) {
        return DMP_UNSUPPORTED;
    }
    if (in->freshness_required_mask == 0U) {
        return in->freshness_lease_ms == 0U && in->freshness_grant_delivery_age_ms == 0U &&
                       in->freshness_tokens_per_association == 0U &&
                       in->freshness_tokens_per_principal == 0U &&
                       in->freshness_grant_requests_per_pair == 0U &&
                       in->freshness_token_record_ms == 0U &&
                       in->freshness_grant_result_ms == 0U
                   ? DMP_OK
                   : DMP_UNSUPPORTED;
    }
    if (in->freshness_lease_ms == 0U || in->freshness_lease_ms > 60000U ||
        in->freshness_grant_delivery_age_ms > in->freshness_lease_ms ||
        in->freshness_grant_requests_per_pair == 0U ||
        in->freshness_grant_requests_per_pair > in->freshness_tokens_per_association ||
        in->freshness_tokens_per_association > in->freshness_tokens_per_principal ||
        in->freshness_token_record_ms < in->freshness_lease_ms ||
        in->freshness_grant_result_ms == 0U ||
        in->freshness_grant_result_ms > in->result_cache_ms) {
        return DMP_UNSUPPORTED;
    }
    return DMP_OK;
}

static dmp_status admit_data(const dmp_config *in)
{
    uint32_t i;
    size_t mtu = in->forward_mtu < in->return_mtu ? in->forward_mtu : in->return_mtu;
    size_t origin_width = dmp_uleb_width(in->node_id[0] > in->node_id[1] ?
                                         in->node_id[0] : in->node_id[1]);
    size_t context = 2U + dmp_uleb_width(in->namespace_id) + 8U;
    size_t route = in->origin_route ? 1U + 2U * origin_width : 0U;
    size_t base = in->security_mode == DMP_PROFILE_SECURITY_NONE ?
        9U + 4U + route + context + (in->origin_route ? 0U : 2U + origin_width) :
        18U + 16U + (in->origin_route ? route + context : 0U);
    uint32_t max_delay = in->forward_delay_ms > in->return_delay_ms ?
                         in->forward_delay_ms : in->return_delay_ms;
    bool enabled = false;
    bool best_effort = false;
    bool best_effort_fragments = false;
    for (i = 0U; i < DMP_PROFILE_SERVICE_COUNT; i++) {
        const dmp_data_policy *service = &in->data[i];
        bool has_best_effort = (service->modes & DMP_DATA_BEST_EFFORT) != 0U;
        size_t overhead = base;
        if ((service->modes & ~(DMP_DATA_BEST_EFFORT | DMP_DATA_ACKNOWLEDGED)) != 0U ||
            service->max_bytes > in->message_bytes ||
            (service->modes == 0U && (service->max_bytes != 0U || service->validate)) ||
            (service->best_effort_fragmentation && !has_best_effort)) {
            return DMP_UNSUPPORTED;
        }
        if (service->modes != 0U && (in->freshness_required_mask & (1U << i)) != 0U) {
            uint64_t final_admission = (uint64_t)in->freshness_grant_delivery_age_ms +
                                       in->queue_ms + in->send_horizon_ms + max_delay +
                                       service->processing_ms;
            if (service->modes != DMP_DATA_ACKNOWLEDGED ||
                final_admission >= in->freshness_lease_ms) {
                return DMP_UNSUPPORTED;
            }
        }
        if (service->modes != 0U) {
            if (in->service_id[i] != in->default_service) {
                overhead += 2U + dmp_uleb_width(in->service_id[i]);
            }
            if ((in->freshness_required_mask & (1U << i)) != 0U) {
                overhead += 18U;
            }
            if (overhead > mtu) {
                return DMP_UNSUPPORTED;
            }
            if (service->max_bytes > mtu - overhead) {
                uint32_t count = 1U + (service->max_bytes - 1U) / in->chunk_bytes;
                overhead += dmp_uleb_width(count - 1U) + dmp_uleb_width(in->chunk_bytes) +
                            dmp_uleb_width(service->max_bytes);
                if ((has_best_effort && !service->best_effort_fragmentation) ||
                    count < 2U || count > in->fragments || overhead > mtu ||
                    in->chunk_bytes > mtu - overhead) {
                    return DMP_UNSUPPORTED;
                }
            }
        }
        enabled |= service->modes != 0U;
        best_effort |= has_best_effort;
        best_effort_fragments |= service->best_effort_fragmentation;
    }
    if (enabled && (in->forward_mtu == 0U || in->return_mtu == 0U ||
                    in->data_settle_ms == 0U)) {
        return DMP_UNSUPPORTED;
    }
    if (best_effort && (in->data_local_lifetime_ms == 0U || in->data_local_attempts == 0U)) {
        return DMP_UNSUPPORTED;
    }
    if (!best_effort_fragments) {
        return in->data_completion_ms == 0U && in->data_completions_per_peer == 0U ?
               DMP_OK : DMP_UNSUPPORTED;
    }
    if (in->fragments < 2U || in->data_completions_per_peer < in->assemblies_per_peer ||
        in->data_completions_per_peer > in->assembly_tombstones_per_peer ||
        (uint64_t)in->data_completion_ms < (uint64_t)in->data_local_lifetime_ms +
                                         max_delay + in->record_margin_ms) {
        return DMP_UNSUPPORTED;
    }
    return DMP_OK;
}

dmp_status dmp_config_admit(const dmp_config *in, dmp_admitted_profile *out)
{
    uint64_t tombstones;
    uint64_t assemblies;
    dmp_config admitted;

    if (in == NULL || out == NULL || (const void *)in == (const void *)out) {
        return DMP_INVALID_ARGUMENT;
    }
#if defined(DMP_ENDPOINT_NONE_ONLY)
    if (in->security_mode != DMP_PROFILE_SECURITY_NONE || in->freshness_required_mask != 0U) {
        return DMP_UNSUPPORTED;
    }
#endif
    if (in->message_bytes == 0U || in->chunk_bytes == 0U || in->encoded_mtu == 0U ||
        in->fragments == 0U || in->fragments > 32U) {
        return DMP_INVALID_ARGUMENT;
    }
    tombstones = (uint64_t)in->peers * (uint64_t)in->assembly_tombstones_per_peer;
    assemblies = (uint64_t)in->peers * (uint64_t)in->assemblies_per_peer;
    if (!product_fits(in->sender_slots, in->message_bytes) ||
        !product_fits(in->result_slots, in->message_bytes) ||
        !product_fits(in->history_slots, (uint32_t)DMP_MAX_HEADER_BYTES) ||
        !product_fits(in->correlation_slots, (uint32_t)DMP_MAX_HEADER_BYTES) ||
        !product_fits(in->adapter_slots, in->encoded_mtu) ||
        !product_fits(in->assembly_slots, in->message_bytes) ||
        !product_fits(in->assembly_slots, (uint32_t)DMP_MAX_HEADER_BYTES) ||
        tombstones > 0xFFFFFFFFULL || assemblies > 0xFFFFFFFFULL) {
        return DMP_INVALID_ARGUMENT;
    }
    if (in->default_service == 0U || !service_selected(in) ||
        in->service_id[0] == in->service_id[1] || in->chunk_bytes >= in->message_bytes ||
        (in->security_mode != DMP_PROFILE_SECURITY_NONE &&
         in->security_mode != DMP_PROFILE_SECURITY_SEC1) || in->peers == 0U ||
        (in->security_mode == DMP_PROFILE_SECURITY_SEC1 &&
         in->peers > DMP_PROFILE_SECURE_MAX_PEERS) ||
        in->operations_per_service == 0U ||
        in->operations_per_service > DMP_PROFILE_MAX_OPERATIONS_PER_SERVICE ||
        in->assemblies_per_peer == 0U ||
        in->assemblies_per_peer > DMP_PROFILE_MAX_ASSEMBLIES_PER_PEER ||
        in->assembly_tombstones_per_peer > DMP_PROFILE_MAX_TOMBSTONES_PER_PEER ||
        in->assembly_tombstones_per_peer < in->assemblies_per_peer ||
        (uint64_t)in->assembly_slots < assemblies ||
        (uint64_t)in->assembly_tombstone_slots < tombstones) {
        return DMP_UNSUPPORTED;
    }
    {
        uint32_t reserve = control_reserve(in);
        if (reserve == 0U || in->adapter_slots <= reserve) {
            return DMP_UNSUPPORTED;
        }
    }
    {
        dmp_status selective = admit_selective(in);
        if (selective != DMP_OK) {
            return selective;
        }
    }
    {
        dmp_status freshness = admit_freshness(in);
        if (freshness != DMP_OK) {
            return freshness;
        }
    }
    {
        dmp_status data = admit_data(in);
        if (data != DMP_OK) {
            return data;
        }
    }
    /* TO_NODE is the only origin route this core emits. TTL 0 stays legal
     * on that route: a relay refuses to forward it, and the destination may
     * still consume the frame. */
    if (in->origin_route > 1U || (in->origin_route == 0U && in->origin_ttl != 0U)) {
        return DMP_UNSUPPORTED;
    }
    if (in->origin_ttl > 15U) {
        return DMP_INVALID_ARGUMENT;
    }
    admitted = *in;
    *out = admitted;
    return DMP_OK;
}

bool dmp_config_equal(const dmp_config *left, const dmp_config *right)
{
    /* Each entry names an exact-width unsigned member without padding bits. */
    _Static_assert(sizeof(dmp_config) <= UINT16_MAX, "profile field offsets must fit in uint16_t");
#define U32_OFFSET(field) ((uint16_t)offsetof(dmp_config, field))
    static const uint16_t scalar_offsets[] = {
        U32_OFFSET(namespace_id),
        U32_OFFSET(default_service),
        U32_OFFSET(freshness_lease_ms),
        U32_OFFSET(freshness_grant_delivery_age_ms),
        U32_OFFSET(freshness_tokens_per_association),
        U32_OFFSET(freshness_tokens_per_principal),
        U32_OFFSET(freshness_grant_requests_per_pair),
        U32_OFFSET(freshness_token_record_ms),
        U32_OFFSET(freshness_grant_result_ms),
        U32_OFFSET(peers),
        U32_OFFSET(operations_per_service),
        U32_OFFSET(assemblies_per_peer),
        U32_OFFSET(assembly_tombstones_per_peer),
        U32_OFFSET(data_completions_per_peer),
        U32_OFFSET(data_local_attempts),
        U32_OFFSET(sender_slots),
        U32_OFFSET(assembly_slots),
        U32_OFFSET(assembly_tombstone_slots),
        U32_OFFSET(result_slots),
        U32_OFFSET(history_slots),
        U32_OFFSET(correlation_slots),
        U32_OFFSET(adapter_slots),
        U32_OFFSET(application_queue_slots),
        U32_OFFSET(control_slots),
        U32_OFFSET(message_bytes),
        U32_OFFSET(fragments),
        U32_OFFSET(chunk_bytes),
        U32_OFFSET(encoded_mtu),
        U32_OFFSET(frame_tx_ms),
        U32_OFFSET(forward_mtu),
        U32_OFFSET(return_mtu),
        U32_OFFSET(queue_ms),
        U32_OFFSET(response_timeout_ms),
        U32_OFFSET(jitter_ms),
        U32_OFFSET(send_horizon_ms),
        U32_OFFSET(max_bursts),
        U32_OFFSET(receipt_delay_ms),
        U32_OFFSET(receipt_limit),
        U32_OFFSET(receipt_repeat_gap_ms),
        U32_OFFSET(dedup_ms),
        U32_OFFSET(rejection_ms),
        U32_OFFSET(result_cache_ms),
        U32_OFFSET(result_deadline_ms),
        U32_OFFSET(correlation_ms),
        U32_OFFSET(tombstone_ms),
        U32_OFFSET(late_result_ms),
        U32_OFFSET(collect_ms),
        U32_OFFSET(assembly_ms),
        U32_OFFSET(data_local_lifetime_ms),
        U32_OFFSET(data_completion_ms),
        U32_OFFSET(data_settle_ms),
        U32_OFFSET(burst_span_ms),
        U32_OFFSET(forward_delay_ms),
        U32_OFFSET(return_delay_ms),
        U32_OFFSET(feedback_guard_ms),
        U32_OFFSET(feedback_delay_ms),
        U32_OFFSET(max_probes),
        U32_OFFSET(max_status),
        U32_OFFSET(record_margin_ms),
    };
#undef U32_OFFSET
    const unsigned char *left_bytes = (const unsigned char *)left;
    const unsigned char *right_bytes = (const unsigned char *)right;
    size_t i;

    if (left == NULL || right == NULL ||
        memcmp(left->sha256, right->sha256, sizeof left->sha256) != 0) {
        return false;
    }
    for (i = 0U; i < DMP_PROFILE_NODE_COUNT; i++) {
        if (left->node_id[i] != right->node_id[i]) {
            return false;
        }
    }
    for (i = 0U; i < DMP_PROFILE_SERVICE_COUNT; i++) {
        const dmp_data_policy *a = &left->data[i];
        const dmp_data_policy *b = &right->data[i];
        if (left->service_id[i] != right->service_id[i] || left->recovery[i] != right->recovery[i] ||
            a->max_bytes != b->max_bytes || a->processing_ms != b->processing_ms ||
            a->modes != b->modes || a->best_effort_fragmentation != b->best_effort_fragmentation ||
            a->validate != b->validate) {
            return false;
        }
    }
    for (i = 0U; i < sizeof scalar_offsets / sizeof scalar_offsets[0]; i++) {
        const size_t offset = scalar_offsets[i];
        if (memcmp(left_bytes + offset, right_bytes + offset, sizeof(uint32_t)) != 0) {
            return false;
        }
    }
    return left->security_mode == right->security_mode &&
           left->freshness_required_mask == right->freshness_required_mask &&
           left->tx_borrow == right->tx_borrow &&
           left->synchronous_completion == right->synchronous_completion &&
           left->origin_route == right->origin_route && left->origin_ttl == right->origin_ttl;
}
