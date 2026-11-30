#include "dmp/core.h"
#include "dmp/endpoint.h"
#include "dmp/integrity.h"
#include "sample1_endpoint.h"

#include <stdio.h>
#include <string.h>

#define CHECK(condition)                                                        \
    do {                                                                        \
        if (!(condition)) {                                                     \
            (void)fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__,     \
                          __LINE__, #condition);                                \
            return 1;                                                           \
        }                                                                       \
    } while (0)

enum {
    MAX_PEERS = 16,
    MESSAGE_BYTES = 1024,
    ENCODED_MTU = 263,
    SENDER_SLOTS = 4,
    RESULT_SLOTS = 4,
    HISTORY_SLOTS = 8,
    CORRELATION_SLOTS = 4,
    ADAPTER_SLOTS = 3,
    TOMBSTONES_PER_PEER = 1
};

typedef struct {
    dmp_endpoint endpoint;
    dmp_endpoint_peer_state peers[MAX_PEERS];
    dmp_endpoint_grant grants[2U * (MAX_PEERS + 1U)];
    dmp_reassembly_completion completed_data[MAX_PEERS];
    dmp_identity_slot identities[MAX_PEERS * 2];
    dmp_reliability_sender_slot senders[SENDER_SLOTS];
    uint8_t sender_payload[SENDER_SLOTS * MESSAGE_BYTES];
    dmp_reliability_result_slot results[RESULT_SLOTS];
    uint8_t result_payload[RESULT_SLOTS * MESSAGE_BYTES];
    dmp_reliability_history_slot history[HISTORY_SLOTS];
    dmp_reliability_correlation_slot correlations[CORRELATION_SLOTS];
    uint8_t history_metadata[HISTORY_SLOTS * DMP_MAX_HEADER_BYTES];
    uint8_t correlation_metadata[CORRELATION_SLOTS * DMP_MAX_HEADER_BYTES];
    dmp_reliability_adapter_slot adapters[ADAPTER_SLOTS];
    uint8_t frames[ADAPTER_SLOTS * ENCODED_MTU];
    dmp_reassembly_slot assemblies[MAX_PEERS];
    dmp_reassembly_tombstone tombstones[MAX_PEERS];
    uint8_t assembly_payload[MAX_PEERS * MESSAGE_BYTES];
    uint8_t assembly_metadata[MAX_PEERS * DMP_MAX_HEADER_BYTES];
    uint8_t fragment_message[MAX_PEERS * MESSAGE_BYTES];
    uint8_t fragment_frame[ENCODED_MTU];
    dmp_admitted_profile profile;
    dmp_transport transport;
} fixture;

static uint32_t tx_attempts[MAX_PEERS];
static uint32_t tx_accepted[MAX_PEERS];
static uint32_t rx_telemetry[MAX_PEERS];
static dmp_time_ms tx_now;

static dmp_status discard_submit(void *user, const dmp_tx_submission *submission)
{
    (void)user;
    uint32_t crc = 0U;
    size_t index;
    dmp_frame_view decoded;
    dmp_core_limits limits = {ENCODED_MTU, MESSAGE_BYTES, 16U};
    if (submission == NULL || submission->frame.data == NULL ||
        submission->frame.size < 4U || submission->peer.slot >= MAX_PEERS ||
        submission->complete == NULL) {
        return DMP_INVALID_ARGUMENT;
    }
    if (dmp_crc32c((dmp_bytes){submission->frame.data,
                               submission->frame.size - 4U}, &crc) != DMP_OK) {
        return DMP_INVALID_ARGUMENT;
    }
    index = submission->frame.size - 4U;
    if (submission->frame.data[index] != (uint8_t)crc ||
        submission->frame.data[index + 1U] != (uint8_t)(crc >> 8U) ||
        submission->frame.data[index + 2U] != (uint8_t)(crc >> 16U) ||
        submission->frame.data[index + 3U] != (uint8_t)(crc >> 24U)) {
        return DMP_INVALID_ARGUMENT;
    }
    if (dmp_core_parse(submission->frame, &limits, &decoded).status != DMP_OK ||
        decoded.fields.integrity != 1U ||
        (decoded.fields.type != DMP_TYPE_REQ && decoded.fields.type != DMP_TYPE_DATA)) {
        return DMP_INVALID_ARGUMENT;
    }
    tx_attempts[submission->peer.slot]++;
    if (submission->peer.slot == 0U) {
        return DMP_BUSY;
    }
    tx_accepted[submission->peer.slot]++;
    submission->complete(submission->owner, submission->token,
                         DMP_TX_TRANSMITTED, tx_now);
    return DMP_OK;
}

static dmp_status discard_cancel(void *user, dmp_tx_token token)
{
    (void)user;
    (void)token;
    return DMP_OK;
}

static dmp_status hold_submit(void *user, const dmp_tx_submission *submission)
{
    dmp_tx_submission *held = user;
    if (held->complete != NULL) {
        return DMP_BUSY;
    }
    *held = *submission;
    return DMP_OK;
}

static void discard_notice(void *user, const dmp_endpoint_notice *notice)
{
    (void)user;
    if (notice != NULL && (notice->event == DMP_ENDPOINT_DATA && notice->service_id == 1U) &&
        notice->peer.slot < MAX_PEERS) {
        rx_telemetry[notice->peer.slot]++;
    }
}

static void make_profile(dmp_config *profile, uint32_t peers)
{
    (void)memset(profile, 0, sizeof *profile);
    profile->namespace_id = 1U;
    profile->node_id[0] = 10U;
    profile->node_id[1] = 20U;
    profile->default_service = 1U;
    profile->service_id[0] = 1U;
    profile->service_id[1] = 2U;
    profile->data[0] = (dmp_data_policy){.max_bytes = 16U,
                                         .modes = DMP_DATA_BEST_EFFORT};
    profile->data[1] = (dmp_data_policy){.max_bytes = MESSAGE_BYTES,
                                         .modes = DMP_DATA_ACKNOWLEDGED};
    profile->data_local_attempts = 2U;
    profile->data_local_lifetime_ms = 1088U;
    profile->data_settle_ms = 90U;
    profile->data[1].modes |= DMP_DATA_BEST_EFFORT;
    profile->data[1].best_effort_fragmentation = true;
    profile->data_completions_per_peer = 1U;
    profile->data_completion_ms = 1113U;
    profile->recovery[0] = DMP_PROFILE_RECOVERY_RETRY_ALL;
    profile->recovery[1] = DMP_PROFILE_RECOVERY_RETRY_ALL;
    profile->security_mode = DMP_PROFILE_SECURITY_NONE;
    profile->peers = peers;
    profile->operations_per_service = peers;
    profile->assemblies_per_peer = 1U;
    profile->assembly_tombstones_per_peer = TOMBSTONES_PER_PEER;
    profile->sender_slots = SENDER_SLOTS;
    profile->assembly_slots = peers;
    profile->assembly_tombstone_slots = peers * TOMBSTONES_PER_PEER;
    profile->result_slots = RESULT_SLOTS;
    profile->history_slots = HISTORY_SLOTS;
    profile->correlation_slots = CORRELATION_SLOTS;
    profile->adapter_slots = ADAPTER_SLOTS;
    profile->application_queue_slots = 2U;
    profile->control_slots = 2U;
    profile->message_bytes = MESSAGE_BYTES;
    profile->fragments = 16U;
    profile->chunk_bytes = 64U;
    profile->encoded_mtu = ENCODED_MTU;
    profile->frame_tx_ms = 1U;
    profile->forward_mtu = 256U;
    profile->return_mtu = 256U;
    profile->forward_delay_ms = 20U;
    profile->return_delay_ms = 20U;
    profile->record_margin_ms = 5U;
    profile->queue_ms = 64U;
    profile->response_timeout_ms = 1280U;
    profile->send_horizon_ms = 5632U;
    profile->max_bursts = 3U;
    profile->receipt_delay_ms = 110U;
    profile->receipt_limit = 3U;
    profile->dedup_ms = 6000U;
    profile->rejection_ms = 6000U;
    profile->result_cache_ms = 6000U;
    profile->result_deadline_ms = 12000U;
    profile->correlation_ms = 12288U;
    profile->tombstone_ms = 12288U;
    profile->late_result_ms = 64U;
    profile->collect_ms = 5652U;
    profile->assembly_ms = 5657U;
    profile->tx_borrow = true;
    profile->synchronous_completion = true;
}

static dmp_identity_context_config context_for(uint32_t peer_origin)
{
    dmp_identity_context_config context;
    (void)memset(&context, 0, sizeof context);
    context.local.namespace_id = 1U;
    context.local.origin_id = 10U;
    context.local.epoch = 7U;
    context.peer.namespace_id = 1U;
    context.peer.origin_id = peer_origin;
    context.peer.epoch = 1000U + peer_origin;
    context.security = 0U;
    return context;
}

static int boot_with_ports(fixture *f, uint32_t peers, dmp_transport transport,
                           dmp_endpoint_notice_fn notice, void *notice_user)
{
    dmp_config input;
    dmp_endpoint_storage storage;
    dmp_identity_context_config initial = context_for(20U);
    (void)memset(f, 0, sizeof *f);
    make_profile(&input, peers);
    input.synchronous_completion = transport.caps.synchronous_completion;
    CHECK(dmp_config_admit(&input, &f->profile) == DMP_OK);
    f->transport = transport;
    (void)memset(&storage, 0, sizeof storage);
    storage.profile = &f->profile;
    storage.framing_mode = DMP_ENDPOINT_FRAMING_PACKET;
    storage.peer_states = f->peers;
    storage.peer_state_capacity = peers;
    storage.identity_slots = f->identities;
    storage.identity_capacity = peers * 2U;
    storage.context = initial;
    storage.transport = &f->transport;
    storage.notice = notice;
    storage.notice_user = notice_user;
    for (uint32_t i = 0U; i <= peers; i++) {
        uint32_t principal = i == 0U ? 10U : (i == 1U ? 20U : 99U + i);
        f->grants[2U * i] = (dmp_endpoint_grant){principal, 1U,
            DMP_ENDPOINT_PERMIT_REQ | DMP_ENDPOINT_PERMIT_DATA | DMP_ENDPOINT_PERMIT_RESULT};
        f->grants[2U * i + 1U] = (dmp_endpoint_grant){principal, 2U,
            DMP_ENDPOINT_PERMIT_REQ | DMP_ENDPOINT_PERMIT_DATA | DMP_ENDPOINT_PERMIT_RESULT};
    }
    storage.maximum_grants = f->grants;
    storage.maximum_grant_count = 2U * (peers + 1U);
    storage.data_completions = f->completed_data;
    storage.data_completion_capacity = peers;
    storage.senders = f->senders;
    storage.sender_capacity = SENDER_SLOTS;
    storage.sender_payload = f->sender_payload;
    storage.sender_payload_capacity = sizeof f->sender_payload;
    storage.results = f->results;
    storage.result_capacity = RESULT_SLOTS;
    storage.result_payload = f->result_payload;
    storage.result_payload_capacity = sizeof f->result_payload;
    storage.history = f->history;
    storage.history_capacity = HISTORY_SLOTS;
    storage.correlations = f->correlations;
    storage.correlation_capacity = CORRELATION_SLOTS;
    storage.history_metadata = f->history_metadata;
    storage.history_metadata_capacity = sizeof f->history_metadata;
    storage.correlation_metadata = f->correlation_metadata;
    storage.correlation_metadata_capacity = sizeof f->correlation_metadata;
    storage.adapters = f->adapters;
    storage.adapter_capacity = ADAPTER_SLOTS;
    storage.frames = f->frames;
    storage.frame_capacity = sizeof f->frames;
    storage.assemblies = f->assemblies;
    storage.assembly_capacity = peers;
    storage.tombstones = f->tombstones;
    storage.tombstone_capacity = peers;
    storage.assembly_payload = f->assembly_payload;
    storage.assembly_payload_capacity = sizeof f->assembly_payload;
    storage.assembly_metadata = f->assembly_metadata;
    storage.assembly_metadata_capacity = sizeof f->assembly_metadata;
    storage.fragment_message = f->fragment_message;
    storage.fragment_message_capacity = sizeof f->fragment_message;
    storage.fragment_frame = f->fragment_frame;
    storage.fragment_frame_capacity = sizeof f->fragment_frame;






    CHECK(dmp_endpoint_init(&f->endpoint, &storage, 100U) == DMP_OK);
    return 0;
}

static int boot_with_transport(fixture *f, uint32_t peers, dmp_tx_submission *held)
{
    const dmp_transport transport = {
        .context = held,
        .caps = {ENCODED_MTU, DMP_TX_BORROW, held == NULL},
        .submit = held == NULL ? discard_submit : hold_submit,
        .cancel = discard_cancel
    };
    return boot_with_ports(f, peers, transport, discard_notice, NULL);
}

static int boot(fixture *f, uint32_t peers)
{
    return boot_with_transport(f, peers, NULL);
}

static int test_capacity(uint32_t peers)
{
    fixture f;
    dmp_peer_handle admitted[MAX_PEERS];
    dmp_identity_context_config context;
    dmp_status status;
    uint32_t i;
    CHECK(peers == 1U || peers == 5U || peers == MAX_PEERS);
    CHECK(boot(&f, peers) == 0);
    CHECK(f.endpoint.profile.security_mode == DMP_PROFILE_SECURITY_NONE);
    CHECK(f.endpoint.peer_count == 1U);
    for (i = 1U; i < peers; i++) {
        context = context_for(100U + i);
        status = dmp_endpoint_add_peer(&f.endpoint, &context, 101U + i, &admitted[i]);
        CHECK(status == DMP_OK);
        CHECK(admitted[i].slot == i);
        CHECK(f.endpoint.peer_count == i + 1U);
    }
    admitted[0] = f.endpoint.peers[0].handle;
    if (peers > 1U) {
        dmp_peer_handle replacement;
        dmp_reliability_handle work;
        dmp_identity_context_config wrong_epoch;
        uint8_t body = 0x5aU;
        uint32_t active_senders = 0U;
        context = context_for(101U);
        status = dmp_endpoint_replace_none_peer_context(
            &f.endpoint, admitted[0], &context, 201U, &replacement);
        CHECK(status == DMP_DUPLICATE);
        CHECK(f.endpoint.peers[0].live != 0U);
        CHECK(f.endpoint.peers[0].handle.generation == admitted[0].generation);
        CHECK(f.endpoint.peer_count == peers);

        CHECK(dmp_endpoint_submit_data_to(&f.endpoint, admitted[0], 2U, true,
                                          (dmp_bytes){&body, 1U},
                                          (dmp_bytes){NULL, 0U}, 210U, &work) == DMP_OK);
        for (i = 0U; i < SENDER_SLOTS; i++) {
            active_senders += f.senders[i].live != 0U ? 1U : 0U;
        }
        CHECK(active_senders != 0U);
        wrong_epoch = context_for(501U);
        wrong_epoch.local.epoch = 8U;
        status = dmp_endpoint_replace_none_peer_context(
            &f.endpoint, admitted[0], &wrong_epoch, 220U, &replacement);
        CHECK(status == DMP_INVALID_ARGUMENT);
        CHECK(f.endpoint.peer_count == peers);
        CHECK(f.endpoint.peers[0].live != 0U);
        CHECK(f.endpoint.peers[0].handle.slot == admitted[0].slot);
        CHECK(f.endpoint.peers[0].handle.generation == admitted[0].generation);
        {
            uint32_t after_senders = 0U;
            for (i = 0U; i < SENDER_SLOTS; i++) {
                after_senders += f.senders[i].live != 0U ? 1U : 0U;
            }
            CHECK(after_senders == active_senders);
        }
    }
    context = context_for(500U);
    status = dmp_endpoint_add_peer(&f.endpoint, &context, 200U, &admitted[0]);
    CHECK(status == DMP_QUOTA_EXHAUSTED);
    CHECK(f.endpoint.peer_count == peers);
    return 0;
}

static int test_unknown_traffic(void)
{
    fixture f;
    dmp_frame_spec spec;
    dmp_core_limits limits;
    dmp_buffer output;
    dmp_bytes empty = {NULL, 0U};
    uint8_t ext[] = {15U, 1U, 99U}; /* ORIGIN_ID, origin 99, not the configured peer. */
    uint8_t trailer[4] = {0U, 0U, 0U, 0U};
    uint8_t frame[ENCODED_MTU];
    size_t written = 0U;
    uint32_t crc;
    dmp_status status;
    CHECK(boot(&f, 5U) == 0);
    (void)memset(&spec, 0, sizeof spec);
    spec.fields.type = DMP_TYPE_REQ;
    spec.fields.options = DMP_OPT_SEQ | DMP_OPT_ACK_REQ | DMP_OPT_INTEGRITY | DMP_OPT_EXT;
    spec.fields.seq = 1U;
    spec.fields.integrity = 1U;
    spec.extensions.data = ext;
    spec.extensions.size = sizeof ext;
    spec.payload = empty;
    spec.trailer.data = trailer;
    spec.trailer.size = sizeof trailer;
    limits.max_frame_bytes = sizeof frame;
    limits.max_message_bytes = MESSAGE_BYTES;
    limits.max_fragments = 16U;
    output.data = frame;
    output.capacity = sizeof frame;
    CHECK(dmp_core_encode(&spec, &limits, output, &written) == DMP_OK);
    CHECK(written >= sizeof trailer);
    CHECK(dmp_crc32c((dmp_bytes){frame, written - sizeof trailer}, &crc) == DMP_OK);
    frame[written - 4U] = (uint8_t)crc;
    frame[written - 3U] = (uint8_t)(crc >> 8U);
    frame[written - 2U] = (uint8_t)(crc >> 16U);
    frame[written - 1U] = (uint8_t)(crc >> 24U);
    status = dmp_endpoint_rx_packet_from(&f.endpoint, (dmp_peer_handle){0U, 1U},
                                         (dmp_bytes){frame, written}, 300U);
    CHECK(status == DMP_CONTEXT_REQUIRED);
    CHECK(f.endpoint.peer_count == 1U);
    CHECK(f.endpoint.peers[1].live == 0U);
    return 0;
}

static int report_layout(uint32_t peers)
{
    fixture f;
    size_t fixed_bytes;
    size_t per_peer_bytes;
    size_t configured_endpoint_bytes;
    CHECK(peers == 1U || peers == 5U || peers == MAX_PEERS);
    CHECK(boot(&f, peers) == 0);
    fixed_bytes = sizeof(f.endpoint) + sizeof(f.profile) + sizeof(f.transport) +
                  sizeof(f.senders) + sizeof(f.sender_payload) + sizeof(f.results) +
                  sizeof(f.result_payload) + sizeof(f.history) +
                  sizeof(f.correlations) + sizeof(f.history_metadata) +
                  sizeof(f.correlation_metadata) + sizeof(f.adapters) +
                  sizeof(f.frames) +
                  sizeof(f.fragment_frame) + sizeof(f.fragment_frame);
    per_peer_bytes = sizeof(dmp_endpoint_peer_state) +
                     2U * sizeof(dmp_identity_slot) +
                     sizeof(dmp_reassembly_slot) +
                     TOMBSTONES_PER_PEER * sizeof(dmp_reassembly_tombstone) +
                     MESSAGE_BYTES + DMP_MAX_HEADER_BYTES + MESSAGE_BYTES +
                     MESSAGE_BYTES + MESSAGE_BYTES;
    configured_endpoint_bytes = fixed_bytes + peers * per_peer_bytes;
    (void)printf("NONE host layout: peers=%u, sizeof(dmp_endpoint)=%zu, "
                 "sizeof(peer_state)=%zu, sizeof(identity_slot)=%zu, "
                 "sizeof(sample1_peer_epoch)=%zu, fixed_endpoint_bytes=%zu, "
                 "per_peer_endpoint_bytes=%zu, configured_endpoint_bytes=%zu, "
                 "fixture_actual_bytes=%zu, sample1_control_bytes=%zu, "
                 "sample1_peer_table_bytes=%zu\n",
                 peers, sizeof(dmp_endpoint), sizeof(dmp_endpoint_peer_state),
                 sizeof(dmp_identity_slot), sizeof(dmp_sample1_peer_epoch),
                 fixed_bytes, per_peer_bytes, configured_endpoint_bytes,
                 sizeof(f), sizeof(dmp_sample1_endpoint),
                 peers * sizeof(dmp_sample1_peer_epoch));
    return 0;
}

static int test_multi_peer_traffic(void)
{
    fixture f;
    dmp_peer_handle peers[MAX_PEERS];
    dmp_identity_context_config context;
    dmp_reliability_handle request;
    uint8_t payload = 0x5aU;
    uint8_t frame[ENCODED_MTU];
    uint8_t extensions[16];
    uint8_t trailer[4];
    uint8_t epoch_bytes[8];
    size_t written;
    uint32_t crc;
    uint32_t i;
    uint32_t live_senders = 0U;
    dmp_status status;
    (void)memset(tx_attempts, 0, sizeof tx_attempts);
    (void)memset(tx_accepted, 0, sizeof tx_accepted);
    (void)memset(rx_telemetry, 0, sizeof rx_telemetry);
    CHECK(boot(&f, 5U) == 0);
    peers[0] = f.endpoint.peers[0].handle;
    for (i = 1U; i < 5U; i++) {
        context = context_for(100U + i);
        CHECK(dmp_endpoint_add_peer(&f.endpoint, &context, 101U + i,
                                    &peers[i]) == DMP_OK);
    }
    for (i = 0U; i < 2U; i++) {
        status = dmp_endpoint_submit_req_to(&f.endpoint, peers[i], 1U,
                                            (dmp_bytes){&payload, 1U},
                                            200U + i, &request);
        if (status != DMP_OK) {
            (void)fprintf(stderr, "submit peer %u returned %d\n", i, (int)status);
            return 1;
        }
    }
    status = dmp_endpoint_submit_req_to(&f.endpoint, peers[2], 1U,
                                        (dmp_bytes){&payload, 1U}, 205U,
                                        &request);
    CHECK(status == DMP_BUSY);
    for (i = 0U; i < SENDER_SLOTS; i++) {
        live_senders += f.senders[i].live != 0U ? 1U : 0U;
    }
    CHECK(live_senders == 2U);
    for (i = 0U; i < 5U; i++) {
        CHECK(dmp_endpoint_submit_data_to(&f.endpoint, peers[i], 1U, false,
                                           (dmp_bytes){&payload, 1U}, (dmp_bytes){0},
                                           207U + i, &(dmp_reliability_handle){0}) == DMP_OK);
    }
    for (i = 0U; i < 5U; i++) {
        uint32_t origin = i == 0U ? 20U : 100U + i;
        uint64_t epoch = 1000U + origin;
        dmp_frame_spec spec;
        dmp_core_limits limits = {ENCODED_MTU, MESSAGE_BYTES, 16U};
        size_t cursor = 0U;
        extensions[cursor++] = 11U;
        extensions[cursor++] = 9U;
        extensions[cursor++] = 1U;
        for (uint32_t byte = 0U; byte < 8U; byte++) {
            epoch_bytes[byte] = (uint8_t)(epoch >> (byte * 8U));
            extensions[cursor++] = epoch_bytes[byte];
        }
        extensions[cursor++] = 15U;
        extensions[cursor++] = 1U;
        extensions[cursor++] = (uint8_t)origin;
        (void)memset(&spec, 0, sizeof spec);
        spec.fields.type = DMP_TYPE_DATA;
        spec.fields.options = DMP_OPT_SEQ | DMP_OPT_INTEGRITY | DMP_OPT_EXT;
        spec.fields.seq = i + 1U;
        spec.fields.integrity = 1U;
        spec.extensions = (dmp_bytes){extensions, cursor};
        spec.payload = (dmp_bytes){&payload, 1U};
        spec.trailer = (dmp_bytes){trailer, sizeof trailer};
        CHECK(dmp_core_encode(&spec, &limits,
                              (dmp_buffer){frame, sizeof frame}, &written) == DMP_OK);
        CHECK(dmp_crc32c((dmp_bytes){frame, written - sizeof trailer}, &crc) == DMP_OK);
        frame[written - 4U] = (uint8_t)crc;
        frame[written - 3U] = (uint8_t)(crc >> 8U);
        frame[written - 2U] = (uint8_t)(crc >> 16U);
        frame[written - 1U] = (uint8_t)(crc >> 24U);
        status = dmp_endpoint_rx_packet_from(&f.endpoint, peers[i],
                                              (dmp_bytes){frame, written}, 209U + i);
        CHECK(status == DMP_OK);
    }
    for (i = 0U; i < 20U; i++) {
        tx_now = 210U + i;
        (void)dmp_endpoint_poll(&f.endpoint, tx_now);
    }
    CHECK(tx_attempts[0] != 0U);
    for (i = 1U; i < 5U; i++) {
        CHECK(tx_accepted[i] != 0U);
        CHECK(rx_telemetry[i] == 1U);
    }
    CHECK(rx_telemetry[0] == 1U);
    CHECK(f.senders[3].live != 0U || f.senders[2].live != 0U ||
          f.senders[1].live != 0U || f.senders[0].live != 0U);
    (void)printf("NONE production endpoint traffic: peers=5, busy peer attempts=%u, "
                 "accepted peer sends=%u,%u,%u,%u; sender pressure retained\n",
                 tx_attempts[0], tx_accepted[1], tx_accepted[2],
                 tx_accepted[3], tx_accepted[4]);
    return 0;
}

static int test_borrowed_fragment_probes(void)
{
    fixture f;
    dmp_identity_context_config context = context_for(101U);
    dmp_peer_handle first;
    dmp_peer_handle second;
    dmp_peer_handle third;
    dmp_reliability_handle data;
    dmp_tx_submission held = {0};
    const dmp_bytes empty = {NULL, 0U};
    uint8_t payload[ENCODED_MTU + 1U];
    uint8_t saved[ENCODED_MTU];
    uint32_t next;
    size_t length;

    /* DATA probes headers before copying, so an idle encoding buffer can be
     * read into separate logical storage by either mode. */
    CHECK(boot(&f, 5U) == 0);
    first = f.peers[0].handle;
    f.fragment_frame[0] = 0xA7U;
    CHECK(dmp_endpoint_submit_data_to(&f.endpoint, first, 2U, true,
                                      (dmp_bytes){f.fragment_frame, 1U}, empty,
                                      102U, &data) == DMP_OK);
    CHECK(data.slot < SENDER_SLOTS);
    CHECK(f.sender_payload[data.slot * MESSAGE_BYTES] == 0xA7U);
    f.fragment_frame[0] = 0x5EU;
    CHECK(dmp_endpoint_submit_data_to(&f.endpoint, first, 2U, false,
                                      (dmp_bytes){f.fragment_frame, 1U}, empty,
                                      102U, &(dmp_reliability_handle){0}) == DMP_OK);
    CHECK(f.sender_payload[data.slot * MESSAGE_BYTES] == 0xA7U);
    CHECK(f.fragment_message[0] == 0x5EU);

    CHECK(boot_with_transport(&f, 5U, &held) == 0);
    first = f.peers[0].handle;
    CHECK(dmp_endpoint_add_peer(&f.endpoint, &context, 101U, &second) == DMP_OK);
    context = context_for(102U);
    CHECK(dmp_endpoint_add_peer(&f.endpoint, &context, 101U, &third) == DMP_OK);
    memset(payload, 0x51, sizeof payload);
    CHECK(dmp_endpoint_submit_data_to(&f.endpoint, first, 2U, false,
                                             (dmp_bytes){payload, sizeof payload}, (dmp_bytes){0}, 102U, &(dmp_reliability_handle){0}) == DMP_OK);
    CHECK(dmp_endpoint_poll(&f.endpoint, 102U) == DMP_OK);
    CHECK(held.complete != NULL && held.frame.data == f.fragment_frame);
    CHECK(held.peer.slot == first.slot && held.peer.generation == first.generation);
    length = held.frame.size;
    CHECK(length > 0U && length <= sizeof saved);
    memcpy(saved, held.frame.data, length);

    next = f.endpoint.identity.none_next_seq;
    CHECK(dmp_endpoint_submit_data_to(&f.endpoint, second, 2U, false,
                                      (dmp_bytes){payload, 1U}, empty, 103U,
                                      &(dmp_reliability_handle){0}) == DMP_OK);
    CHECK(f.peers[second.slot].data.count == 1U);
    CHECK(f.endpoint.identity.none_next_seq == next + 1U);
    CHECK(memcmp(saved, held.frame.data, length) == 0);
    CHECK(dmp_endpoint_submit_data_to(&f.endpoint, second, 2U, false,
                                      (dmp_bytes){payload, sizeof payload}, empty, 103U,
                                      &(dmp_reliability_handle){0}) == DMP_BUSY);
    CHECK(f.endpoint.identity.none_next_seq == next + 1U);
    CHECK(memcmp(saved, held.frame.data, length) == 0);
    CHECK(dmp_endpoint_submit_data_to(&f.endpoint, third, 2U, false,
                                      (dmp_bytes){payload, sizeof payload}, empty, 103U,
                                      &(dmp_reliability_handle){0}) == DMP_OK);
    CHECK(f.peers[third.slot].data.count > 1U);
    CHECK(f.endpoint.identity.none_next_seq == next + 2U);
    CHECK(dmp_endpoint_submit_data_to(&f.endpoint, second, 2U, true, (dmp_bytes){payload, 1U}, empty,
                                      103U, &data) == DMP_OK);
    CHECK(f.endpoint.identity.none_next_seq == next + 3U);
    CHECK(memcmp(saved, held.frame.data, length) == 0);

    held.complete(held.owner, held.token, DMP_TX_TRANSMITTED, 104U);
    CHECK(f.peers[first.slot].data.index == 1U);
    CHECK(f.peers[second.slot].data.index == 0U && f.peers[second.slot].data.live != 0U);
    CHECK(f.peers[third.slot].data.index == 0U && f.peers[third.slot].data.live != 0U);
    return 0;
}

typedef struct {
    dmp_tx_submission held;
    dmp_time_ms now;
    bool first_blocked;
    uint32_t cancellations;
    size_t outcomes;
    dmp_endpoint_notice notices[2];
    uint8_t result_byte;
} request_wire;

static dmp_status request_submit(void *user, const dmp_tx_submission *submission)
{
    request_wire *wire = user;
    if (wire->first_blocked && submission->peer.slot == 0U) {
        return DMP_BUSY;
    }
    return hold_submit(&wire->held, submission);
}

static void complete_request_wire(request_wire *wire, dmp_tx_outcome outcome)
{
    const dmp_tx_submission held = wire->held;
    memset(&wire->held, 0, sizeof wire->held);
    held.complete(held.owner, held.token, outcome, wire->now);
}

static dmp_status request_cancel(void *user, dmp_tx_token token)
{
    request_wire *wire = user;
    if (wire->held.complete == NULL || wire->held.token.slot != token.slot ||
        wire->held.token.generation != token.generation) {
        return DMP_STALE_HANDLE;
    }
    wire->cancellations++;
    complete_request_wire(wire, DMP_TX_POSSIBLY_TRANSMITTED);
    return DMP_OK;
}

static void capture_request_outcome(void *user, const dmp_endpoint_notice *notice)
{
    request_wire *wire = user;
    if (notice->event != DMP_ENDPOINT_UNKNOWN && notice->event != DMP_ENDPOINT_RESULT &&
        notice->event != DMP_ENDPOINT_LOCAL_UNSENT &&
        notice->event != DMP_ENDPOINT_REJECTED && notice->event != DMP_ENDPOINT_APPLICATION_ERROR) {
        return;
    }
    if (wire->outcomes < 2U) {
        wire->notices[wire->outcomes] = *notice;
        wire->notices[wire->outcomes].payload.data = NULL;
        if (notice->payload.size == 1U) {
            wire->result_byte = notice->payload.data[0];
        }
    }
    wire->outcomes++;
}

static int test_request_outcome_route(void)
{
    fixture f;
    request_wire wire = {.first_blocked = true};
    const dmp_transport transport = {
        .context = &wire,
        .caps = {ENCODED_MTU, DMP_TX_BORROW, true},
        .submit = request_submit,
        .cancel = request_cancel
    };
    dmp_identity_context_config second_context = context_for(101U);
    dmp_peer_handle first = {0U, 1U};
    dmp_peer_handle second;
    dmp_reliability_handle a;
    dmp_reliability_handle b;
    dmp_identity_handle a_context;
    dmp_identity_handle b_context;
    const uint8_t body = 0x51U;
    const dmp_bytes payload = {&body, 1U};
    uint8_t response[ENCODED_MTU];
    const uint8_t trailer[4] = {0};
    /* REPLY_TO names the original local sender and B's request sequence.
     * CONTEXT and ORIGIN_ID name peer B at namespace 1, epoch 1101. */
    uint8_t extensions[] = {5U, 11U, 1U, 10U, 7U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U,
                            11U, 9U, 1U, 0x4DU, 0x04U, 0U, 0U, 0U, 0U, 0U, 0U,
                            15U, 1U, 101U, 21U, 1U, 64U};
    dmp_frame_spec spec = {0};
    dmp_core_limits limits = {ENCODED_MTU, MESSAGE_BYTES, 16U};
    size_t written = 0U;
    uint32_t crc = 0U;

    CHECK(boot_with_ports(&f, 2U, transport, capture_request_outcome, &wire) == 0);
    CHECK(dmp_endpoint_add_peer(&f.endpoint, &second_context, 101U, &second) == DMP_OK);
    CHECK(dmp_endpoint_peer_association(&f.endpoint, first, &a_context) == DMP_OK);
    CHECK(dmp_endpoint_peer_association(&f.endpoint, second, &b_context) == DMP_OK);
    CHECK(dmp_endpoint_submit_req_to(&f.endpoint, first, 1U, payload, 102U, &a) == DMP_OK);
    CHECK(dmp_endpoint_submit_req_to(&f.endpoint, second, 1U, payload, 103U, &b) == DMP_OK);
    wire.now = 103U;
    CHECK(dmp_endpoint_poll(&f.endpoint, wire.now) == DMP_OK);
    CHECK(wire.held.complete != NULL && wire.held.peer.slot == second.slot);
    complete_request_wire(&wire, DMP_TX_TRANSMITTED);
    wire.first_blocked = false;
    wire.now = 104U;
    CHECK(dmp_endpoint_poll(&f.endpoint, wire.now) == DMP_OK);
    CHECK(wire.held.complete != NULL && wire.held.peer.slot == first.slot);
    CHECK(f.senders[b.slot].own.seq < 128U);
    extensions[12] = (uint8_t)f.senders[b.slot].own.seq;
    spec.fields.type = DMP_TYPE_RSP;
    spec.fields.options = DMP_OPT_SEQ | DMP_OPT_ACK_REQ | DMP_OPT_INTEGRITY | DMP_OPT_EXT;
    spec.fields.seq = 5U;
    spec.fields.integrity = 1U;
    spec.extensions = (dmp_bytes){extensions, sizeof extensions};
    spec.payload = payload;
    spec.trailer = (dmp_bytes){trailer, sizeof trailer};
    CHECK(dmp_core_encode(&spec, &limits, (dmp_buffer){response, sizeof response}, &written) == DMP_OK);
    CHECK(dmp_crc32c((dmp_bytes){response, written - sizeof trailer}, &crc) == DMP_OK);
    for (unsigned i = 0U; i < sizeof trailer; i++) {
        response[written - sizeof trailer + i] = (uint8_t)(crc >> (i * 8U));
    }
    wire.now = f.senders[a.slot].result_deadline;
    CHECK(wire.now < f.senders[b.slot].result_deadline);
    CHECK(dmp_endpoint_rx_packet_from(&f.endpoint, second,
                                      (dmp_bytes){response, written}, wire.now) == DMP_OK);
    CHECK(wire.cancellations == 1U && wire.outcomes == 2U);
    CHECK(wire.notices[0].event == DMP_ENDPOINT_UNKNOWN && wire.notices[1].event == DMP_ENDPOINT_RESULT);
    CHECK(wire.notices[0].request.slot == a.slot && wire.notices[0].request.generation == a.generation);
    CHECK(wire.notices[0].peer.slot == first.slot && wire.notices[0].peer.generation == first.generation);
    CHECK(wire.notices[0].association.slot == a_context.slot &&
          wire.notices[0].association.generation == a_context.generation);
    CHECK(wire.notices[1].request.slot == b.slot && wire.notices[1].request.generation == b.generation);
    CHECK(wire.notices[1].peer.slot == second.slot && wire.notices[1].peer.generation == second.generation);
    CHECK(wire.notices[1].association.slot == b_context.slot &&
          wire.notices[1].association.generation == b_context.generation);
    CHECK(wire.notices[1].service_id == 1U && wire.notices[1].wire_status == 64U);
    CHECK(wire.notices[1].source.origin.origin_id == 101U && wire.notices[1].source.seq == 5U);
    CHECK(wire.notices[1].payload.size == 1U && wire.result_byte == body);
    CHECK(wire.held.complete != NULL && wire.held.peer.slot == second.slot);
    complete_request_wire(&wire, DMP_TX_TRANSMITTED);
    CHECK(dmp_endpoint_poll(&f.endpoint, wire.now + 1U) == DMP_OK && wire.outcomes == 2U);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc != 2) {
        (void)fprintf(stderr, "usage: %s <5|16|unknown>\n", argv[0]);
        return 2;
    }
    if (strcmp(argv[1], "5") == 0) {
        return test_capacity(5U);
    }
    if (strcmp(argv[1], "1") == 0) {
        return test_capacity(1U);
    }
    if (strcmp(argv[1], "16") == 0) {
        return test_capacity(MAX_PEERS);
    }
    if (strcmp(argv[1], "unknown") == 0) {
        return test_unknown_traffic();
    }
    if (strcmp(argv[1], "layout5") == 0) {
        return report_layout(5U);
    }
    if (strcmp(argv[1], "layout16") == 0) {
        return report_layout(MAX_PEERS);
    }
    if (strcmp(argv[1], "traffic") == 0) {
        return test_multi_peer_traffic() || test_borrowed_fragment_probes();
    }
    if (strcmp(argv[1], "request_outcome_route") == 0) {
        return test_request_outcome_route();
    }
    return 2;
}
