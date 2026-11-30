#include "dmp/endpoint.h"

#include "sample1.h"
#include "dmp/integrity.h"

#include <stdio.h>
#include <string.h>

/* Two libdmp endpoints on a host loopback. These scenarios exercise the
 * generic endpoint and a SAMPLE-1-shaped application state machine under
 * NONE; they are not physical-transport or SEC-1 evidence. The test does not
 * reimplement retry, duplicate suppression, reassembly, or admission. */

#define CHECK(condition)                                                     \
    do {                                                                     \
        if (!(condition)) {                                                  \
            (void)fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__,     \
                          __LINE__, #condition);                             \
            return 1;                                                        \
        }                                                                    \
    } while (0)

enum {
    SENDERS = 4,
    RESULTS = 4,
    HISTORY = 8,
    CORRELATIONS = 4,
    ADAPTERS = 3,
    MESSAGE = 1024,
    MTU = 263,
    ASSEMBLIES = 1,
    TOMBSTONES = 16,
    STREAM_CAP = 512,
    QUEUE = 16,
    FRAME_CAP = 512,
    BODY = 320,
    /* Application save result. Only SAVED reserves an epoch. */
    SAMPLE_EPOCH_SAVED = 1,
    SAMPLE_EPOCH_FAILED = 2,
    SAMPLE_EPOCH_INDETERMINATE = 3
};

_Static_assert(sizeof(dmp_reassembly_tombstone) == 48U,
               "reassembly tombstone layout changed");
_Static_assert(SAMPLE_INIT_ATTEMPTS >= 1U,
               "SAMPLE-1 initialization must allow at least one attempt");
_Static_assert(SAMPLE_RESULT_DEADLINE_MS > 0U,
               "SAMPLE-1 result deadline must be positive");

/* Host memory standing in for the application save. Not NVS and not a filesystem. */
typedef struct {
    int have_saved;
    uint64_t saved;
    uint64_t next_candidate;
    int outcome;
    int reserves;
    int reserved_count;
    int close_allowed;
    int closes;
    uint64_t closed_epoch;
} sample_epoch_port;

/* Writes *epoch only after the application says the save succeeded. */
static int reserve_sample_epoch(void *user, uint64_t *epoch);
static int close_sample_epoch_associations(void *user, uint64_t old_epoch);

typedef int (*reserve_sample_epoch_fn)(void *user, uint64_t *epoch);
typedef int (*close_sample_epoch_fn)(void *user, uint64_t old_epoch);

typedef struct node node;

typedef struct {
    int used;
    uint8_t frame[FRAME_CAP];
    size_t len;
} held;

typedef struct {
    node *self;
    held q[QUEUE];
    int n;
    int submits;
    int delay;
    int drop_remaining;
    int duplicate_next;
    int pending;
    int always_busy;
    int fail_unsent;
    int cancels;
    bool cancel_inline;
    dmp_status cancel_status;
    dmp_time_ms now;
    dmp_tx_complete_fn complete;
    void *owner;
    dmp_tx_token token;
    const uint8_t *borrowed_frame;
    size_t borrowed_len;
} wire;

typedef struct {
    int producer;
    int have_sample;
    uint64_t epoch;
    uint32_t index;
    uint32_t value;
    int hold_complete;
    int have_snapshot;
    uint64_t snap_epoch;
    uint32_t snap_index;
    uint32_t snap_value;
    int have_designated;
    dmp_reliability_handle designated;
    int have_association;
    dmp_message_origin association;
    uint64_t generation;
    uint64_t sync_generation;
    int have_cache;
    uint64_t cache_epoch;
    uint32_t cache_index;
    uint32_t cache_value;
    int init_used;
    int init_failed;
    int init_pending;
    int init_reads;
    int want_retry;
    dmp_time_ms retry_at;
    dmp_time_ms init_deadline;
    int no_samples;
    int invalid_results;
    int synchronized;
    int accepts;
    int results;
    int request_outcomes;
    dmp_endpoint_notice last_outcome;
    int drop_result_receipt;
    int telems;
    int discarded;
    int violations;
    int rollbacks;
    int bad_result;
    uint32_t last_status;
    dmp_message_origin last_source;
    int assembled;
    int duplicates;
    int data_releases;
    int data_receipts;
    int data_credits;
    int data_settlement_overdue;
    dmp_reliability_handle overdue_transfer;
    dmp_identity_handle overdue_association;
    dmp_data_local_outcome data_outcome;
    int have_pending;
    dmp_reliability_handle pending;
    uint8_t req[MESSAGE];
    size_t req_n;
    uint8_t result[MESSAGE];
    size_t result_n;
    uint8_t telem[SAMPLE1_TELEM_BYTES];
    size_t telem_n;
    uint8_t body[MESSAGE];
    size_t body_n;
    uint32_t live_index;
    uint32_t live_value;
    reserve_sample_epoch_fn reserve_epoch;
    close_sample_epoch_fn close_epoch_associations;
    void *epoch_user;
    int epoch_ready;
    int publication_stopped;
} app;

struct node {
    dmp_endpoint endpoint;
    dmp_endpoint_peer_state peer_states[1];
    dmp_transport transport;
    wire wire;
    app app;
    dmp_identity_slot ids[2];
    dmp_reliability_sender_slot senders[SENDERS];
    uint8_t sender_payload[SENDERS * MESSAGE];
    dmp_reliability_result_slot results[RESULTS];
    uint8_t result_payload[RESULTS * MESSAGE];
    dmp_reliability_history_slot history[HISTORY];
    dmp_reliability_correlation_slot correlations[CORRELATIONS];
    uint8_t history_metadata[HISTORY * DMP_RELIABILITY_METADATA_BYTES];
    uint8_t correlation_metadata[CORRELATIONS * DMP_RELIABILITY_METADATA_BYTES];
    dmp_reliability_adapter_slot adapters[ADAPTERS];
    uint8_t frames[ADAPTERS * MTU];
    dmp_reassembly_slot assemblies[ASSEMBLIES];
    dmp_reassembly_tombstone tombstones[TOMBSTONES];
    dmp_reassembly_completion completions[10];
    uint8_t assembly_payload[ASSEMBLIES * MESSAGE];
    uint8_t assembly_metadata[ASSEMBLIES * DMP_REASSEMBLY_METADATA_BYTES];
    uint8_t fragment_message[MESSAGE];
    uint8_t fragment_frame[MTU];
    uint8_t telemetry_payload[MESSAGE];
    uint8_t telemetry_next[MESSAGE];
    uint8_t stream_tx[STREAM_CAP];
    uint8_t stream_rx[STREAM_CAP];
};

static node left;
static node right;

static const dmp_endpoint_grant test_grants[] = {
    {10U, 1U, DMP_ENDPOINT_PERMIT_DATA | DMP_ENDPOINT_PERMIT_RESULT},
    {20U, 1U, DMP_ENDPOINT_PERMIT_REQ},
    {10U, 2U, DMP_ENDPOINT_PERMIT_REQ | DMP_ENDPOINT_PERMIT_DATA | DMP_ENDPOINT_PERMIT_RESULT},
    {20U, 2U, DMP_ENDPOINT_PERMIT_REQ | DMP_ENDPOINT_PERMIT_DATA | DMP_ENDPOINT_PERMIT_RESULT},
};

static bool validate_sample(void *user, uint32_t service, dmp_message_key source,
                            dmp_bytes payload)
{
    (void)user;
    (void)source;
    return service == 1U && payload.size == SAMPLE1_TELEM_BYTES;
}

static dmp_time_ms test_now(void *user)
{
    const node *self = user;
    return self->wire.now;
}

static const uint8_t READ_RSP[SAMPLE1_READ_BYTES] = {
    0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x2C, 0x01, 0x00,
    0x00};
static const uint8_t TELEM_CANON[SAMPLE1_TELEM_BYTES] = {
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x2C, 0x01, 0x00, 0x00};
static const uint8_t STATUS_RSP[SAMPLE1_STATUS_BYTES] = {0x02, 0x01};
/* SHA-256 of profiles/deployments/direct-nnpsk0.json. Admission copies this
 * opaque value and does not hash the file. */
static const uint8_t DIRECT_SHA[DMP_PROFILE_SHA256_BYTES] = {
    0x29, 0xcb, 0x7b, 0x91, 0xee, 0x0c, 0x26, 0x9b, 0xc1, 0x4a, 0xc4, 0x3e, 0x3a, 0x7c, 0x8f, 0xd8,
    0xbd, 0xcf, 0xe1, 0x1e, 0x9e, 0x05, 0x2e, 0x8b, 0xd9, 0xe6, 0xaf, 0x00, 0xfb, 0x89, 0xc3, 0xbf};

static dmp_bytes span(const void *data, size_t size)
{
    dmp_bytes bytes;
    bytes.data = (const uint8_t *)data;
    bytes.size = size;
    return bytes;
}

static void fill_direct(dmp_config *config)
{
    memset(config, 0, sizeof *config);
    memcpy(config->sha256, DIRECT_SHA, sizeof DIRECT_SHA);
    config->security_mode = DMP_PROFILE_SECURITY_NONE;
    config->namespace_id = 1U;
    config->node_id[0] = 10U;
    config->node_id[1] = 20U;
    config->default_service = 1U;
    config->service_id[0] = 1U;
    config->service_id[1] = 2U;
    config->data[0] = (dmp_data_policy){.max_bytes = SAMPLE1_TELEM_BYTES,
                                      .modes = DMP_DATA_BEST_EFFORT, .validate = true};
    config->data[1] = (dmp_data_policy){.max_bytes = MESSAGE,
        .modes = DMP_DATA_BEST_EFFORT | DMP_DATA_ACKNOWLEDGED,
        .best_effort_fragmentation = true};
    config->data_local_attempts = 2U;
    config->data_local_lifetime_ms = 1088U;
    config->data_settle_ms = 90U;
    config->data_completion_ms = 1113U;
    config->data_completions_per_peer = 10U;
    config->recovery[0] = DMP_PROFILE_RECOVERY_RETRY_ALL;
    config->recovery[1] = DMP_PROFILE_RECOVERY_RETRY_ALL;
    config->peers = 1U;
    config->operations_per_service = 1U;
    config->assemblies_per_peer = 1U;
    config->assembly_tombstones_per_peer = TOMBSTONES;
    config->sender_slots = SENDERS;
    config->assembly_slots = ASSEMBLIES;
    config->assembly_tombstone_slots = TOMBSTONES;
    config->result_slots = RESULTS;
    config->history_slots = HISTORY;
    config->correlation_slots = CORRELATIONS;
    config->adapter_slots = ADAPTERS;
    config->application_queue_slots = 2U;
    config->control_slots = 2U;
    config->message_bytes = MESSAGE;
    config->fragments = 16U;
    config->chunk_bytes = 64U;
    config->encoded_mtu = MTU;
    config->frame_tx_ms = 1U;
    config->forward_mtu = 256U;
    config->return_mtu = 256U;
    config->forward_delay_ms = 20U;
    config->return_delay_ms = 20U;
    config->record_margin_ms = 5U;
    config->queue_ms = 64U;
    config->response_timeout_ms = 1280U;
    config->jitter_ms = 0U;
    config->send_horizon_ms = 5632U;
    config->max_bursts = 3U;
    config->receipt_delay_ms = 110U;
    config->receipt_limit = 3U;
    config->dedup_ms = 6000U;
    config->rejection_ms = 6000U;
    config->result_cache_ms = 6000U;
    config->result_deadline_ms = 12000U;
    config->correlation_ms = 12288U;
    config->tombstone_ms = 12288U;
    config->late_result_ms = 64U;
    config->collect_ms = 5652U;
    config->assembly_ms = 5657U;
    config->tx_borrow = true;
    config->synchronous_completion = true;
}

static int same_request(dmp_reliability_handle left_handle, dmp_reliability_handle right_handle)
{
    return left_handle.slot == right_handle.slot && left_handle.generation == right_handle.generation;
}

static int same_origin(dmp_message_origin left_origin, dmp_message_origin right_origin)
{
    return left_origin.namespace_id == right_origin.namespace_id &&
           left_origin.origin_id == right_origin.origin_id &&
           left_origin.epoch == right_origin.epoch;
}

static int designated_request(const app *state, dmp_reliability_handle request)
{
    return state->have_designated && state->generation == state->sync_generation &&
           same_request(request, state->designated);
}

/* A2 step 3. The current tuple is association, initialization generation, and
 * the designated request. Association identity is the producer origin. */
static int designated_result(const app *state, dmp_reliability_handle request,
                             dmp_message_origin source)
{
    return designated_request(state, request) && state->have_association &&
           same_origin(source, state->association);
}

static void remember_cache(app *state)
{
    state->have_cache = 1;
    state->cache_epoch = state->epoch;
    state->cache_index = state->live_index;
    state->cache_value = state->live_value;
}

/* A2 step 3. A different epoch replaces the cache. The same epoch keeps the
 * greatest index: an older READ may finish synchronization and must not roll
 * the cached sample back. */
static void select_snapshot(app *state, uint64_t epoch, uint32_t index, uint32_t value)
{
    if (state->have_cache && epoch == state->cache_epoch) {
        if (index > state->cache_index) {
            state->cache_index = index;
            state->cache_value = value;
        }
    } else {
        state->cache_epoch = epoch;
        state->cache_index = index;
        state->cache_value = value;
        state->have_cache = 1;
    }
    state->epoch = state->cache_epoch;
    state->live_index = state->cache_index;
    state->live_value = state->cache_value;
    state->synchronized = 1;
}

static void note_read(app *state, uint64_t epoch, uint32_t index, uint32_t value, int designated)
{
    if (!state->synchronized) {
        /* A local initialization failure invalidates the designated READ. */
        if (!designated || state->init_failed) {
            return;
        }
        select_snapshot(state, epoch, index, value);
        return;
    }
    if (epoch != state->epoch) {
        state->violations++;
        return;
    }
    if (index <= state->live_index) {
        state->rollbacks++;
        return;
    }
    state->live_index = index;
    state->live_value = value;
    remember_cache(state);
}

static void on_notice(void *user, const dmp_endpoint_notice *notice)
{
    node *self = user;
    app *state = &self->app;
    if (notice->event == DMP_ENDPOINT_REQUEST) {
        state->accepts++;
        state->pending = notice->request;
        state->have_pending = 1;
        state->have_snapshot = 0;
        state->req_n = notice->payload.size < sizeof state->req ? notice->payload.size : 0U;
        if (state->req_n != 0U) {
            memcpy(state->req, notice->payload.data, state->req_n);
        }
        if (state->producer && state->have_sample && state->req_n == 1U &&
            state->req[0] == SAMPLE1_READ) {
            state->snap_epoch = state->epoch;
            state->snap_index = state->index;
            state->snap_value = state->value;
            state->have_snapshot = 1;
        }
        return;
    }
    if (notice->event == DMP_ENDPOINT_RESULT || notice->event == DMP_ENDPOINT_APPLICATION_ERROR ||
        notice->event == DMP_ENDPOINT_REJECTED || notice->event == DMP_ENDPOINT_UNKNOWN ||
        notice->event == DMP_ENDPOINT_LOCAL_UNSENT) {
        state->request_outcomes++;
        state->last_outcome = *notice;
        state->last_outcome.payload.data = NULL; /* Retain only the length for assertions. */
    }
    if (notice->event == DMP_ENDPOINT_UNKNOWN) {
        if (!state->producer && designated_request(state, notice->request)) {
            state->init_pending = 1;
        }
        return;
    }
    if (notice->event == DMP_ENDPOINT_RESULT || notice->event == DMP_ENDPOINT_APPLICATION_ERROR) {
        int init_match;
        state->results++;
        state->last_status = notice->wire_status;
        state->last_source = notice->source.origin;
        state->result_n = notice->payload.size < sizeof state->result ? notice->payload.size : 0U;
        if (state->result_n != 0U) {
            memcpy(state->result, notice->payload.data, state->result_n);
        }
        if (state->drop_result_receipt) {
            state->drop_result_receipt = 0;
            self->wire.drop_remaining = 1;
        }
        if (state->producer) {
            return;
        }
        init_match = designated_result(state, notice->request, notice->source.origin);
        if (notice->event == DMP_ENDPOINT_APPLICATION_ERROR &&
            notice->wire_status == SAMPLE_NO_SAMPLE && notice->payload.size == 0U) {
            if (init_match) {
                state->no_samples++;
                state->init_pending = 1;
            }
            return;
        }
        if (notice->event == DMP_ENDPOINT_RESULT &&
            notice->wire_status == 0U && state->result_n == SAMPLE1_READ_BYTES &&
            state->result[0] == SAMPLE1_READ) {
            if (!state->synchronized && (state->init_failed || !init_match)) {
                return;
            }
            if (state->synchronized && state->have_association &&
                !same_origin(notice->source.origin, state->association)) {
                return;
            }
            note_read(state, sample1_load_u64(state->result + 1),
                      sample1_load_u32(state->result + 9),
                      sample1_load_u32(state->result + 13), init_match);
            return;
        }
        if (init_match) {
            state->invalid_results++;
        }
        return;
    }
    if ((notice->event == DMP_ENDPOINT_DATA && notice->service_id == 1U)) {
        state->telems++;
        state->last_source = notice->source.origin;
        state->telem_n =
            notice->payload.size == SAMPLE1_TELEM_BYTES ? notice->payload.size : 0U;
        if (state->telem_n == 0U) {
            return;
        }
        memcpy(state->telem, notice->payload.data, state->telem_n);
        if (!state->synchronized) {
            state->discarded++;
            return;
        }
        if (state->have_association && !same_origin(notice->source.origin, state->association)) {
            return;
        }
        {
            uint64_t epoch = sample1_load_u64(state->telem);
            uint32_t index = sample1_load_u32(state->telem + 8);
            uint32_t value = sample1_load_u32(state->telem + 12);
            if (epoch != state->epoch) {
                state->violations++;
                return;
            }
            if (index <= state->live_index) {
                state->rollbacks++;
                return;
            }
            state->live_index = index;
            state->live_value = value;
            remember_cache(state);
        }
        return;
    }
    if (notice->event == DMP_ENDPOINT_DATA_RELEASED) {
        state->data_releases++;
        state->data_outcome = notice->data_local_outcome;
    } else if (notice->event == DMP_ENDPOINT_DATA_DELIVERED) {
        state->data_receipts++;
    } else if (notice->event == DMP_ENDPOINT_DATA_CREDIT) {
        state->data_credits++;
    } else if (notice->event == DMP_ENDPOINT_DATA_SETTLEMENT_OVERDUE) {
        state->data_settlement_overdue++;
        state->overdue_transfer = notice->request;
        state->overdue_association = notice->association;
    } else if (notice->event == DMP_ENDPOINT_ASSEMBLED || notice->event == DMP_ENDPOINT_DATA) {
        state->assembled++;
        state->body_n = notice->payload.size <= sizeof state->body ? notice->payload.size : 0U;
        if (state->body_n != 0U) {
            memcpy(state->body, notice->payload.data, state->body_n);
        }
    }
}

static dmp_status wire_submit(void *context, const dmp_tx_submission *submission)
{
    wire *link = context;
    if (link == NULL || submission == NULL || submission->frame.data == NULL ||
        submission->complete == NULL || submission->frame.size > FRAME_CAP) {
        return DMP_INVALID_ARGUMENT;
    }
    link->submits++;
    if (link->always_busy) {
        return DMP_BUSY;
    }
    if (link->fail_unsent) {
        link->fail_unsent--;
        submission->complete(submission->owner, submission->token, DMP_TX_FAILED_UNSENT, link->now);
        return DMP_OK;
    }
    if (link->drop_remaining > 0) {
        link->drop_remaining--;
        if (link->delay) {
            if (link->pending) {
                return DMP_BUSY;
            }
            link->pending = 1;
            link->complete = submission->complete;
            link->owner = submission->owner;
            link->token = submission->token;
            link->borrowed_frame = submission->frame.data;
            link->borrowed_len = submission->frame.size;
            return DMP_OK;
        }
        submission->complete(submission->owner, submission->token, DMP_TX_TRANSMITTED, link->now);
        return DMP_OK;
    }
    if (link->n >= QUEUE) {
        return DMP_BUSY;
    }
    memcpy(link->q[link->n].frame, submission->frame.data, submission->frame.size);
    link->q[link->n].len = submission->frame.size;
    link->q[link->n].used = 1;
    link->n++;
    if (link->duplicate_next && link->n < QUEUE) {
        link->q[link->n] = link->q[link->n - 1];
        link->n++;
        link->duplicate_next = 0;
    }
    if (link->delay) {
        if (link->pending) {
            return DMP_BUSY;
        }
        link->pending = 1;
        link->complete = submission->complete;
        link->owner = submission->owner;
        link->token = submission->token;
        link->borrowed_frame = submission->frame.data;
        link->borrowed_len = submission->frame.size;
        return DMP_OK;
    }
    submission->complete(submission->owner, submission->token, DMP_TX_TRANSMITTED, link->now);
    return DMP_OK;
}

static void wire_finish(wire *link, dmp_tx_outcome outcome)
{
    dmp_tx_complete_fn complete;
    void *owner;
    dmp_tx_token token;
    if (!link->pending) {
        return;
    }
    complete = link->complete;
    owner = link->owner;
    token = link->token;
    link->pending = 0;
    link->borrowed_frame = NULL;
    link->borrowed_len = 0U;
    complete(owner, token, outcome, link->now);
}

static dmp_status wire_cancel(void *context, dmp_tx_token token)
{
    wire *link = context;
    link->cancels++;
    if (link->cancel_inline && link->pending &&
        token.slot == link->token.slot && token.generation == link->token.generation) {
        wire_finish(link, DMP_TX_CANCELLED_UNSENT);
    }
    return link->cancel_status;
}

static int boot_with_binding_profile(node *self, int producer, dmp_time_ms now,
                                     dmp_endpoint_framing_mode framing_mode,
                                     uint32_t encoded_mtu, uint32_t transport_mtu,
                                     uint32_t fragments, const dmp_config *profile_override,
                                     int skip_admission, dmp_status expected_init)
{
    dmp_config input;
    dmp_admitted_profile admitted;
    dmp_endpoint_storage storage;
    dmp_identity_context_config identity;
    dmp_message_origin local;
    dmp_message_origin peer;
    dmp_status init_status;
    memset(self, 0, sizeof *self);
    fill_direct(&input);
    input.fragments = fragments;
    if (encoded_mtu != 0U) {
        input.encoded_mtu = encoded_mtu;
    }
    if (profile_override != NULL) {
        input = *profile_override;
    }
    if (input.fragments == 1U) {
        input.data[1] = (dmp_data_policy){.max_bytes = 16U,
                                         .modes = DMP_DATA_ACKNOWLEDGED};
        input.data_completion_ms = 0U;
        input.data_completions_per_peer = 0U;
    }
    if (skip_admission) {
        admitted = input;
    } else {
        CHECK(dmp_config_admit(&input, &admitted) == DMP_OK);
    }
    memset(&local, 0, sizeof local);
    memset(&peer, 0, sizeof peer);
    local.namespace_id = 1U;
    peer.namespace_id = 1U;
    if (producer) {
        local.origin_id = 10U;
        local.epoch = 7U;
        peer.origin_id = 20U;
        peer.epoch = 9U;
    } else {
        local.origin_id = 20U;
        local.epoch = 9U;
        peer.origin_id = 10U;
        peer.epoch = 7U;
    }
    memset(&identity, 0, sizeof identity);
    identity.local = local;
    identity.peer = peer;
    identity.security = 0U;
    self->app.producer = producer;
    self->app.generation = 1U;
    self->app.sync_generation = 1U;
    self->app.init_deadline = now + SAMPLE_INIT_DEADLINE_MS;
    if (!producer) {
        self->app.have_association = 1;
        self->app.association.namespace_id = 1U;
        self->app.association.origin_id = 10U;
        self->app.association.epoch = 7U;
    }
    self->wire.self = self;
    self->wire.now = now;
    self->transport.context = &self->wire;
    self->transport.submit = wire_submit;
    self->transport.cancel = wire_cancel;
    self->transport.caps.max_frame_bytes = transport_mtu;
    self->transport.caps.ownership = DMP_TX_BORROW;
    self->transport.caps.synchronous_completion = true;
    memset(&storage, 0, sizeof storage);
    storage.profile = &admitted;
    storage.framing_mode = framing_mode;
    storage.peer_states = self->peer_states;
    storage.peer_state_capacity = sizeof self->peer_states / sizeof self->peer_states[0];
    storage.identity_slots = self->ids;
    storage.identity_capacity = sizeof self->ids / sizeof self->ids[0];
    storage.context = identity;
    storage.transport = &self->transport;
    storage.notice = on_notice;
    storage.notice_user = self;
    storage.maximum_grants = test_grants;
    storage.maximum_grant_count = sizeof test_grants / sizeof test_grants[0];
    storage.validate_data = validate_sample;
    storage.read_time = test_now;
    storage.read_time_user = self;
    storage.senders = self->senders;
    storage.sender_capacity = SENDERS;
    storage.sender_payload = self->sender_payload;
    storage.sender_payload_capacity = sizeof self->sender_payload;
    storage.results = self->results;
    storage.result_capacity = RESULTS;
    storage.result_payload = self->result_payload;
    storage.result_payload_capacity = sizeof self->result_payload;
    storage.history = self->history;
    storage.history_capacity = HISTORY;
    storage.correlations = self->correlations;
    storage.correlation_capacity = CORRELATIONS;
    storage.history_metadata = self->history_metadata;
    storage.history_metadata_capacity = sizeof self->history_metadata;
    storage.correlation_metadata = self->correlation_metadata;
    storage.correlation_metadata_capacity = sizeof self->correlation_metadata;
    storage.adapters = self->adapters;
    storage.adapter_capacity = ADAPTERS;
    storage.frames = self->frames;
    storage.frame_capacity = sizeof self->frames;
    storage.assemblies = self->assemblies;
    storage.assembly_capacity = ASSEMBLIES;
    storage.tombstones = self->tombstones;
    storage.tombstone_capacity = TOMBSTONES;
    storage.data_completions = self->completions;
    storage.data_completion_capacity = sizeof self->completions / sizeof self->completions[0];
    storage.assembly_payload = self->assembly_payload;
    storage.assembly_payload_capacity = sizeof self->assembly_payload;
    storage.assembly_metadata = self->assembly_metadata;
    storage.assembly_metadata_capacity = sizeof self->assembly_metadata;
    storage.fragment_message = self->fragment_message;
    storage.fragment_message_capacity = sizeof self->fragment_message;
    storage.fragment_frame = self->fragment_frame;
    storage.fragment_frame_capacity = sizeof self->fragment_frame;






    if (framing_mode == DMP_ENDPOINT_FRAMING_STREAM_R) {
        storage.stream_tx = self->stream_tx;
        storage.stream_tx_capacity = sizeof self->stream_tx;
        storage.stream_rx = self->stream_rx;
        storage.stream_rx_capacity = sizeof self->stream_rx;
    }
    if (expected_init == DMP_OK) {
        dmp_config mismatch = admitted;
        mismatch.data[0].max_bytes--;
        storage.profile_authority = &admitted;
        storage.profile = &mismatch;
        CHECK(dmp_endpoint_init(&self->endpoint, &storage, now) == DMP_AUTHENTICATION_FAILURE);
        storage.profile = &admitted;
        storage.peer_state_capacity = 0U;
        CHECK(dmp_endpoint_init(&self->endpoint, &storage, now) == DMP_INVALID_ARGUMENT);
    }
    storage.peer_state_capacity = sizeof self->peer_states / sizeof self->peer_states[0];
    init_status = dmp_endpoint_init(&self->endpoint, &storage, now);
    if (init_status != expected_init) {
        (void)fprintf(stderr, "endpoint init returned %d, expected %d\n", (int)init_status,
                       (int)expected_init);
    }
    CHECK(init_status == expected_init);
    if (expected_init != DMP_OK) {
        CHECK(self->endpoint.initialized == 0U);
        CHECK(self->endpoint.peer_count == 0U);
        CHECK(self->endpoint.profile.peers == 0U);
        return 0;
    }
    CHECK(self->endpoint.profile.assembly_tombstone_slots == TOMBSTONES);
    CHECK(self->endpoint.profile.control_slots == 2U);
    CHECK(self->endpoint.profile.adapter_slots == 3U);
    return 0;
}

static int boot_with_binding(node *self, int producer, dmp_time_ms now,
                             dmp_endpoint_framing_mode framing_mode, uint32_t encoded_mtu,
                             uint32_t transport_mtu, uint32_t fragments,
                             dmp_status expected_init)
{
    return boot_with_binding_profile(self, producer, now, framing_mode, encoded_mtu,
                                     transport_mtu, fragments, NULL, 0, expected_init);
}

static int boot(node *self, int producer, dmp_time_ms now)
{
    return boot_with_binding(self, producer, now, DMP_ENDPOINT_FRAMING_STREAM_R, 0U,
                             FRAME_CAP, 16U, DMP_OK);
}

static int test_runtime_selective_profile_validation(void)
{
    dmp_config profile;

    fill_direct(&profile);
    profile.recovery[0] = DMP_PROFILE_RECOVERY_SELECTIVE32;
    CHECK(boot_with_binding_profile(&left, 1, 100U, DMP_ENDPOINT_FRAMING_STREAM_R,
                                   0U, FRAME_CAP, 16U, &profile, 1,
                                   DMP_UNSUPPORTED) == 0);

    fill_direct(&profile);
    profile.recovery[0] = DMP_PROFILE_RECOVERY_SELECTIVE32;
    profile.burst_span_ms = 1U;
    profile.forward_delay_ms = 1U;
    profile.return_delay_ms = 1U;
    profile.feedback_guard_ms = 1U;
    profile.feedback_delay_ms = 1U;
    profile.record_margin_ms = 1U;
    profile.max_probes = 1U;
    profile.max_status = 1U;
    profile.max_bursts = 2U;
    profile.response_timeout_ms = 1U;
    profile.send_horizon_ms = 10U;
    profile.collect_ms = 4U;
    profile.assembly_ms = 12U;
    CHECK(boot_with_binding_profile(&left, 1, 100U, DMP_ENDPOINT_FRAMING_STREAM_R,
                                   0U, FRAME_CAP, 16U, &profile, 1,
                                   DMP_UNSUPPORTED) == 0);

    profile.response_timeout_ms = 6U;
    profile.max_probes = 2U;
    CHECK(boot_with_binding_profile(&left, 1, 100U, DMP_ENDPOINT_FRAMING_STREAM_R,
                                   0U, FRAME_CAP, 16U, &profile, 1,
                                   DMP_UNSUPPORTED) == 0);

    profile.max_probes = 1U;
    CHECK(boot_with_binding_profile(&left, 1, 100U, DMP_ENDPOINT_FRAMING_STREAM_R,
                                   0U, FRAME_CAP, 16U, &profile, 1, DMP_OK) == 0);
    return 0;
}

static int test_stream_partial_timeout_profile(void)
{
    dmp_config profile;
    uint8_t partial[] = {0U, 0x01U};
    uint8_t continuation = 0x02U;
    dmp_stream_result expired;

    fill_direct(&profile);
    profile.collect_ms = 980U;
    CHECK(boot_with_binding_profile(&left, 1, 100U, DMP_ENDPOINT_FRAMING_STREAM_R,
                                    0U, FRAME_CAP, 16U, &profile, 0, DMP_OK) == 0);
    CHECK(left.endpoint.profile.collect_ms == 980U);
    CHECK(left.endpoint.peers[0].decoder.config.partial_timeout_ms == 26U);
    CHECK(dmp_endpoint_rx(&left.endpoint, span(partial, sizeof partial), 100U) == DMP_OK);
    CHECK(left.endpoint.peers[0].decoder.timer_armed);
    CHECK(left.endpoint.peers[0].decoder.deadline == 126U);
    CHECK(dmp_endpoint_rx(&left.endpoint, span(&continuation, 1U), 110U) == DMP_OK);
    CHECK(left.endpoint.peers[0].decoder.deadline == 126U);
    expired = dmp_stream_poll(&left.endpoint.peers[0].decoder, 126U);
    CHECK(expired.status == DMP_DEADLINE_EXPIRED);
    CHECK(expired.event == DMP_STREAM_DISCARDED);

    profile.frame_tx_ms = 2U;
    profile.forward_delay_ms = 17U;
    profile.return_delay_ms = 23U;
    profile.data_completion_ms = profile.data_local_lifetime_ms + profile.return_delay_ms +
                                 profile.record_margin_ms;
    CHECK(boot_with_binding_profile(&left, 1, 100U, DMP_ENDPOINT_FRAMING_STREAM_R,
                                    0U, FRAME_CAP, 16U, &profile, 0, DMP_OK) == 0);
    CHECK(left.endpoint.peers[0].decoder.config.partial_timeout_ms == 30U);

    {
        const dmp_peer_handle initial = {0U, 1U};
        dmp_peer_handle replacement;
        dmp_identity_context_config context = left.endpoint.mem.context;

        CHECK(dmp_endpoint_rx(&left.endpoint, span(partial, sizeof partial), 100U) == DMP_OK);
        context.peer.epoch++;
        CHECK(dmp_endpoint_replace_none_peer_context(&left.endpoint, initial, &context,
                                                      101U, &replacement) == DMP_OK);
        CHECK(dmp_endpoint_rx(&left.endpoint, span(&continuation, 1U), 101U) == DMP_STALE_HANDLE);
        CHECK(dmp_endpoint_rx_from(&left.endpoint, initial, span(&continuation, 1U),
                                   101U) == DMP_STALE_HANDLE);
        CHECK(!left.endpoint.peers[replacement.slot].decoder.timer_armed);
        CHECK(dmp_endpoint_rx_from(&left.endpoint, replacement, span(partial, sizeof partial),
                                   101U) == DMP_OK);
        CHECK(left.endpoint.peers[replacement.slot].decoder.deadline == 131U);
    }

    profile.frame_tx_ms = 0U;
    CHECK(boot_with_binding_profile(&left, 1, 100U, DMP_ENDPOINT_FRAMING_STREAM_R,
                                    0U, FRAME_CAP, 16U, &profile, 0,
                                    DMP_INVALID_ARGUMENT) == 0);
    return 0;
}

static int deliver(node *from, node *to, dmp_time_ms now, int limit)
{
    int count;
    int i;
    int processed = 0;
    count = from->wire.n;
    if (limit >= 0 && limit < count) {
        count = limit;
    }
    for (i = 0; i < count; i++) {
        dmp_status status;
        dmp_bytes bytes = span(from->wire.q[i].frame, from->wire.q[i].len);
        status = dmp_endpoint_rx(&to->endpoint, bytes, now);
        processed++;
        if (status == DMP_DUPLICATE) {
            to->app.duplicates++;
        }
        if (status != DMP_OK && status != DMP_INCOMPLETE && status != DMP_DUPLICATE) {
            from->wire.n -= processed;
            if (from->wire.n > 0) {
                memmove(&from->wire.q[0], &from->wire.q[processed],
                        (size_t)from->wire.n * sizeof from->wire.q[0]);
            }
            return status == DMP_QUOTA_EXHAUSTED ? 2 : 1;
        }
    }
    from->wire.n -= processed;
    if (from->wire.n > 0 && processed > 0) {
        memmove(&from->wire.q[0], &from->wire.q[processed],
                (size_t)from->wire.n * sizeof from->wire.q[0]);
    }
    return 0;
}

static int service(node *self, dmp_time_ms now)
{
    uint8_t payload[SAMPLE1_READ_BYTES];
    size_t n = 0U;
    dmp_status status;
    if (!self->app.producer || !self->app.have_pending) {
        return 0;
    }
    if (self->app.hold_complete) {
        return 0;
    }
    if (self->app.req_n == 1U && self->app.req[0] == SAMPLE1_READ) {
        dmp_bytes empty;
        if (self->app.bad_result) {
            payload[0] = 0x03U;
            status = dmp_endpoint_complete(&self->endpoint, self->app.pending, false, 0U,
                                           span(payload, 1U), now);
            CHECK(status == DMP_OK);
            self->app.have_pending = 0;
            return 0;
        }
        if (!self->app.have_snapshot) {
            empty.data = NULL;
            empty.size = 0U;
            status = dmp_endpoint_complete(&self->endpoint, self->app.pending, true,
                                           SAMPLE_NO_SAMPLE, empty, now);
            CHECK(status == DMP_OK);
            self->app.have_pending = 0;
            return 0;
        }
        n = sample1_read_rsp(payload, self->app.snap_epoch, self->app.snap_index,
                             self->app.snap_value);
    } else if (self->app.req_n == 1U && self->app.req[0] == SAMPLE1_STATUS) {
        n = sample1_status_rsp(payload, 1U);
    } else {
        return 1;
    }
    status = dmp_endpoint_complete(&self->endpoint, self->app.pending, false, 0U, span(payload, n),
                                   now);
    CHECK(status == DMP_OK);
    self->app.have_pending = 0;
    return 0;
}

/* A2 step 4. The consumer clock is init_deadline, not reliability's
 * result_deadline_ms. Reaching it, or exhausting attempts so the next READ
 * would start outside it, is a local initialization failure. */
static void fail_init(app *state)
{
    state->init_failed = 1;
    state->init_pending = 0;
    state->have_designated = 0;
    state->want_retry = 0;
}

static void observe_init_deadline(app *state, dmp_time_ms now)
{
    if (state->producer || state->synchronized || state->init_failed) {
        return;
    }
    if (!state->have_designated && !state->want_retry && !state->init_pending) {
        return;
    }
    if (now < state->init_deadline) {
        return;
    }
    fail_init(state);
}

static void close_init_attempt(app *state, dmp_time_ms now)
{
    dmp_time_ms retry_at = 0U;
    if (state->init_failed) {
        state->init_pending = 0;
        state->want_retry = 0;
        return;
    }
    if (!state->init_pending) {
        return;
    }
    state->init_pending = 0;
    state->have_designated = 0;
    state->init_used++;
    if ((uint32_t)state->init_used < (uint32_t)SAMPLE_INIT_ATTEMPTS &&
        dmp_deadline_after(now, (uint64_t)SAMPLE_INIT_RETRY_MS, &retry_at) == DMP_OK &&
        retry_at < state->init_deadline) {
        state->want_retry = 1;
        state->retry_at = retry_at;
        return;
    }
    fail_init(state);
}

static int consider_init(node *self, dmp_time_ms now)
{
    uint8_t req[1];
    dmp_reliability_handle handle;
    if (self->app.producer || !self->app.want_retry || now < self->app.retry_at ||
        self->app.init_failed || self->app.synchronized) {
        return 0;
    }
    self->app.want_retry = 0;
    CHECK(sample1_read_req(req) == 1U);
    CHECK(dmp_endpoint_submit_req(&self->endpoint, 1U, span(req, 1U), now, &handle) == DMP_OK);
    self->app.have_designated = 1;
    self->app.designated = handle;
    self->app.sync_generation = self->app.generation;
    self->app.init_reads++;
    return 0;
}

static int pump(dmp_time_ms now, int rounds)
{
    int i;
    left.wire.now = now;
    right.wire.now = now;
    for (i = 0; i < rounds; i++) {
        observe_init_deadline(&left.app, now);
        observe_init_deadline(&right.app, now);
        CHECK(consider_init(&left, now) == 0);
        CHECK(consider_init(&right, now) == 0);
        CHECK(service(&left, now) == 0);
        CHECK(service(&right, now) == 0);
        CHECK(dmp_endpoint_poll(&left.endpoint, now) == DMP_OK);
        CHECK(dmp_endpoint_poll(&right.endpoint, now) == DMP_OK);
        CHECK(deliver(&left, &right, now, -1) == 0);
        CHECK(deliver(&right, &left, now, -1) == 0);
        close_init_attempt(&left.app, now);
        close_init_attempt(&right.app, now);
    }
    CHECK(service(&left, now) == 0);
    CHECK(service(&right, now) == 0);
    close_init_attempt(&left.app, now);
    close_init_attempt(&right.app, now);
    return 0;
}

/* Consume the coordinated Stream R open delimiter before tests count or inject
 * application frames. Keep packet-mode tests on their separate path. */
static int sync_stream_r_pair(dmp_time_ms now)
{
    CHECK(pump(now, 1) == 0);
    CHECK(left.wire.n == 0 && right.wire.n == 0);
    left.wire.submits = 0;
    right.wire.submits = 0;
    return 0;
}

static int designate_read(node *self, dmp_time_ms now, dmp_reliability_handle *out)
{
    uint8_t req[1];
    CHECK(sample1_read_req(req) == 1U);
    CHECK(dmp_endpoint_submit_req(&self->endpoint, 1U, span(req, 1U), now, out) == DMP_OK);
    self->app.have_designated = 1;
    self->app.designated = *out;
    self->app.sync_generation = self->app.generation;
    self->app.init_reads++;
    return 0;
}

/* Step 1 of a later initialization. The retained sample cache stays, and it is
 * not presented as synchronized. */
static void begin_init(app *state, dmp_time_ms now)
{
    state->synchronized = 0;
    state->generation++;
    state->have_designated = 0;
    state->init_used = 0;
    state->init_failed = 0;
    state->init_pending = 0;
    state->want_retry = 0;
    state->init_deadline = now + SAMPLE_INIT_DEADLINE_MS;
}

/* Returns a new epoch only after a successful save. A definite failure does not
 * consume the candidate. An indeterminate save may have written it, so the
 * candidate is skipped and is still not reserved. Recovery after state loss is
 * not implemented. */
static int reserve_sample_epoch(void *user, uint64_t *epoch)
{
    sample_epoch_port *port = user;
    uint64_t candidate;

    if (port == NULL || epoch == NULL) {
        return SAMPLE_EPOCH_FAILED;
    }
    port->reserves++;
    if (port->outcome == SAMPLE_EPOCH_FAILED) {
        return SAMPLE_EPOCH_FAILED;
    }
    candidate = port->next_candidate;
    if (port->outcome == SAMPLE_EPOCH_INDETERMINATE) {
        if (port->next_candidate != UINT64_MAX) {
            port->next_candidate++;
        }
        return SAMPLE_EPOCH_INDETERMINATE;
    }
    if (port->next_candidate != UINT64_MAX) {
        port->next_candidate++;
    }
    port->saved = candidate;
    port->have_saved = 1;
    port->reserved_count++;
    *epoch = candidate;
    return SAMPLE_EPOCH_SAVED;
}

static int close_sample_epoch_associations(void *user, uint64_t old_epoch)
{
    sample_epoch_port *port = user;

    if (port == NULL || !port->close_allowed) {
        return 0;
    }
    port->closes++;
    port->closed_epoch = old_epoch;
    return 1;
}

static void attach_epoch_port(node *self, sample_epoch_port *port)
{
    self->app.reserve_epoch = reserve_sample_epoch;
    self->app.close_epoch_associations = close_sample_epoch_associations;
    self->app.epoch_user = port;
}

/* The host app model asks its persistent port for a fresh epoch after first
 * publication, source-state loss, and sample-index exhaustion. */
static int publish_sample(node *self, uint32_t value, dmp_time_ms now)
{
    app *state = &self->app;
    sample_epoch_port *port = state->epoch_user;
    uint8_t telem[SAMPLE1_TELEM_BYTES];
    uint64_t reserved = 0U;
    uint64_t old_epoch = 0U;
    size_t n;
    int save;

    if (state->publication_stopped || state->reserve_epoch == NULL) {
        return 1;
    }
    if (!state->epoch_ready) {
        int have_old_epoch = port != NULL && port->have_saved;

        if (have_old_epoch) {
            old_epoch = port->saved;
        }
        save = state->reserve_epoch(state->epoch_user, &reserved);
        if (save != SAMPLE_EPOCH_SAVED || (have_old_epoch && reserved == old_epoch) ||
            (have_old_epoch &&
             (state->close_epoch_associations == NULL ||
              !state->close_epoch_associations(state->epoch_user, old_epoch)))) {
            state->publication_stopped = 1;
            state->epoch_ready = 0;
            return 1;
        }
        state->epoch = reserved;
        state->epoch_ready = 1;
        state->index = 0U;
    }
    /* Index exhaustion consumes a fresh durable epoch. Do not expose it until
     * every association bound to the old sample epoch has been closed. */
    if (state->index == UINT32_MAX) {
        save = state->reserve_epoch(state->epoch_user, &reserved);
        if (save != SAMPLE_EPOCH_SAVED || reserved == state->epoch ||
            state->close_epoch_associations == NULL ||
            !state->close_epoch_associations(state->epoch_user, state->epoch)) {
            state->publication_stopped = 1;
            return 1;
        }
        state->epoch = reserved;
        state->index = 0U;
    }
    state->index++;
    state->value = value;
    state->have_sample = 1;
    n = sample1_telem(telem, state->epoch, state->index, state->value);
    if (dmp_endpoint_submit_data(&self->endpoint, 1U, false, span(telem, n), (dmp_bytes){0}, now, &(dmp_reliability_handle){0}) != DMP_OK) {
        return 1;
    }
    return 0;
}

static int test_sample_epoch_restart(void)
{
    sample_epoch_port port;
    dmp_time_ms now = 1000U;
    int reserves;
    int submits;
    memset(&port, 0, sizeof port);
    port.next_candidate = 41U;
    port.outcome = SAMPLE_EPOCH_SAVED;
    port.close_allowed = 1;
    CHECK(boot(&left, 1, now) == 0);
    CHECK(boot(&right, 0, now) == 0);
    CHECK(left.ids[0].local.epoch == 7U);
    CHECK(left.ids[0].local.origin_id == 10U);
    attach_epoch_port(&left, &port);
    CHECK(publish_sample(&left, 300U, now) == 0);
    CHECK(port.reserved_count == 1);
    CHECK(port.have_saved == 1);
    CHECK(port.saved == 41U);
    CHECK(left.app.epoch == 41U);
    CHECK(left.app.index == 1U);
    CHECK(left.app.publication_stopped == 0);
    CHECK(pump(now, 4) == 0);
    reserves = port.reserves;
    submits = left.wire.submits;
    left.app.epoch = 0U;
    left.app.index = 0U;
    left.app.value = 0U;
    left.app.have_sample = 0;
    left.app.epoch_ready = 0;
    left.app.publication_stopped = 0;
    CHECK(publish_sample(&left, 301U, now) == 0);
    CHECK(port.reserves == reserves + 1);
    CHECK(port.reserved_count == 2);
    CHECK(port.saved == 42U);
    CHECK(port.closes == 1);
    CHECK(port.closed_epoch == 41U);
    CHECK(left.app.epoch == 42U);
    CHECK(left.app.index == 1U);
    CHECK(left.app.have_sample == 1);
    CHECK(left.app.publication_stopped == 0);
    CHECK(pump(now, 4) == 0);
    CHECK(left.wire.submits > submits);
    CHECK(right.app.telem_n == SAMPLE1_TELEM_BYTES);
    CHECK(sample1_load_u64(right.app.telem) == 42U);
    CHECK(sample1_load_u32(right.app.telem + 8) == 1U);
    CHECK(sample1_load_u32(right.app.telem + 12) == 301U);
    CHECK(left.ids[0].local.epoch == 7U);
    CHECK(left.ids[0].local.origin_id == 10U);
    return 0;
}

static int test_sample_epoch_fail(void)
{
    sample_epoch_port port;
    dmp_time_ms now = 1000U;
    memset(&port, 0, sizeof port);
    port.next_candidate = 41U;
    port.outcome = SAMPLE_EPOCH_FAILED;
    CHECK(boot(&left, 1, now) == 0);
    CHECK(left.ids[0].local.epoch == 7U);
    attach_epoch_port(&left, &port);
    left.app.index = 9U;
    CHECK(publish_sample(&left, 300U, now) != 0);
    CHECK(left.app.publication_stopped == 1);
    CHECK(left.app.epoch_ready == 0);
    CHECK(left.app.epoch == 0U);
    CHECK(left.app.index == 9U);
    CHECK(left.app.have_sample == 0);
    CHECK(port.have_saved == 0);
    CHECK(port.reserved_count == 0);
    CHECK(port.reserves == 1);
    CHECK(port.next_candidate == 41U);
    CHECK(left.wire.submits == 0);
    CHECK(publish_sample(&left, 301U, now) != 0);
    CHECK(port.reserves == 1);
    CHECK(left.app.index == 9U);
    CHECK(left.ids[0].local.epoch == 7U);
    CHECK(left.ids[0].local.origin_id == 10U);
    return 0;
}

static int test_sample_epoch_indeterminate(void)
{
    sample_epoch_port port;
    dmp_time_ms now = 1000U;
    memset(&port, 0, sizeof port);
    port.next_candidate = 77U;
    port.outcome = SAMPLE_EPOCH_INDETERMINATE;
    CHECK(boot(&left, 1, now) == 0);
    CHECK(left.ids[0].local.epoch == 7U);
    attach_epoch_port(&left, &port);
    left.app.index = 4U;
    CHECK(publish_sample(&left, 300U, now) != 0);
    CHECK(left.app.publication_stopped == 1);
    CHECK(left.app.epoch_ready == 0);
    CHECK(left.app.epoch == 0U);
    CHECK(left.app.epoch != 77U);
    CHECK(left.app.index == 4U);
    CHECK(left.app.have_sample == 0);
    CHECK(port.have_saved == 0);
    CHECK(port.reserved_count == 0);
    CHECK(port.saved == 0U);
    CHECK(port.reserves == 1);
    CHECK(left.wire.submits == 0);
    CHECK(publish_sample(&left, 301U, now) != 0);
    CHECK(port.reserves == 1);
    CHECK(port.have_saved == 0);
    CHECK(left.ids[0].local.epoch == 7U);
    CHECK(left.ids[0].local.origin_id == 10U);
    return 0;
}

static int test_sample_epoch_index_exhaustion(void)
{
    sample_epoch_port port;
    dmp_time_ms now = 1000U;
    int submits;

    memset(&port, 0, sizeof port);
    port.next_candidate = 41U;
    port.outcome = SAMPLE_EPOCH_SAVED;
    port.close_allowed = 1;
    CHECK(boot(&left, 1, now) == 0);
    CHECK(boot(&right, 0, now) == 0);
    attach_epoch_port(&left, &port);
    CHECK(publish_sample(&left, 300U, now) == 0);
    CHECK(pump(now, 4) == 0);
    CHECK(left.app.epoch == 41U);
    CHECK(left.app.index == 1U);
    CHECK(port.reserves == 1);
    submits = left.wire.submits;

    left.app.index = UINT32_MAX;
    CHECK(publish_sample(&left, 301U, now + 1U) == 0);
    CHECK(port.reserves == 2);
    CHECK(port.reserved_count == 2);
    CHECK(port.saved == 42U);
    CHECK(port.closes == 1);
    CHECK(port.closed_epoch == 41U);
    CHECK(left.app.epoch == 42U);
    CHECK(left.app.index == 1U);
    CHECK(left.app.value == 301U);
    CHECK(left.app.publication_stopped == 0);
    CHECK(pump(now + 1U, 4) == 0);
    CHECK(left.wire.submits > submits);
    CHECK(right.app.telem_n == SAMPLE1_TELEM_BYTES);
    CHECK(sample1_load_u64(right.app.telem) == 42U);
    CHECK(sample1_load_u32(right.app.telem + 8U) == 1U);
    CHECK(sample1_load_u32(right.app.telem + 12U) == 301U);

    /* If association closure fails after the durable reservation, fail closed
     * and leave the consumed epoch skipped rather than publishing through the
     * old association or attempting the same reservation again. */
    memset(&port, 0, sizeof port);
    port.next_candidate = 41U;
    port.outcome = SAMPLE_EPOCH_SAVED;
    CHECK(boot(&left, 1, now) == 0);
    CHECK(boot(&right, 0, now) == 0);
    attach_epoch_port(&left, &port);
    CHECK(publish_sample(&left, 300U, now) == 0);
    CHECK(pump(now, 4) == 0);
    left.app.index = UINT32_MAX;
    submits = left.wire.submits;
    CHECK(publish_sample(&left, 302U, now + 1U) != 0);
    CHECK(left.app.publication_stopped == 1);
    CHECK(left.app.epoch_ready == 1);
    CHECK(left.app.epoch == 41U);
    CHECK(left.app.index == UINT32_MAX);
    CHECK(port.reserves == 2);
    CHECK(port.reserved_count == 2);
    CHECK(port.saved == 42U);
    CHECK(port.closes == 0);
    CHECK(left.wire.submits == submits);
    CHECK(publish_sample(&left, 303U, now + 2U) != 0);
    CHECK(port.reserves == 2);
    CHECK(left.wire.submits == submits);
    return 0;
}

static int test_sample1(void)
{
    uint8_t built[SAMPLE1_READ_BYTES];
    uint8_t telem[SAMPLE1_TELEM_BYTES];
    uint8_t req[1];
    uint8_t older[SAMPLE1_TELEM_BYTES];
    dmp_reliability_handle handle;
    dmp_time_ms now = 1000U;
    CHECK(boot(&left, 1, now) == 0);
    CHECK(boot(&right, 0, now) == 0);
    CHECK(sample1_read_rsp(built, 1U, 2U, 300U) == sizeof READ_RSP);
    CHECK(memcmp(built, READ_RSP, sizeof READ_RSP) == 0);
    CHECK(sample1_telem(built, 1U, 2U, 300U) == sizeof TELEM_CANON);
    CHECK(memcmp(built, TELEM_CANON, sizeof TELEM_CANON) == 0);
    left.app.have_sample = 1;
    left.app.epoch = 1U;
    left.app.index = 2U;
    left.app.value = 300U;
    CHECK(sample1_telem(older, 1U, 2U, 1U) == sizeof older);
    CHECK(sample1_telem(telem, 1U, 2U, 300U) == sizeof telem);
    CHECK(dmp_endpoint_submit_data(&left.endpoint, 1U, false, span(older, sizeof older), (dmp_bytes){0}, now, &(dmp_reliability_handle){0}) == DMP_OK);
    CHECK(dmp_endpoint_submit_data(&left.endpoint, 1U, false, span(telem, sizeof telem),
                                   (dmp_bytes){0}, now, &(dmp_reliability_handle){0}) == DMP_BUSY);
    CHECK(pump(now, 4) == 0);
    CHECK(right.app.telems == 1 && right.app.discarded == 1 && !right.app.synchronized);
    CHECK(memcmp(right.app.telem, older, sizeof older) == 0);
    CHECK(dmp_endpoint_submit_data(&left.endpoint, 1U, false, span(telem, sizeof telem), (dmp_bytes){0}, now, &(dmp_reliability_handle){0}) == DMP_OK);
    CHECK(pump(now, 4) == 0);
    CHECK(right.app.telems == 2);
    CHECK(right.app.telem_n == sizeof TELEM_CANON);
    CHECK(memcmp(right.app.telem, TELEM_CANON, sizeof TELEM_CANON) == 0);
    CHECK(right.app.discarded == 2);
    CHECK(right.app.synchronized == 0);
    CHECK(sample1_read_req(req) == 1U);
    CHECK(dmp_endpoint_submit_req(&right.endpoint, 1U, span(req, 1U), now, &handle) == DMP_OK);
    right.app.have_designated = 1;
    right.app.designated = handle;
    CHECK(pump(now, 8) == 0);
    CHECK(left.app.accepts == 1);
    CHECK(right.app.results == 1);
    CHECK(right.app.result_n == sizeof READ_RSP);
    CHECK(memcmp(right.app.result, READ_RSP, sizeof READ_RSP) == 0);
    CHECK(right.app.synchronized == 1);
    CHECK(right.app.live_index == 2U);
    CHECK(right.app.live_value == 300U);
    CHECK(sample1_status_req(req) == 1U);
    CHECK(dmp_endpoint_submit_req(&right.endpoint, 1U, span(req, 1U), now, &handle) == DMP_OK);
    CHECK(pump(now, 8) == 0);
    CHECK(left.app.accepts == 2);
    CHECK(right.app.results == 2);
    CHECK(right.app.result_n == sizeof STATUS_RSP);
    CHECK(memcmp(right.app.result, STATUS_RSP, sizeof STATUS_RSP) == 0);
    CHECK(sample1_telem(telem, 1U, 3U, 400U) == sizeof telem);
    CHECK(dmp_endpoint_submit_data(&left.endpoint, 1U, false, span(telem, sizeof telem), (dmp_bytes){0}, now, &(dmp_reliability_handle){0}) == DMP_OK);
    CHECK(pump(now, 4) == 0);
    CHECK(right.app.live_index == 3U);
    CHECK(right.app.live_value == 400U);
    CHECK(sample1_telem(telem, 1U, 2U, 1U) == sizeof telem);
    CHECK(dmp_endpoint_submit_data(&left.endpoint, 1U, false, span(telem, sizeof telem), (dmp_bytes){0}, now, &(dmp_reliability_handle){0}) == DMP_OK);
    CHECK(pump(now, 4) == 0);
    CHECK(right.app.rollbacks == 1);
    CHECK(right.app.live_index == 3U);
    CHECK(right.app.live_value == 400U);
    CHECK(sample1_telem(telem, 99U, 1U, 5U) == sizeof telem);
    CHECK(dmp_endpoint_submit_data(&left.endpoint, 1U, false, span(telem, sizeof telem), (dmp_bytes){0}, now, &(dmp_reliability_handle){0}) == DMP_OK);
    CHECK(pump(now, 4) == 0);
    CHECK(right.app.violations == 1);
    CHECK(right.app.live_index == 3U);
    CHECK(right.app.live_value == 400U);
    /* sample_order: a later READ snapshot must not roll the live sample back. */
    left.app.epoch = 1U;
    left.app.index = 2U;
    left.app.value = 1U;
    CHECK(sample1_read_req(req) == 1U);
    CHECK(dmp_endpoint_submit_req(&right.endpoint, 1U, span(req, 1U), now, &handle) == DMP_OK);
    CHECK(pump(now, 8) == 0);
    CHECK(right.app.results == 3);
    {
        uint8_t older_reply[SAMPLE1_READ_BYTES];
        CHECK(sample1_read_rsp(older_reply, 1U, 2U, 1U) == sizeof older_reply);
        CHECK(right.app.result_n == sizeof older_reply);
        CHECK(memcmp(right.app.result, older_reply, sizeof older_reply) == 0);
    }
    CHECK(right.app.live_index == 3U);
    CHECK(right.app.live_value == 400U);
    return 0;
}

static int test_packet_endpoint(void)
{
    uint8_t telem[SAMPLE1_TELEM_BYTES];
    uint8_t replacement[SAMPLE1_TELEM_BYTES];
    uint8_t borrowed_snapshot[FRAME_CAP];
    uint8_t too_large[257];
    dmp_core_limits limits;
    dmp_frame_view view;
    dmp_parse_result parsed;
    dmp_time_ms now = 1000U;
    CHECK(boot_with_binding(&left, 1, now, DMP_ENDPOINT_FRAMING_PACKET, 256U,
                            FRAME_CAP, 16U, DMP_OK) == 0);
    CHECK(boot_with_binding(&right, 0, now, DMP_ENDPOINT_FRAMING_PACKET, 256U,
                            FRAME_CAP, 16U, DMP_OK) == 0);
    CHECK(left.endpoint.peers[0].sync_pending == 0U);
    CHECK(sample1_telem(telem, 1U, 2U, 300U) == sizeof telem);
    CHECK(dmp_endpoint_submit_data(&left.endpoint, 1U, false, span(telem, sizeof telem), (dmp_bytes){0}, now, &(dmp_reliability_handle){0}) == DMP_OK);
    CHECK(dmp_endpoint_poll(&left.endpoint, now) == DMP_OK);
    CHECK(left.wire.n == 1);
    CHECK(left.wire.q[0].len > 0U);
    limits.max_frame_bytes = 256U;
    limits.max_message_bytes = MESSAGE;
    limits.max_fragments = 16U;
    parsed = dmp_core_parse(span(left.wire.q[0].frame, left.wire.q[0].len), &limits, &view);
    if (parsed.status != DMP_OK) {
        size_t i;
        (void)fprintf(stderr, "packet frame len=%u status=%d bytes:",
                       (unsigned)left.wire.q[0].len, (int)parsed.status);
        for (i = 0U; i < left.wire.q[0].len && i < 12U; i++) {
            (void)fprintf(stderr, " %02x", left.wire.q[0].frame[i]);
        }
        (void)fprintf(stderr, "\n");
    }
    CHECK(parsed.status == DMP_OK);
    CHECK(dmp_endpoint_rx_packet(&right.endpoint,
                                 span(left.wire.q[0].frame, left.wire.q[0].len), now) == DMP_OK);
    CHECK(right.app.telem_n == sizeof telem);
    CHECK(memcmp(right.app.telem, telem, sizeof telem) == 0);
    CHECK(dmp_endpoint_rx(&right.endpoint,
                          span(left.wire.q[0].frame, left.wire.q[0].len), now) == DMP_UNSUPPORTED);
    left.wire.delay = 1;
    CHECK(sample1_telem(replacement, 4U, 5U, 600U) == sizeof replacement);
    CHECK(dmp_endpoint_submit_data(&left.endpoint, 1U, false, span(telem, sizeof telem), (dmp_bytes){0}, now, &(dmp_reliability_handle){0}) == DMP_OK);
    CHECK(dmp_endpoint_poll(&left.endpoint, now) == DMP_OK);
    CHECK(left.wire.pending == 1);
    CHECK(left.wire.borrowed_frame == left.fragment_frame);
    CHECK(left.wire.borrowed_len <= sizeof borrowed_snapshot);
    memcpy(borrowed_snapshot, left.wire.borrowed_frame, left.wire.borrowed_len);
    CHECK(dmp_endpoint_submit_data(&left.endpoint, 1U, false,
                                   span(replacement, sizeof replacement), (dmp_bytes){0}, now,
                                   &(dmp_reliability_handle){0}) == DMP_BUSY);
    CHECK(memcmp(borrowed_snapshot, left.wire.borrowed_frame, left.wire.borrowed_len) == 0);
    CHECK(left.wire.n == 2);
    wire_finish(&left.wire, DMP_TX_TRANSMITTED);
    CHECK(dmp_endpoint_submit_data(&left.endpoint, 1U, false,
                                   span(replacement, sizeof replacement), (dmp_bytes){0}, now,
                                   &(dmp_reliability_handle){0}) == DMP_OK);
    CHECK(dmp_endpoint_poll(&left.endpoint, now) == DMP_OK);
    CHECK(left.wire.n == 3);
    CHECK(left.wire.q[2].len > 0U);
    CHECK(dmp_endpoint_rx_packet(&right.endpoint,
                                 span(left.wire.q[2].frame, left.wire.q[2].len), now) == DMP_OK);
    CHECK(right.app.telem_n == sizeof replacement);
    CHECK(memcmp(right.app.telem, replacement, sizeof replacement) == 0);
    wire_finish(&left.wire, DMP_TX_TRANSMITTED);
    memset(too_large, 0, sizeof too_large);
    CHECK(dmp_endpoint_rx_packet(&right.endpoint, span(too_large, sizeof too_large), now) ==
          DMP_LIMIT_EXHAUSTED);
    {
        const dmp_peer_handle initial = {0U, 1U};
        const int deliveries = right.app.telems;
        dmp_peer_handle current;
        dmp_admitted_profile sender_profile = left.endpoint.profile;
        dmp_endpoint_storage sender = left.endpoint.mem;
        dmp_identity_context_config context = right.endpoint.mem.context;
        dmp_bytes old_packet = span(left.wire.q[2].frame, left.wire.q[2].len);

        context.peer.epoch++;
        CHECK(dmp_endpoint_replace_none_peer_context(&right.endpoint, initial, &context,
                                                      now, &current) == DMP_OK);
        CHECK(dmp_endpoint_rx_packet(&right.endpoint, old_packet, now) == DMP_STALE_HANDLE);
        CHECK(dmp_endpoint_rx_packet_from(&right.endpoint, initial, old_packet,
                                          now) == DMP_STALE_HANDLE);
        CHECK(dmp_endpoint_rx_packet_from(&right.endpoint, current, old_packet,
                                          now) == DMP_MALFORMED);
        CHECK(right.app.telems == deliveries);
        CHECK(dmp_endpoint_submit_data(&right.endpoint, 1U, false, span(telem, sizeof telem),
                                       (dmp_bytes){0}, now,
                                       &(dmp_reliability_handle){0}) == DMP_STALE_HANDLE);

        /* Model a producer restart after its outstanding transmission settled. */
        sender.profile = &sender_profile;
        sender.context.local = context.peer;
        left.wire.delay = 0;
        CHECK(dmp_endpoint_init(&left.endpoint, &sender, now) == DMP_OK);
        CHECK(sample1_telem(telem, 5U, 1U, 700U) == sizeof telem);
        CHECK(dmp_endpoint_submit_data(&left.endpoint, 1U, false, span(telem, sizeof telem),
                                       (dmp_bytes){0}, now, &(dmp_reliability_handle){0}) == DMP_OK);
        CHECK(dmp_endpoint_poll(&left.endpoint, now) == DMP_OK);
        CHECK(left.wire.n == 4 && left.wire.q[3].len > 0U);
        CHECK(dmp_endpoint_rx_packet_from(&right.endpoint, current,
                                          span(left.wire.q[3].frame, left.wire.q[3].len),
                                          now) == DMP_OK);
        CHECK(right.app.telems == deliveries + 1 && right.app.telem_n == sizeof telem);
        CHECK(same_origin(right.app.last_source, context.peer));
        CHECK(memcmp(right.app.telem, telem, sizeof telem) == 0);
    }
    CHECK(boot_with_binding(&left, 1, now, DMP_ENDPOINT_FRAMING_PACKET, 255U,
                            FRAME_CAP, 16U, DMP_INVALID_ARGUMENT) == 0);
    CHECK(boot_with_binding(&left, 1, now, DMP_ENDPOINT_FRAMING_PACKET, 256U,
                            255U, 16U, DMP_INVALID_ARGUMENT) == 0);
    CHECK(boot_with_binding(&left, 1, now, DMP_ENDPOINT_FRAMING_STREAM_R, 256U,
                            FRAME_CAP, 16U, DMP_INVALID_ARGUMENT) == 0);
    return 0;
}

static int test_single_frame_profile(void)
{
    uint8_t telem[SAMPLE1_TELEM_BYTES];
    dmp_time_ms now = 1000U;
    CHECK(boot_with_binding(&left, 1, now, DMP_ENDPOINT_FRAMING_PACKET, 256U,
                            FRAME_CAP, 1U, DMP_OK) == 0);
    CHECK(boot_with_binding(&right, 0, now, DMP_ENDPOINT_FRAMING_PACKET, 256U,
                            FRAME_CAP, 1U, DMP_OK) == 0);
    CHECK(dmp_endpoint_poll(&left.endpoint, now) == DMP_OK);
    CHECK(dmp_endpoint_poll(&right.endpoint, now) == DMP_OK);
    CHECK(sample1_telem(telem, 1U, 2U, 300U) == sizeof telem);
    CHECK(dmp_endpoint_submit_data(&left.endpoint, 1U, false, span(telem, sizeof telem), (dmp_bytes){0}, now, &(dmp_reliability_handle){0}) == DMP_OK);
    CHECK(dmp_endpoint_poll(&left.endpoint, now) == DMP_OK);
    CHECK(left.wire.n == 1);
    CHECK(dmp_endpoint_rx_packet(&right.endpoint,
                                 span(left.wire.q[0].frame, left.wire.q[0].len), now) == DMP_OK);
    CHECK(right.app.telem_n == sizeof telem);
    CHECK(memcmp(right.app.telem, telem, sizeof telem) == 0);
    CHECK(dmp_endpoint_poll(&right.endpoint, now) == DMP_OK);
    return 0;
}

static void pattern(uint8_t *data, size_t n, uint8_t tag)
{
    size_t i;
    for (i = 0U; i < n; i++) {
        data[i] = (uint8_t)(tag + (uint8_t)(i & 0x0fU));
    }
}

static int test_fragment(void)
{
    uint8_t body[BODY];
    dmp_time_ms now = 1000U;
    CHECK(boot(&left, 1, now) == 0);
    CHECK(boot(&right, 0, now) == 0);
    CHECK(sync_stream_r_pair(now) == 0);
    pattern(body, sizeof body, 0x40U);
    left.wire.duplicate_next = 1;
    CHECK(dmp_endpoint_submit_data(&left.endpoint, 2U, false, span(body, sizeof body), (dmp_bytes){0}, now, &(dmp_reliability_handle){0}) ==
          DMP_OK);
    CHECK(pump(now, 8) == 0);
    CHECK(left.wire.submits == 5);
    CHECK(right.app.duplicates >= 1);
    CHECK(right.app.assembled == 1);
    CHECK(right.app.body_n == sizeof body);
    CHECK(memcmp(right.app.body, body, sizeof body) == 0);
    return 0;
}

static int test_data_modes(void)
{
    const dmp_time_ms now = 1000U;
    uint8_t body[BODY];
    dmp_reliability_handle transfer;
    CHECK(boot(&left, 1, now) == 0);
    CHECK(boot(&right, 0, now) == 0);
    CHECK(sync_stream_r_pair(now) == 0);
    CHECK(dmp_endpoint_submit_data(&right.endpoint, 1U, false, span(TELEM_CANON, sizeof TELEM_CANON),
                                   (dmp_bytes){0}, now, &transfer) == DMP_AUTHENTICATION_FAILURE);
    pattern(body, sizeof body, 0x33U);
    for (int index = 0; index < 4; index++) {
        bool acknowledged = (index & 1) != 0;
        size_t size = index < 2 ? 12U : sizeof body;
        CHECK(dmp_endpoint_submit_data(&left.endpoint, 2U, acknowledged, span(body, size),
                                       (dmp_bytes){0}, now + (dmp_time_ms)index, &transfer) == DMP_OK);
        CHECK(pump(now + (dmp_time_ms)index, 16) == 0);
        CHECK(right.app.assembled == index + 1 && right.app.body_n == size);
        CHECK(memcmp(right.app.body, body, size) == 0);
        CHECK(left.app.data_releases == index + 1);
        CHECK(left.app.data_receipts == (index + 1) / 2);
        CHECK(left.app.data_outcome == DMP_DATA_LOCAL_COMPLETE);
    }
    return 0;
}

static int test_data_local_lifetime(void)
{
    const dmp_time_ms now = 1000U;
    uint8_t body[BODY] = {0};
    dmp_reliability_handle transfer;
    CHECK(boot(&left, 1, now) == 0);
    CHECK(boot(&right, 0, now) == 0);
    CHECK(sync_stream_r_pair(now) == 0);

    left.wire.always_busy = 1;
    CHECK(dmp_endpoint_submit_data(&left.endpoint, 2U, false, span(body, 1U),
                                   (dmp_bytes){0}, now, &transfer) == DMP_OK);
    CHECK(pump(now, 8) == 0 && left.wire.submits == 1 && left.app.data_releases == 0);
    CHECK(pump(now + 1U, 8) == 0 && left.wire.submits == 2 && left.app.data_releases == 1);
    CHECK(left.app.data_outcome == DMP_DATA_LOCAL_UNSENT && right.app.assembled == 0);

    left.wire.always_busy = 0;
    CHECK(dmp_endpoint_submit_data(&left.endpoint, 2U, false, span(body, sizeof body),
                                   (dmp_bytes){0}, now + 10U, &transfer) == DMP_OK);
    CHECK(pump(now + 10U, 1) == 0 && left.wire.submits == 3);
    left.wire.fail_unsent = 2;
    CHECK(pump(now + 11U, 4) == 0 && left.wire.submits == 4);
    CHECK(pump(now + 12U, 4) == 0 && left.wire.submits == 5);
    CHECK(left.app.data_releases == 2 && left.app.data_outcome == DMP_DATA_LOCAL_UNCERTAIN);
    CHECK(right.app.assembled == 0);

    left.wire.delay = 1;
    CHECK(dmp_endpoint_submit_data(&left.endpoint, 2U, false, span(body, 1U),
                                   (dmp_bytes){0}, now + 20U, &transfer) == DMP_OK);
    CHECK(pump(now + 20U, 1) == 0 && left.wire.pending);
    CHECK(pump(now + 1108U, 3) == 0 && left.wire.cancels == 1);
    CHECK(left.app.data_releases == 2 && !dmp_endpoint_best_effort_available(&left.endpoint, transfer.peer));
    wire_finish(&left.wire, DMP_TX_TRANSMITTED);
    CHECK(left.app.data_releases == 3 && left.app.data_outcome == DMP_DATA_LOCAL_COMPLETE);
    CHECK(dmp_endpoint_best_effort_available(&left.endpoint, transfer.peer));
    CHECK(pump(now + 1109U, 1) == 0 && left.app.data_credits > 0);

    /* A queued reliable REQ can block DATA without ever entering the adapter. */
    {
        const dmp_time_ms queued_at = now + 1110U;
        const dmp_time_ms expires_at = queued_at + left.endpoint.profile.queue_ms;
        const int credits_seen = left.app.data_credits;
        const int submissions = left.wire.submits;
        const int deliveries = right.app.assembled;

        left.wire.delay = 0;
        CHECK(dmp_endpoint_submit_req(&left.endpoint, 2U, span(body, 1U), queued_at,
                                      &transfer) == DMP_OK);
        CHECK(dmp_endpoint_submit_data(&left.endpoint, 2U, true, span(body, 1U),
                                       (dmp_bytes){0}, queued_at, &transfer) == DMP_BUSY);
        CHECK(pump(expires_at, 1) == 0 && left.wire.submits == submissions);
        CHECK(left.app.data_credits == credits_seen + 1);
        CHECK(dmp_endpoint_submit_data(&left.endpoint, 2U, true, span(body, 1U),
                                       (dmp_bytes){0}, expires_at, &transfer) == DMP_OK);
        CHECK(pump(expires_at, 8) == 0 && right.app.assembled == deliveries + 1);
    }
    return 0;
}

static int test_data_settlement(void)
{
    const uint8_t data[] = {42U};
    uint8_t snapshot[FRAME_CAP];
    dmp_reliability_handle transfer;
    dmp_peer_handle replacement;
    dmp_identity_context_config new_context;
    dmp_identity_handle old_context;
    dmp_tx_complete_fn stale_complete;
    dmp_tx_token stale_token;
    void *stale_owner;
    dmp_time_ms now = 1000U;
    dmp_time_ms bound;

    CHECK(boot_with_binding(&left, 1, now, DMP_ENDPOINT_FRAMING_PACKET, 256U,
                            FRAME_CAP, 16U, DMP_OK) == 0);
    left.wire.delay = 1;
    left.wire.cancel_status = DMP_BUSY;
    CHECK(dmp_endpoint_submit_data(&left.endpoint, 2U, false, span(data, sizeof data),
                                  (dmp_bytes){0}, now, &transfer) == DMP_OK);
    CHECK(dmp_endpoint_poll(&left.endpoint, now) == DMP_OK && left.wire.pending);
    memcpy(snapshot, left.wire.borrowed_frame, left.wire.borrowed_len);
    bound = now + left.endpoint.profile.data_local_lifetime_ms +
                  left.endpoint.profile.data_settle_ms;
    /* The first deadline poll is late. It must use the original submission
     * deadline even though the adapter received cancellation at this poll. */
    CHECK(dmp_endpoint_poll(&left.endpoint, bound) == DMP_OK);
    CHECK(left.wire.cancels == 1 && left.app.data_settlement_overdue == 0);
    CHECK(dmp_endpoint_poll(&left.endpoint, bound + 1U) == DMP_OK);
    CHECK(dmp_endpoint_poll(&left.endpoint, bound + 2U) == DMP_OK);
    CHECK(left.app.data_settlement_overdue == 1 && left.app.data_releases == 0);
    CHECK(left.app.overdue_transfer.generation == transfer.generation &&
          left.app.overdue_transfer.peer.generation == transfer.peer.generation);
    CHECK(left.app.data_credits == 0 && left.wire.cancels == 1);
    CHECK(memcmp(snapshot, left.wire.borrowed_frame, left.wire.borrowed_len) == 0);
    CHECK(!dmp_endpoint_best_effort_available(&left.endpoint, transfer.peer));
    left.wire.now = bound + 2U;
    wire_finish(&left.wire, DMP_TX_TRANSMITTED);
    CHECK(left.app.data_settlement_overdue == 1 && left.app.data_releases == 1);
    CHECK(left.app.data_outcome == DMP_DATA_LOCAL_COMPLETE && left.app.data_credits == 0);
    CHECK(dmp_endpoint_poll(&left.endpoint, bound + 2U) == DMP_OK);
    CHECK(left.app.data_credits == 1);

    /* Replacing a peer requests early cancellation. A late completion can
     * arrive before any overdue poll and must still surface the old identity. */
    now = bound + 3U;
    CHECK(dmp_endpoint_submit_data(&left.endpoint, 2U, false, span(data, sizeof data),
                                  (dmp_bytes){0}, now, &transfer) == DMP_OK);
    CHECK(dmp_endpoint_poll(&left.endpoint, now) == DMP_OK && left.wire.pending);
    old_context = left.endpoint.peers[transfer.peer.slot].context;
    new_context = left.endpoint.mem.context;
    new_context.peer.epoch++;
    CHECK(dmp_endpoint_replace_none_peer_context(&left.endpoint, transfer.peer,
                                                 &new_context, now + 1U, &replacement) == DMP_BUSY);
    bound = now + 1U + left.endpoint.profile.data_settle_ms;
    CHECK(dmp_endpoint_poll(&left.endpoint, bound) == DMP_OK);
    CHECK(left.app.data_settlement_overdue == 1 && left.app.data_credits == 1);
    CHECK(dmp_endpoint_replace_none_peer_context(&left.endpoint, transfer.peer,
                                                 &new_context, bound, &replacement) == DMP_BUSY);
    CHECK(left.wire.cancels == 2);
    stale_complete = left.wire.complete;
    stale_owner = left.wire.owner;
    stale_token = left.wire.token;
    left.wire.now = bound + 1U;
    wire_finish(&left.wire, DMP_TX_CANCELLED_UNSENT);
    CHECK(left.app.data_settlement_overdue == 2 && left.app.data_releases == 2);
    CHECK(left.app.data_outcome == DMP_DATA_LOCAL_UNSENT);
    CHECK(left.app.overdue_association.slot == old_context.slot &&
          left.app.overdue_association.generation == old_context.generation);
    CHECK(left.app.overdue_transfer.generation == transfer.generation &&
          left.app.overdue_transfer.peer.generation == transfer.peer.generation);
    CHECK(left.app.data_credits == 1);
    /* Completion releases the frame. The next serialized poll retires the
     * revoked generation and advertises its returned credit. */
    CHECK(dmp_endpoint_replace_none_peer_context(&left.endpoint, transfer.peer,
                                      &new_context, bound + 1U, &replacement) == DMP_BUSY);
    CHECK(dmp_endpoint_poll(&left.endpoint, bound + 1U) == DMP_OK);
    CHECK(left.app.data_credits == 2);
    CHECK(dmp_endpoint_replace_none_peer_context(&left.endpoint, transfer.peer,
                                      &new_context, bound + 1U, &replacement) == DMP_OK);
    CHECK(replacement.slot == transfer.peer.slot &&
          replacement.generation != transfer.peer.generation);
    CHECK(dmp_endpoint_submit_data_to(&left.endpoint, replacement, 2U, false,
                                     span(data, sizeof data), (dmp_bytes){0}, bound + 1U,
                                     &transfer) == DMP_OK);
    CHECK(dmp_endpoint_poll(&left.endpoint, bound + 1U) == DMP_OK && left.wire.pending);
    CHECK(stale_token.slot == left.wire.token.slot &&
          stale_token.generation != left.wire.token.generation);
    stale_complete(stale_owner, stale_token, DMP_TX_TRANSMITTED, bound + 1U);
    CHECK(left.app.data_settlement_overdue == 2 && left.app.data_releases == 2);
    CHECK(!dmp_endpoint_best_effort_available(&left.endpoint, replacement));

    /* Later revoke must leave diagnosis to poll or the matching completion,
     * even if the original submission bound has already elapsed. */
    now = bound + 2U + left.endpoint.profile.data_local_lifetime_ms +
                     left.endpoint.profile.data_settle_ms;
    CHECK(dmp_endpoint_revoke_peer(&left.endpoint, replacement, now) == DMP_OK);
    CHECK(left.app.data_settlement_overdue == 2 && left.app.data_releases == 2);
    CHECK(dmp_endpoint_poll(&left.endpoint, now) == DMP_OK);
    CHECK(left.app.data_settlement_overdue == 3 && left.app.data_releases == 2);
    CHECK(left.app.overdue_transfer.peer.generation == replacement.generation);
    left.wire.now = now;
    wire_finish(&left.wire, DMP_TX_TRANSMITTED);
    CHECK(left.app.data_settlement_overdue == 3 && left.app.data_releases == 3);

    /* A cancel port may return a real terminal outcome inline in the first
     * late poll. The callback diagnoses, releases, and lets that poll award
     * credit. The same token cannot produce a second notice. */
    CHECK(boot_with_binding(&left, 1, now, DMP_ENDPOINT_FRAMING_PACKET, 256U,
                            FRAME_CAP, 16U, DMP_OK) == 0);
    left.wire.delay = 1;
    left.wire.cancel_inline = true;
    CHECK(dmp_endpoint_submit_data(&left.endpoint, 2U, false, span(data, sizeof data),
                                  (dmp_bytes){0}, now, &transfer) == DMP_OK);
    CHECK(dmp_endpoint_poll(&left.endpoint, now) == DMP_OK && left.wire.pending);
    left.wire.now = now + left.endpoint.profile.data_local_lifetime_ms +
                          left.endpoint.profile.data_settle_ms + 1U;
    CHECK(dmp_endpoint_poll(&left.endpoint, left.wire.now) == DMP_OK && !left.wire.pending);
    CHECK(left.app.data_settlement_overdue == 1 && left.app.data_releases == 1);
    CHECK(left.app.data_outcome == DMP_DATA_LOCAL_UNSENT && left.app.data_credits == 1);
    CHECK(dmp_endpoint_poll(&left.endpoint, left.wire.now + 1U) == DMP_OK);
    CHECK(left.app.data_settlement_overdue == 1 && left.app.data_credits == 1);
    return 0;
}

static int test_retry(void)
{
    uint8_t req[1];
    dmp_reliability_handle handle;
    dmp_time_ms now = 1000U;
    CHECK(boot(&left, 1, now) == 0);
    CHECK(boot(&right, 0, now) == 0);
    CHECK(sync_stream_r_pair(now) == 0);
    left.app.have_sample = 1;
    left.app.epoch = 1U;
    left.app.index = 2U;
    left.app.value = 300U;
    right.wire.drop_remaining = 1;
    CHECK(sample1_read_req(req) == 1U);
    CHECK(dmp_endpoint_submit_req(&right.endpoint, 1U, span(req, 1U), now, &handle) == DMP_OK);
    CHECK(pump(now, 3) == 0);
    CHECK(right.wire.submits == 1);
    CHECK(left.app.accepts == 0);
    CHECK(right.app.results == 0);
    CHECK(pump(now + 1280U, 8) == 0);
    CHECK(right.wire.submits >= 2);
    CHECK(left.app.accepts == 1);
    CHECK(right.app.results == 1);
    CHECK(right.app.result_n == sizeof READ_RSP);
    CHECK(memcmp(right.app.result, READ_RSP, sizeof READ_RSP) == 0);
    return 0;
}

static int test_result_loss(void)
{
    uint8_t req[1];
    dmp_reliability_handle handle;
    dmp_time_ms now = 1000U;
    CHECK(boot(&left, 1, now) == 0);
    CHECK(boot(&right, 0, now) == 0);
    left.app.have_sample = 1;
    left.app.epoch = 1U;
    left.app.index = 2U;
    left.app.value = 300U;
    CHECK(sample1_read_req(req) == 1U);
    CHECK(dmp_endpoint_submit_req(&right.endpoint, 1U, span(req, 1U), now, &handle) == DMP_OK);
    /* The producer accepts the READ, but its first RSP is lost. */
    left.wire.drop_remaining = 1;
    CHECK(pump(now, 3) == 0);
    CHECK(left.app.accepts == 1);
    CHECK(left.wire.drop_remaining == 0);
    CHECK(right.app.results == 0);
    CHECK(pump(now + 1280U, 8) == 0);
    CHECK(left.app.accepts == 1);
    CHECK(right.app.results == 1);
    CHECK(right.app.result_n == sizeof READ_RSP);
    CHECK(memcmp(right.app.result, READ_RSP, sizeof READ_RSP) == 0);
    return 0;
}

static int test_receipt_loss(void)
{
    uint8_t req[1];
    dmp_reliability_handle handle;
    dmp_time_ms now = 1000U;
    int right_submits;
    CHECK(boot(&left, 1, now) == 0);
    CHECK(boot(&right, 0, now) == 0);
    left.app.have_sample = 1;
    left.app.epoch = 1U;
    left.app.index = 2U;
    left.app.value = 300U;
    CHECK(sample1_read_req(req) == 1U);
    right.app.drop_result_receipt = 1;
    CHECK(dmp_endpoint_submit_req(&right.endpoint, 1U, span(req, 1U), now, &handle) == DMP_OK);
    CHECK(pump(now, 8) == 0);
    CHECK(left.app.accepts == 1);
    CHECK(right.app.results == 1);
    CHECK(right.wire.drop_remaining == 0);
    right_submits = right.wire.submits;

    /* The first receipt was dropped from the result callback. The producer
     * retries its cached RSP; the duplicate is re-acknowledged without another
     * application result callback. */
    CHECK(pump(now + 1280U, 8) == 0);
    CHECK(right.wire.submits == right_submits + 1);
    CHECK(left.app.accepts == 1);
    CHECK(right.app.results == 1);
    CHECK(pump(now + 1390U, 4) == 0);
    CHECK(right.wire.submits == right_submits + 1);
    CHECK(left.app.accepts == 1);
    CHECK(right.app.results == 1);
    return 0;
}

static int check_request_outcome(dmp_reliability_handle request, dmp_endpoint_event event,
                                 uint32_t status, size_t payload_size,
                                 dmp_message_origin origin, dmp_identity_handle association)
{
    const dmp_endpoint_notice *notice = &right.app.last_outcome;
    CHECK(right.app.request_outcomes == 1 && notice->event == event);
    CHECK(same_request(notice->request, request));
    CHECK(notice->request.peer.slot == request.peer.slot &&
          notice->request.peer.generation == request.peer.generation);
    CHECK(notice->peer.slot == request.peer.slot && notice->peer.generation == request.peer.generation);
    CHECK(notice->association.slot == association.slot &&
          notice->association.generation == association.generation);
    CHECK(notice->service_id == 1U && notice->wire_status == status);
    CHECK(notice->payload.size == payload_size && same_origin(notice->source.origin, origin));
    return 0;
}

static int test_request_outcomes(void)
{
    static const uint8_t request_byte = SAMPLE1_READ;
    static const uint8_t reply[] = {0x12U, 0x34U};
    const dmp_bytes request_payload = span(&request_byte, 1U);
    const dmp_time_ms now = 1000U;
    dmp_reliability_handle request;
    dmp_identity_handle association;

    for (unsigned err = 0U; err < 2U; err++) {
        const dmp_endpoint_event event = err != 0U ? DMP_ENDPOINT_APPLICATION_ERROR
                                                   : DMP_ENDPOINT_RESULT;
        CHECK(boot(&left, 1, now) == 0 && boot(&right, 0, now) == 0);
        CHECK(sync_stream_r_pair(now) == 0);
        CHECK(dmp_endpoint_peer_association(&right.endpoint, (dmp_peer_handle){0U, 1U},
                                            &association) == DMP_OK);
        right.wire.delay = 1;
        CHECK(dmp_endpoint_submit_req(&right.endpoint, 1U, request_payload, now, &request) == DMP_OK);
        CHECK(dmp_endpoint_poll(&right.endpoint, now) == DMP_OK);
        CHECK(right.wire.pending && right.wire.n == 1);
        CHECK(deliver(&right, &left, now, -1) == 0 && left.app.accepts == 1);

        /* The immediate terminal reply substitutes for the request receipt.
         * Its duplicate arrives before the original TX hands back its bytes. */
        CHECK(dmp_endpoint_complete(&left.endpoint, left.app.pending, err != 0U, 64U,
                                    span(reply, sizeof reply), now) == DMP_OK);
        left.wire.duplicate_next = 1;
        CHECK(dmp_endpoint_poll(&left.endpoint, now) == DMP_OK && left.wire.n == 2);
        CHECK(deliver(&left, &right, now, -1) == 0);
        CHECK(right.wire.pending && right.wire.cancels == 1);
        CHECK(check_request_outcome(request, event, 64U, sizeof reply,
                                    right.endpoint.mem.context.peer, association) == 0);
        CHECK(right.app.result_n == sizeof reply && memcmp(right.app.result, reply, sizeof reply) == 0);
        right.wire.delay = 0;
        wire_finish(&right.wire, DMP_TX_TRANSMITTED);
        CHECK(dmp_endpoint_poll(&right.endpoint, now + 1U) == DMP_OK);
        CHECK(dmp_endpoint_poll(&right.endpoint, now + right.endpoint.profile.result_deadline_ms) == DMP_OK);
        CHECK(right.app.request_outcomes == 1);
    }

    /* Expiry while the adapter owns the request must still be UNKNOWN after
     * a timely receipt and a late result both reach the caller. */
    CHECK(boot(&left, 1, now) == 0 && boot(&right, 0, now) == 0);
    CHECK(sync_stream_r_pair(now) == 0);
    CHECK(dmp_endpoint_peer_association(&right.endpoint, (dmp_peer_handle){0U, 1U},
                                        &association) == DMP_OK);
    right.wire.delay = 1;
    CHECK(dmp_endpoint_submit_req(&right.endpoint, 1U, request_payload, now, &request) == DMP_OK);
    CHECK(dmp_endpoint_poll(&right.endpoint, now) == DMP_OK);
    CHECK(deliver(&right, &left, now, -1) == 0 && left.app.accepts == 1);
    left.wire.now = now + left.endpoint.profile.receipt_delay_ms;
    CHECK(dmp_endpoint_poll(&left.endpoint, left.wire.now) == DMP_OK && left.wire.n == 1);
    CHECK(deliver(&left, &right, left.wire.now, -1) == 0);
    CHECK(right.app.request_outcomes == 0 && right.wire.pending);
    CHECK(dmp_endpoint_complete(&left.endpoint, left.app.pending, false, 0U,
                                span(reply, sizeof reply), left.wire.now) == DMP_OK);
    CHECK(dmp_endpoint_poll(&left.endpoint, left.wire.now) == DMP_OK && left.wire.n == 1);
    right.wire.now = now + right.endpoint.profile.result_deadline_ms;
    CHECK(dmp_endpoint_poll(&right.endpoint, right.wire.now) == DMP_OK);
    CHECK(right.wire.pending && right.wire.cancels == 1);
    CHECK(deliver(&left, &right, right.wire.now, -1) == 0 && right.app.request_outcomes == 0);
    right.wire.delay = 0;
    wire_finish(&right.wire, DMP_TX_TRANSMITTED);
    CHECK(dmp_endpoint_poll(&right.endpoint, right.wire.now) == DMP_OK);
    CHECK(check_request_outcome(request, DMP_ENDPOINT_UNKNOWN, 0U, 0U,
                                right.endpoint.mem.context.local, association) == 0);
    CHECK(right.wire.n == 1); /* The late result received its own ACK. */

    /* Revoking a queued request settles it locally. A synchronous refusal
     * did not assign a handle and cannot add an outcome during revocation. */
    CHECK(boot(&left, 1, now) == 0 && boot(&right, 0, now) == 0);
    CHECK(sync_stream_r_pair(now) == 0);
    CHECK(dmp_endpoint_peer_association(&right.endpoint, (dmp_peer_handle){0U, 1U},
                                        &association) == DMP_OK);
    {
        dmp_reliability_handle refused = {0};
        CHECK(dmp_endpoint_submit_req(&right.endpoint, 0U, request_payload, now, &refused) == DMP_UNSUPPORTED);
        CHECK(refused.generation == 0U && right.app.request_outcomes == 0);
    }
    CHECK(dmp_endpoint_submit_req(&right.endpoint, 1U, request_payload, now, &request) == DMP_OK);
    CHECK(dmp_endpoint_revoke(&right.endpoint, now) == DMP_OK);
    CHECK(check_request_outcome(request, DMP_ENDPOINT_LOCAL_UNSENT, 0U, 0U,
                                right.endpoint.mem.context.local, association) == 0);
    CHECK(right.wire.submits == 0);

    /* Expiry has stopped the request. After the delayed outer completion
     * clears the wire, revocation can retire the peer before reliability
     * consumes that recorded completion. Notify the original handle once. */
    for (unsigned sent = 0U; sent < 2U; sent++) {
        const dmp_tx_outcome outcome = sent != 0U ? DMP_TX_POSSIBLY_TRANSMITTED
                                                   : DMP_TX_CANCELLED_UNSENT;
        const dmp_endpoint_event event = sent != 0U ? DMP_ENDPOINT_UNKNOWN
                                                       : DMP_ENDPOINT_LOCAL_UNSENT;
        CHECK(boot(&left, 1, now) == 0 && boot(&right, 0, now) == 0);
        CHECK(sync_stream_r_pair(now) == 0);
        CHECK(dmp_endpoint_peer_association(&right.endpoint, (dmp_peer_handle){0U, 1U},
                                            &association) == DMP_OK);
        right.wire.delay = 1;
        CHECK(dmp_endpoint_submit_req(&right.endpoint, 1U, request_payload, now, &request) == DMP_OK);
        CHECK(dmp_endpoint_poll(&right.endpoint, now) == DMP_OK && right.wire.pending);
        right.wire.now = now + right.endpoint.profile.result_deadline_ms;
        CHECK(dmp_endpoint_poll(&right.endpoint, right.wire.now) == DMP_OK);
        CHECK(right.wire.cancels == 1 && right.app.request_outcomes == 0);
        wire_finish(&right.wire, outcome);
        CHECK(dmp_endpoint_revoke_peer(&right.endpoint, request.peer, right.wire.now) == DMP_OK);
        CHECK(dmp_endpoint_peer_fence_status(&right.endpoint, request.peer) == DMP_STALE_HANDLE);
        CHECK(right.app.request_outcomes == 0);
        CHECK(dmp_endpoint_poll(&right.endpoint, right.wire.now) == DMP_OK);
        CHECK(check_request_outcome(request, event, 0U, 0U,
                                    right.endpoint.mem.context.local, association) == 0);
        CHECK(dmp_endpoint_poll(&right.endpoint, right.wire.now + 1U) == DMP_OK);
        CHECK(right.app.request_outcomes == 1);
    }
    return 0;
}

static int test_duplicate(void)
{
    uint8_t req[1];
    dmp_reliability_handle handle;
    dmp_time_ms now = 1000U;
    CHECK(boot(&left, 1, now) == 0);
    CHECK(boot(&right, 0, now) == 0);
    left.app.have_sample = 1;
    left.app.epoch = 1U;
    left.app.index = 2U;
    left.app.value = 300U;
    right.wire.duplicate_next = 1;
    CHECK(sample1_read_req(req) == 1U);
    CHECK(dmp_endpoint_submit_req(&right.endpoint, 1U, span(req, 1U), now, &handle) == DMP_OK);
    CHECK(pump(now, 8) == 0);
    CHECK(left.app.accepts == 1);
    CHECK(right.app.results == 1);
    CHECK(memcmp(right.app.result, READ_RSP, sizeof READ_RSP) == 0);
    return 0;
}

static int test_quota(void)
{
    uint8_t first[BODY];
    uint8_t second[BODY];
    held saved;
    dmp_time_ms now = 1000U;
    uint32_t sentinel;
    int rc;
    int i;
    CHECK(boot(&left, 1, now) == 0);
    CHECK(boot(&right, 0, now) == 0);
    CHECK(sync_stream_r_pair(now) == 0);
    pattern(first, sizeof first, 0x40U);
    left.wire.delay = 1;
    CHECK(dmp_endpoint_submit_data(&left.endpoint, 2U, false, span(first, sizeof first), (dmp_bytes){0}, now, &(dmp_reliability_handle){0}) ==
          DMP_OK);
    CHECK(dmp_endpoint_poll(&left.endpoint, now) == DMP_OK);
    CHECK(dmp_endpoint_submit_data(&left.endpoint, 2U, false, span(first, sizeof first), (dmp_bytes){0}, now, &(dmp_reliability_handle){0}) ==
          DMP_BUSY);
    CHECK(dmp_endpoint_submit_data(&left.endpoint, 1U, false, span(TELEM_CANON, sizeof TELEM_CANON),
                                   (dmp_bytes){0}, now, &(dmp_reliability_handle){0}) == DMP_BUSY);
    CHECK(right.app.assembled == 0);
    CHECK(right.app.accepts == 0);
    CHECK(right.app.results == 0);
    left.wire.delay = 0;
    left.wire.now = now;
    wire_finish(&left.wire, DMP_TX_TRANSMITTED);
    left.wire.n = 0;
    left.wire.drop_remaining = 8;
    for (i = 0; i < 4; i++) {
        CHECK(dmp_endpoint_poll(&left.endpoint, now) == DMP_OK);
    }
    CHECK(left.app.data_releases == 1 && left.app.data_outcome == DMP_DATA_LOCAL_COMPLETE);
    CHECK(dmp_endpoint_submit_data(&left.endpoint, 1U, false, span(TELEM_CANON, sizeof TELEM_CANON),
                                   (dmp_bytes){0}, now, &(dmp_reliability_handle){0}) == DMP_OK);

    CHECK(boot(&left, 1, now) == 0);
    CHECK(boot(&right, 0, now) == 0);
    CHECK(sync_stream_r_pair(now) == 0);
    pattern(first, sizeof first, 0x40U);
    pattern(second, sizeof second, 0x80U);
    left.app.value = 300U;
    sentinel = left.app.value;
    CHECK(dmp_endpoint_submit_data(&left.endpoint, 2U, false, span(first, sizeof first), (dmp_bytes){0}, now, &(dmp_reliability_handle){0}) ==
          DMP_OK);
    CHECK(dmp_endpoint_poll(&left.endpoint, now) == DMP_OK);
    for (i = 1; i < 5; i++) {
        CHECK(dmp_endpoint_poll(&left.endpoint, now) == DMP_OK);
    }
    CHECK(left.wire.submits == 5);
    CHECK(left.wire.n == 5);
    saved = left.wire.q[4];
    left.wire.n = 4;
    CHECK(deliver(&left, &right, now, -1) == 0);
    CHECK(right.app.assembled == 0);
    CHECK(dmp_endpoint_submit_data(&left.endpoint, 2U, false, span(second, sizeof second), (dmp_bytes){0}, now, &(dmp_reliability_handle){0}) ==
          DMP_OK);
    CHECK(dmp_endpoint_poll(&left.endpoint, now) == DMP_OK);
    rc = deliver(&left, &right, now, 1);
    CHECK(rc == 2);
    CHECK(right.app.assembled == 0);
    CHECK(left.app.value == sentinel);
    {
        dmp_status status =
            dmp_endpoint_rx(&right.endpoint, span(saved.frame, saved.len), now);
        CHECK(status == DMP_OK);
    }
    CHECK(right.app.assembled == 1);
    CHECK(right.app.body_n == sizeof first);
    CHECK(memcmp(right.app.body, first, sizeof first) == 0);
    CHECK(left.app.value == sentinel);
    return 0;
}

static int test_sample_snapshot(void)
{
    uint8_t req[1];
    uint8_t expect[SAMPLE1_READ_BYTES];
    dmp_reliability_handle handle;
    dmp_time_ms now = 1000U;
    CHECK(boot(&left, 1, now) == 0);
    CHECK(boot(&right, 0, now) == 0);
    left.app.have_sample = 1;
    left.app.epoch = 1U;
    left.app.index = 2U;
    left.app.value = 300U;
    left.app.hold_complete = 1;
    CHECK(sample1_read_req(req) == 1U);
    CHECK(dmp_endpoint_submit_req(&right.endpoint, 1U, span(req, 1U), now, &handle) == DMP_OK);
    right.app.have_designated = 1;
    right.app.designated = handle;
    CHECK(pump(now, 8) == 0);
    CHECK(left.app.accepts == 1);
    CHECK(left.app.have_snapshot == 1);
    CHECK(left.app.snap_value == 300U);
    CHECK(right.app.results == 0);
    left.app.value = 400U;
    left.app.hold_complete = 0;
    CHECK(pump(now, 8) == 0);
    CHECK(sample1_read_rsp(expect, 1U, 2U, 300U) == sizeof expect);
    CHECK(right.app.results == 1);
    CHECK(right.app.result_n == sizeof expect);
    CHECK(memcmp(right.app.result, expect, sizeof expect) == 0);
    CHECK(right.app.synchronized == 1);
    CHECK(right.app.live_value == 300U);
    return 0;
}

static int test_fragment_replay(void)
{
    uint8_t body[BODY];
    held saved[8];
    uint8_t seen[BODY];
    int n;
    int i;
    dmp_time_ms now = 1000U;
    CHECK(boot(&left, 1, now) == 0);
    CHECK(boot(&right, 0, now) == 0);
    CHECK(sync_stream_r_pair(now) == 0);
    pattern(body, sizeof body, 0x40U);
    CHECK(dmp_endpoint_submit_data(&left.endpoint, 2U, false, span(body, sizeof body), (dmp_bytes){0}, now, &(dmp_reliability_handle){0}) ==
          DMP_OK);
    CHECK(dmp_endpoint_poll(&left.endpoint, now) == DMP_OK);
    for (i = 1; i < 5; i++) {
        CHECK(dmp_endpoint_poll(&left.endpoint, now) == DMP_OK);
    }
    CHECK(left.wire.n == 5);
    n = left.wire.n;
    for (i = 0; i < n; i++) {
        saved[i] = left.wire.q[i];
    }
    CHECK(deliver(&left, &right, now, -1) == 0);
    CHECK(right.app.assembled == 1);
    CHECK(right.app.body_n == sizeof body);
    CHECK(memcmp(right.app.body, body, sizeof body) == 0);
    memcpy(seen, right.app.body, sizeof seen);
    right.app.body[0] = (uint8_t)(right.app.body[0] ^ 0xffU);
    for (i = 0; i < n; i++) {
        left.wire.q[i] = saved[i];
    }
    left.wire.n = n;
    CHECK(deliver(&left, &right, now, -1) == 0);
    CHECK(right.app.assembled == 1);
    CHECK(right.app.body[0] == (uint8_t)(seen[0] ^ 0xffU));
    CHECK(memcmp(right.app.body + 1, seen + 1, sizeof seen - 1U) == 0);
    return 0;
}

/* Extension 64, C=0, U=0, empty value. Appended after SERVICE_ID. */
static const uint8_t UNKNOWN_SAFE[] = {0x80, 0x02, 0x00};

static int core_of(const held *in, uint8_t *core, size_t cap, size_t *n, dmp_time_ms now)
{
    dmp_stream_decoder decoder;
    uint8_t storage[STREAM_CAP];
    uint8_t framed[FRAME_CAP];
    dmp_stream_config config;
    dmp_buffer buffer;
    dmp_stream_result fed;
    CHECK(in->len + 1U <= sizeof framed);
    framed[0] = 0U;
    memcpy(framed + 1U, in->frame, in->len);
    memset(&decoder, 0, sizeof decoder);
    memset(&config, 0, sizeof config);
    config.mode = DMP_STREAM_R;
    config.max_core_bytes = MTU;
    config.partial_timeout_ms = 5652U;
    buffer.data = storage;
    buffer.capacity = sizeof storage;
    CHECK(dmp_stream_init(&decoder, config, buffer, now) == DMP_OK);
    fed = dmp_stream_feed(&decoder, span(framed, in->len + 1U), now);
    CHECK(fed.status == DMP_OK);
    CHECK(fed.event == DMP_STREAM_FRAME);
    CHECK(fed.frame.size <= cap);
    memcpy(core, fed.frame.data, fed.frame.size);
    *n = fed.frame.size;
    return 0;
}

static int encode_test_stream_frame(dmp_frame_spec spec, held *out, int corrupt_core_crc)
{
    uint8_t encoded[MTU];
    uint8_t stream[FRAME_CAP];
    uint8_t core_crc[4] = {0U, 0U, 0U, 0U};
    uint32_t crc = 0U;
    size_t written = 0U;
    size_t framed = 0U;
    const dmp_core_limits limits = {MTU, MESSAGE, 16U};
    dmp_buffer buf = {encoded, sizeof encoded};

    spec.trailer = span(core_crc, sizeof core_crc);
    CHECK(dmp_core_encode(&spec, &limits, buf, &written) == DMP_OK);
    CHECK(written >= sizeof core_crc);
    CHECK(dmp_crc32c(span(encoded, written - sizeof core_crc), &crc) == DMP_OK);
    core_crc[0] = (uint8_t)crc;
    core_crc[1] = (uint8_t)(crc >> 8U);
    core_crc[2] = (uint8_t)(crc >> 16U);
    core_crc[3] = (uint8_t)(crc >> 24U);
    CHECK(dmp_core_encode(&spec, &limits, buf, &written) == DMP_OK);
    if (corrupt_core_crc) {
        encoded[written - 1U] ^= 0x80U;
    }
    buf.data = stream + 1;
    buf.capacity = sizeof stream - 1U;
    CHECK(dmp_stream_encode(DMP_STREAM_R, span(encoded, written), buf, &framed) == DMP_OK);
    stream[0] = 0U;
    CHECK(framed + 1U <= sizeof stream);
    memcpy(out->frame, stream, framed + 1U);
    out->len = framed + 1U;
    out->used = 1;
    return 0;
}

static int with_unknown(const held *in, held *out, dmp_time_ms now, int corrupt_core_crc)
{
    uint8_t core[MTU];
    uint8_t ext[128];
    size_t core_n = 0U;
    const dmp_core_limits limits = {MTU, MESSAGE, 16U};
    dmp_frame_view view;
    dmp_frame_spec spec = {0};
    CHECK(core_of(in, core, sizeof core, &core_n, now) == 0);
    CHECK(dmp_core_parse(span(core, core_n), &limits, &view).status == DMP_OK);
    CHECK(view.extensions.size + sizeof UNKNOWN_SAFE <= sizeof ext);
    if (view.extensions.size != 0U) {
        memcpy(ext, view.extensions.data, view.extensions.size);
    }
    memcpy(ext + view.extensions.size, UNKNOWN_SAFE, sizeof UNKNOWN_SAFE);
    spec.fields = view.fields;
    spec.fields.options = (uint8_t)(spec.fields.options | DMP_OPT_EXT);
    spec.extensions = span(ext, view.extensions.size + sizeof UNKNOWN_SAFE);
    spec.payload = view.payload;
    return encode_test_stream_frame(spec, out, corrupt_core_crc);
}

static int check_stream_last_complete_status(const held *good, const held *fragment,
                                             const held *next, dmp_time_ms now)
{
    const uint8_t sync = 0U;
    uint8_t input[2U * FRAME_CAP + 1U];

    CHECK(next->len > 1U);
    for (int duplicate = 0; duplicate <= 1; ++duplicate) {
        const dmp_status fragment_status = duplicate ? DMP_DUPLICATE : DMP_INCOMPLETE;
        for (int fragment_last = 0; fragment_last <= 1; ++fragment_last) {
            const held *first = fragment_last ? good : fragment;
            const held *last = fragment_last ? fragment : good;
            const size_t complete_size = first->len + last->len;

            CHECK(boot(&right, 0, now) == 0);
            CHECK(dmp_endpoint_rx(&right.endpoint, span(&sync, 1U), now) == DMP_OK);
            if (duplicate) {
                CHECK(dmp_endpoint_rx(&right.endpoint, span(fragment->frame, fragment->len),
                                      now) == DMP_INCOMPLETE);
            }
            memcpy(input, first->frame, first->len);
            memcpy(input + first->len, last->frame, last->len);
            input[complete_size] = next->frame[0];
            CHECK(dmp_endpoint_rx(&right.endpoint, span(input, complete_size + 1U), now) ==
                  (fragment_last ? fragment_status : DMP_OK));
            CHECK(right.app.telems == 1 && right.app.assembled == 0);
            CHECK(dmp_endpoint_rx(&right.endpoint, span(next->frame + 1U, next->len - 1U),
                                  now) == DMP_OK);
            CHECK(right.app.telems == 2 && right.app.assembled == 0);
        }
    }
    return 0;
}

static int test_stream_recovery(void)
{
    const dmp_time_ms now = 1000U;
    const dmp_peer_handle peer = {0U, 1U};
    const uint8_t sync = 0U;
    const uint8_t malformed[] = {0x09U, 0x11U, 0U};
    /* The canonical candidate for 45 02 AA BB with its envelope CRC changed
     * from 39 EE 4C 1F to 38 EE 4C 1F. */
    const uint8_t bad_envelope_crc[] = {0x09U, 0x45U, 0x02U, 0xAAU, 0xBBU,
                                        0x38U, 0xEEU, 0x4CU, 0x1FU, 0U};
    uint8_t oversized[FRAME_CAP];
    size_t oversized_bound;
    uint8_t input[3U * FRAME_CAP];
    uint8_t telem[SAMPLE1_TELEM_BYTES];
    held bad_core_crc;
    dmp_time_ms partial_timeout;
    size_t i;

    CHECK(boot(&left, 1, now) == 0);
    CHECK(boot(&right, 0, now) == 0);
    CHECK(sync_stream_r_pair(now) == 0);
    for (uint32_t index = 1U; index <= 2U; ++index) {
        CHECK(sample1_telem(telem, 1U, index, 100U + index) == sizeof telem);
        CHECK(dmp_endpoint_submit_data(&left.endpoint, 1U, false, span(telem, sizeof telem),
                                       (dmp_bytes){0}, now,
                                       &(dmp_reliability_handle){0}) == DMP_OK);
        CHECK(dmp_endpoint_poll(&left.endpoint, now) == DMP_OK);
    }
    CHECK(left.wire.n == 2);
    CHECK(with_unknown(&left.wire.q[0], &bad_core_crc, now, 1) == 0);
    partial_timeout = right.endpoint.peers[peer.slot].decoder.config.partial_timeout_ms;
    CHECK(dmp_stream_encoded_bound(DMP_STREAM_R,
                                   right.endpoint.peers[peer.slot].decoder.config.max_core_bytes,
                                   &oversized_bound) == DMP_OK);
    CHECK(oversized_bound < sizeof oversized);
    memset(oversized, 0x01, oversized_bound);
    oversized[oversized_bound] = 0U;

    const struct {
        dmp_bytes record;
        size_t error_offset;
        dmp_status status;
    } faults[] = {
        {span(bad_envelope_crc, sizeof bad_envelope_crc), sizeof bad_envelope_crc,
         DMP_INTEGRITY_FAILURE},
        {span(malformed, sizeof malformed), sizeof malformed, DMP_MALFORMED},
        {span(oversized, oversized_bound + 1U), oversized_bound, DMP_MALFORMED},
        {span(bad_core_crc.frame, bad_core_crc.len), bad_core_crc.len, DMP_INTEGRITY_FAILURE},
        {span(malformed + 1U, sizeof malformed - 1U), 1U, DMP_DEADLINE_EXPIRED},
    };
    for (i = 0U; i < sizeof faults / sizeof faults[0]; ++i) {
        size_t record_size = faults[i].record.size;
        size_t first_end = record_size + left.wire.q[0].len;
        size_t total = first_end + left.wire.q[1].len;
        CHECK(total <= sizeof input);
        memcpy(input, faults[i].record.data, record_size);
        memcpy(input + record_size, left.wire.q[0].frame, left.wire.q[0].len);
        memcpy(input + first_end, left.wire.q[1].frame, left.wire.q[1].len);

        /* Include both one-read cases and every split through the discard,
         * delimiter, and the two good records. */
        for (size_t split = 0U; split <= total; ++split) {
            dmp_time_ms received_at = now;
            bool first_reports_error = split >= faults[i].error_offset;
            CHECK(boot(&right, 0, now) == 0);
            right.app.synchronized = 1;
            right.app.epoch = 1U;
            CHECK(dmp_endpoint_rx_from(&right.endpoint, peer, span(&sync, 1U), now) == DMP_OK);
            if (faults[i].status == DMP_DEADLINE_EXPIRED) {
                CHECK(dmp_endpoint_rx_from(&right.endpoint, peer, span(malformed, 1U),
                                           now) == DMP_OK);
                received_at = now + partial_timeout + 1U;
            }
            CHECK(dmp_endpoint_rx_from(&right.endpoint, peer, span(input, split), received_at) ==
                  (first_reports_error ? faults[i].status : DMP_OK));
            CHECK(right.app.telems == (split == total ? 2 : split >= first_end ? 1 : 0));
            CHECK(dmp_endpoint_rx_from(&right.endpoint, peer, span(input + split, total - split),
                                       received_at) == (first_reports_error ? DMP_OK : faults[i].status));
            CHECK(right.app.telems == 2);
            CHECK(right.app.rollbacks == 0 && right.app.violations == 0);
            CHECK(right.app.live_index == 2U && right.app.live_value == 102U);
        }
    }

    /* The first discard's diagnostic survives a different later discard. */
    CHECK(boot(&right, 0, now) == 0);
    CHECK(dmp_endpoint_rx_from(&right.endpoint, peer, span(&sync, 1U), now) == DMP_OK);
    memcpy(input, bad_envelope_crc, sizeof bad_envelope_crc);
    memcpy(input + sizeof bad_envelope_crc, malformed, sizeof malformed);
    memcpy(input + sizeof bad_envelope_crc + sizeof malformed, left.wire.q[0].frame,
           left.wire.q[0].len);
    CHECK(dmp_endpoint_rx_from(&right.endpoint, peer,
                               span(input, sizeof bad_envelope_crc + sizeof malformed +
                                    left.wire.q[0].len), now) == DMP_INTEGRITY_FAILURE);
    CHECK(right.app.telems == 1);

    /* Complete a malformed candidate exactly at its deadline, then fail to
     * represent a new deadline. The terminal decoder status takes precedence. */
    CHECK(boot(&right, 0, now) == 0);
    CHECK(dmp_endpoint_rx_from(&right.endpoint, peer, span(&sync, 1U), now) == DMP_OK);
    CHECK(dmp_endpoint_rx_from(&right.endpoint, peer, span(malformed, sizeof malformed - 1U),
                               UINT64_MAX - partial_timeout) == DMP_OK);
    input[0] = 0U;
    memcpy(input + 1U, left.wire.q[0].frame, left.wire.q[0].len);
    CHECK(dmp_endpoint_rx_from(&right.endpoint, peer, span(input, 1U + left.wire.q[0].len),
                               UINT64_MAX) == DMP_LIMIT_EXHAUSTED);
    CHECK(dmp_endpoint_rx_from(&right.endpoint, peer,
                               span(left.wire.q[0].frame, left.wire.q[0].len), UINT64_MAX) ==
          DMP_MALFORMED);
    CHECK(right.app.telems == 0);

    /* Mix a delivered sample and the first slice of an independent message.
     * The next sample begins in the same input and completes in a later read. */
    {
        uint8_t body[BODY];
        pattern(body, sizeof body, 0x40U);
        CHECK(dmp_endpoint_submit_data(&left.endpoint, 2U, false, span(body, sizeof body),
                                       (dmp_bytes){0}, now,
                                       &(dmp_reliability_handle){0}) == DMP_OK);
        CHECK(dmp_endpoint_poll(&left.endpoint, now) == DMP_OK);
        CHECK(left.wire.n == 3);
        CHECK(check_stream_last_complete_status(&left.wire.q[0], &left.wire.q[2],
                                                &left.wire.q[1], now) == 0);
    }
    return 0;
}

static int test_fragment_tlv(void)
{
    uint8_t body[BODY];
    held saved[8];
    held mutated;
    dmp_status status;
    int n;
    int i;
    dmp_time_ms now = 1000U;
    CHECK(boot(&left, 1, now) == 0);
    CHECK(boot(&right, 0, now) == 0);
    CHECK(sync_stream_r_pair(now) == 0);
    pattern(body, sizeof body, 0x40U);
    CHECK(dmp_endpoint_submit_data(&left.endpoint, 2U, false, span(body, sizeof body), (dmp_bytes){0}, now, &(dmp_reliability_handle){0}) ==
          DMP_OK);
    CHECK(dmp_endpoint_poll(&left.endpoint, now) == DMP_OK);
    for (i = 1; i < 5; i++) {
        CHECK(dmp_endpoint_poll(&left.endpoint, now) == DMP_OK);
    }
    CHECK(left.wire.n == 5);
    n = left.wire.n;
    for (i = 0; i < n; i++) {
        saved[i] = left.wire.q[i];
    }
    left.wire.n = 0;
    status = dmp_endpoint_rx(&right.endpoint, span(saved[0].frame, saved[0].len), now);
    CHECK(status == DMP_INCOMPLETE);
    CHECK(with_unknown(&saved[1], &mutated, now, 1) == 0);
    status = dmp_endpoint_rx(&right.endpoint, span(mutated.frame, mutated.len), now);
    if (status != DMP_AUTHENTICATION_FAILURE && status != DMP_MALFORMED) {
        (void)fprintf(stderr, "corrupt inner Core CRC returned %d\n", (int)status);
    }
    CHECK(status == DMP_INTEGRITY_FAILURE);
    CHECK(right.app.assembled == 0);
    CHECK(with_unknown(&saved[1], &mutated, now, 0) == 0);
    status = dmp_endpoint_rx(&right.endpoint, span(mutated.frame, mutated.len), now);
    CHECK(status == DMP_MALFORMED);
    for (i = 2; i < n; i++) {
        status = dmp_endpoint_rx(&right.endpoint, span(saved[i].frame, saved[i].len), now);
        CHECK(status == DMP_INCOMPLETE);
    }
    CHECK(right.app.assembled == 0);
    CHECK(right.app.body_n == 0U);
    return 0;
}

static int send_test_slices(node *from, dmp_time_ms now)
{
    from->wire.now = now;
    for (int slice = 0; slice < 5; slice++) {
        CHECK(dmp_endpoint_poll(&from->endpoint, now) == DMP_OK);
    }
    CHECK(from->wire.n == 5);
    return 0;
}

static int replay_while_reused(const held *original, node *receiver, dmp_time_ms now)
{
    held changed;
    const uint64_t generation = receiver->assemblies[0].generation;
    const uint32_t bitmap = receiver->assemblies[0].received_bitmap;
    const dmp_time_ms deadline = receiver->assemblies[0].deadline;
    const int submits = receiver->wire.submits;

    CHECK(receiver->assemblies[0].live != 0U && receiver->assemblies[0].complete == 0U);
    CHECK(with_unknown(original, &changed, now, 0) == 0);
    CHECK(dmp_endpoint_rx(&receiver->endpoint, span(changed.frame, changed.len), now) ==
          DMP_MALFORMED);
    CHECK(receiver->wire.submits == submits);
    CHECK(dmp_endpoint_rx(&receiver->endpoint, span(original->frame, original->len), now) ==
          DMP_DUPLICATE);
    CHECK(receiver->wire.submits == submits + 1);
    CHECK(receiver->assemblies[0].generation == generation &&
          receiver->assemblies[0].received_bitmap == bitmap &&
          receiver->assemblies[0].deadline == deadline);
    return 0;
}

static int test_fragment_exchange(void)
{
    dmp_time_ms now = 1000U;
    dmp_reliability_handle request;
    held first_req = {0};
    held first_result = {0};
    uint8_t req[BODY];
    uint8_t result[BODY];
    CHECK(boot(&left, 1, now) == 0 && boot(&right, 0, now) == 0);
    CHECK(sync_stream_r_pair(now) == 0);
    left.app.hold_complete = 1;

    for (int exchange = 0; exchange < 2; exchange++) {
        const bool application_error = exchange != 0;
        pattern(req, sizeof req, (uint8_t)(0x40 + exchange));
        pattern(result, sizeof result, (uint8_t)(0x80 + exchange));
        CHECK(dmp_endpoint_submit_req(&right.endpoint, 2U, span(req, sizeof req), now,
                                      &request) == DMP_OK);
        CHECK(send_test_slices(&right, now) == 0);
        if (exchange == 0) {
            first_req = right.wire.q[4];
        } else {
            CHECK(deliver(&right, &left, now, 1) == 0);
            left.wire.now = now;
            CHECK(replay_while_reused(&first_req, &left, now) == 0);
            CHECK(deliver(&left, &right, now, -1) == 0);
        }
        CHECK(deliver(&right, &left, now, -1) == 0);
        CHECK(left.app.accepts == exchange + 1 && left.app.assembled == exchange + 1);
        CHECK(left.app.req_n == sizeof req && memcmp(left.app.req, req, sizeof req) == 0);
        CHECK(left.app.body_n == sizeof req && memcmp(left.app.body, req, sizeof req) == 0);
        CHECK(left.assemblies[0].live == 0U);

        if (exchange == 0) {
            const dmp_time_ms receipt_due = now + left.endpoint.profile.receipt_delay_ms;
            left.wire.now = receipt_due;
            left.wire.drop_remaining = 1;
            CHECK(dmp_endpoint_poll(&left.endpoint, receipt_due) == DMP_OK);
            CHECK(left.wire.drop_remaining == 0 && left.wire.n == 0);
            now += right.endpoint.profile.response_timeout_ms;
            CHECK(send_test_slices(&right, now) == 0);
            left.wire.now = now;
            CHECK(deliver(&right, &left, now, 1) == 0);
            right.wire.n = 0;
            CHECK(left.wire.n == 1 && left.app.accepts == 1 && left.app.assembled == 1);
            CHECK(deliver(&left, &right, now, -1) == 0);
        }

        CHECK(dmp_endpoint_complete(&left.endpoint, left.app.pending, application_error, 65U,
                                    span(result, sizeof result), now) == DMP_OK);
        CHECK(send_test_slices(&left, now) == 0);
        right.wire.now = now;
        if (exchange == 0) {
            first_result = left.wire.q[4];
            right.app.drop_result_receipt = 1;
        } else {
            CHECK(deliver(&left, &right, now, 1) == 0);
            CHECK(replay_while_reused(&first_result, &right, now) == 0);
            CHECK(deliver(&right, &left, now, -1) == 0);
        }
        CHECK(deliver(&left, &right, now, -1) == 0);
        CHECK(right.app.results == exchange + 1 && right.app.assembled == exchange + 1);
        CHECK(right.app.request_outcomes == exchange + 1 &&
              right.app.last_outcome.event == (application_error ? DMP_ENDPOINT_APPLICATION_ERROR :
                                                                   DMP_ENDPOINT_RESULT));
        CHECK(same_request(right.app.last_outcome.request, request));
        CHECK(right.app.result_n == sizeof result &&
              memcmp(right.app.result, result, sizeof result) == 0);
        CHECK(right.app.body_n == sizeof result &&
              memcmp(right.app.body, result, sizeof result) == 0);
        CHECK(right.assemblies[0].live == 0U);
        if (exchange == 0) {
            CHECK(right.wire.drop_remaining == 0 && right.wire.n == 0);
            now += left.endpoint.profile.response_timeout_ms;
            CHECK(send_test_slices(&left, now) == 0);
            right.wire.now = now;
            CHECK(deliver(&left, &right, now, 1) == 0);
            left.wire.n = 0;
            CHECK(right.wire.n == 1 && right.app.results == 1 && right.app.assembled == 1);
        }
        CHECK(deliver(&right, &left, now, -1) == 0);
        now++;
    }
    return 0;
}

static int test_fragment_protocol_rejection(void)
{
    const dmp_time_ms now = 1000U;
    dmp_reliability_handle request;
    uint8_t body[BODY];
    dmp_frame_spec rejection = {0};
    held encoded;
    uint8_t extensions[] = {
        5U, 11U, 1U, 20U, 9U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, /* REPLY_TO */
        11U, 9U, 1U, 7U, 0U, 0U, 0U, 0U, 0U, 0U, 0U,          /* CONTEXT */
        15U, 1U, 10U, 17U, 1U, 2U, 21U, 1U, 6U                  /* ORIGIN, SERVICE, STATUS */
    };
    int submits;

    CHECK(boot(&left, 1, now) == 0 && boot(&right, 0, now) == 0);
    CHECK(sync_stream_r_pair(now) == 0);
    pattern(body, sizeof body, 0x92U);
    CHECK(dmp_endpoint_submit_req(&right.endpoint, 2U, span(body, 1U), now,
                                  &request) == DMP_OK);
    CHECK(dmp_endpoint_poll(&right.endpoint, now) == DMP_OK && right.wire.n == 1);
    right.wire.n = 0;
    submits = right.wire.submits;

    /* A peer can return a fragmented best-effort rejection with an opaque
     * diagnostic and the full configured plaintext REPLY_TO tuple. */
    CHECK(right.senders[request.slot].own.seq < 127U);
    extensions[12] = (uint8_t)right.senders[request.slot].own.seq;
    rejection.fields.type = DMP_TYPE_ERR;
    rejection.fields.options = DMP_OPT_SEQ | DMP_OPT_FRAG | DMP_OPT_EXT | DMP_OPT_INTEGRITY;
    rejection.fields.seq = 100U;
    rejection.fields.integrity = 1U;
    rejection.fields.fragment.chunk_size = 64U;
    rejection.fields.fragment.total_size = (uint32_t)sizeof body;
    rejection.extensions = span(extensions, sizeof extensions);

    for (int attempt = 0; attempt < 3; attempt++) {
        if (attempt == 2) {
            /* A new diagnostic with no matching request is ignored. */
            rejection.fields.seq++;
            extensions[12]++;
        }
        for (uint32_t index = 0U; index < 5U; index++) {
            const int expected_notices = attempt == 0 && index != 4U ? 0 : 1;
            rejection.fields.fragment.index = index;
            rejection.payload = span(body + index * 64U, 64U);
            CHECK(encode_test_stream_frame(rejection, &encoded, 0) == 0);
            CHECK(dmp_endpoint_rx(&right.endpoint, span(encoded.frame, encoded.len),
                                  now + (dmp_time_ms)attempt) ==
                  (index == 4U ? DMP_OK : DMP_INCOMPLETE));
            CHECK(right.app.request_outcomes == expected_notices &&
                  right.app.assembled == expected_notices);
        }
        CHECK(right.assemblies[0].live == 0U && right.wire.submits == submits);
        CHECK(right.app.request_outcomes == 1 && right.app.assembled == 1);
    }
    CHECK(right.app.last_outcome.event == DMP_ENDPOINT_REJECTED &&
          right.app.last_outcome.wire_status == 6U &&
          same_request(right.app.last_outcome.request, request));
    CHECK(right.app.last_outcome.payload.size == 0U);
    CHECK(right.app.body_n == sizeof body && memcmp(right.app.body, body, sizeof body) == 0);

    CHECK(dmp_endpoint_submit_req(&right.endpoint, 2U, span(body, 1U), now + 3U,
                                  &request) == DMP_OK);
    right.wire.now = now + 3U;
    CHECK(dmp_endpoint_poll(&right.endpoint, now + 3U) == DMP_OK);
    CHECK(deliver(&right, &left, now + 3U, -1) == 0 && left.app.accepts == 1);
    CHECK(dmp_endpoint_complete(&left.endpoint, left.app.pending, false, 0U,
                                span(body, sizeof body), now + 3U) == DMP_OK);
    CHECK(send_test_slices(&left, now + 3U) == 0);
    CHECK(deliver(&left, &right, now + 3U, -1) == 0);
    CHECK(right.app.request_outcomes == 2 && right.app.assembled == 2 &&
          right.assemblies[0].live == 0U);
    CHECK(right.app.last_outcome.event == DMP_ENDPOINT_RESULT &&
          same_request(right.app.last_outcome.request, request));
    return 0;
}

static int test_fragment_busy(bool expire)
{
    const dmp_time_ms now = 1000U;
    dmp_time_ms receipt_due;
    dmp_time_ms deadline;
    dmp_config caller;
    dmp_reliability_handle request;
    held last;
    uint8_t req[BODY];

    fill_direct(&caller);
    caller.operations_per_service = 2U; /* The responder admits only one. */
    CHECK(boot(&left, 1, now) == 0);
    CHECK(boot_with_binding_profile(&right, 0, now, DMP_ENDPOINT_FRAMING_STREAM_R,
                                    0U, FRAME_CAP, 16U, &caller, 0, DMP_OK) == 0);
    CHECK(sync_stream_r_pair(now) == 0);
    receipt_due = now + left.endpoint.profile.receipt_delay_ms;
    pattern(req, sizeof req, 0x70U);
    CHECK(dmp_endpoint_submit_req(&right.endpoint, 2U, span(req, 1U), now, &request) == DMP_OK);
    CHECK(dmp_endpoint_poll(&right.endpoint, now) == DMP_OK);
    CHECK(deliver(&right, &left, now, -1) == 0 && left.app.accepts == 1);
    left.wire.now = receipt_due;
    CHECK(dmp_endpoint_poll(&left.endpoint, receipt_due) == DMP_OK && left.wire.n == 1);
    CHECK(deliver(&left, &right, receipt_due, -1) == 0);

    CHECK(dmp_endpoint_submit_req(&right.endpoint, 2U, span(req, sizeof req), receipt_due,
                                  &request) == DMP_OK);
    CHECK(send_test_slices(&right, receipt_due) == 0);
    CHECK(deliver(&right, &left, receipt_due, 4) == 0);
    last = right.wire.q[0];
    right.wire.n = 0;
    CHECK(dmp_endpoint_rx(&left.endpoint, span(last.frame, last.len), receipt_due) == DMP_BUSY);
    CHECK(left.app.accepts == 1 && left.app.assembled == 0 && left.wire.n == 0);
    deadline = receipt_due + left.endpoint.profile.assembly_ms;
    CHECK(left.assemblies[0].live != 0U && left.assemblies[0].complete != 0U &&
          left.assemblies[0].deadline == deadline);
    if (expire) {
        const dmp_bytes final_slice = span(last.frame, last.len);
        CHECK(dmp_endpoint_rx(&left.endpoint, final_slice, deadline - 1U) == DMP_BUSY);
        CHECK(left.assemblies[0].deadline == deadline);
        CHECK(dmp_endpoint_rx(&left.endpoint, final_slice, deadline) == DMP_DEADLINE_EXPIRED);
        left.wire.now = deadline;
        CHECK(dmp_endpoint_poll(&left.endpoint, deadline) == DMP_OK);
        CHECK(left.assemblies[0].live == 0U && left.app.accepts == 1 &&
              left.app.assembled == 0 && left.wire.n == 0);
        CHECK(dmp_endpoint_rx(&left.endpoint, final_slice, deadline + 1U) == DMP_DEADLINE_EXPIRED);

        /* The first service may still have work in progress. Another service
         * on this peer can now put a new identity into the same slot. */
        CHECK(dmp_endpoint_submit_req(&right.endpoint, 1U, span(req, sizeof req),
                                      deadline + 1U, &request) == DMP_OK);
        CHECK(send_test_slices(&right, deadline + 1U) == 0);
        CHECK(deliver(&right, &left, deadline + 1U, -1) == 0);
        CHECK(left.app.accepts == 2 && left.app.assembled == 1 &&
              left.assemblies[0].live == 0U);
        CHECK(left.app.body_n == sizeof req && memcmp(left.app.body, req, sizeof req) == 0);
        return 0;
    }
    CHECK(dmp_endpoint_complete(&left.endpoint, left.app.pending, false, 0U,
                                span(req, 1U), receipt_due + 1U) == DMP_OK);
    CHECK(dmp_endpoint_rx(&left.endpoint, span(last.frame, last.len), receipt_due + 1U) ==
          DMP_DUPLICATE);
    CHECK(left.app.accepts == 2 && left.app.assembled == 1 && left.assemblies[0].live == 0U);
    CHECK(left.app.req_n == sizeof req && memcmp(left.app.req, req, sizeof req) == 0);
    CHECK(left.app.body_n == sizeof req && memcmp(left.app.body, req, sizeof req) == 0);
    return 0;
}

/* A1 ERR NO_SAMPLE and A4: NO_SAMPLE, then a new sample and a new READ identity.
 * direct-nnpsk0 init_attempts is 1, so the new identity is an ordinary READ.
 * It returns the new snapshot and does not initialize. The old identity still
 * resolves to the retained empty STATUS 64. */
static int test_sample_no_sample(void)
{
    uint8_t req[1];
    uint8_t telem[SAMPLE1_TELEM_BYTES];
    uint8_t expect[SAMPLE1_READ_BYTES];
    held saved;
    dmp_reliability_handle handle;
    dmp_status status;
    dmp_time_ms now = 1000U;
    CHECK(boot(&left, 1, now) == 0);
    CHECK(boot(&right, 0, now) == 0);
    CHECK(designate_read(&right, now, &handle) == 0);
    CHECK(dmp_endpoint_poll(&right.endpoint, now) == DMP_OK);
    CHECK(right.wire.n >= 1);
    saved = right.wire.q[0];
    CHECK(pump(now, 8) == 0);
    CHECK(left.app.accepts == 1);
    CHECK(right.app.results == 1);
    CHECK(right.app.last_status == SAMPLE_NO_SAMPLE);
    CHECK(right.app.result_n == 0U);
    CHECK(right.app.no_samples == 1);
    CHECK(right.app.synchronized == 0);
    CHECK(right.app.init_failed == 1);
    CHECK(right.app.init_reads == 1);
    CHECK(right.app.live_index == 0U);
    left.app.have_sample = 1;
    left.app.epoch = 1U;
    left.app.index = 4U;
    left.app.value = 50U;
    CHECK(sample1_telem(telem, 1U, 4U, 50U) == sizeof telem);
    CHECK(dmp_endpoint_submit_data(&left.endpoint, 1U, false, span(telem, sizeof telem), (dmp_bytes){0}, now, &(dmp_reliability_handle){0}) == DMP_OK);
    CHECK(pump(now, 4) == 0);
    CHECK(right.app.discarded >= 1);
    CHECK(right.app.synchronized == 0);
    status = dmp_endpoint_rx(&left.endpoint, span(saved.frame, saved.len), now);
    CHECK(status == DMP_OK || status == DMP_DUPLICATE);
    CHECK(pump(now, 4) == 0);
    CHECK(left.app.accepts == 1);
    CHECK(right.app.synchronized == 0);
    CHECK(right.app.last_status == SAMPLE_NO_SAMPLE);
    CHECK(right.app.result_n == 0U);
    CHECK(sample1_read_req(req) == 1U);
    CHECK(dmp_endpoint_submit_req(&right.endpoint, 1U, span(req, 1U), now, &handle) == DMP_OK);
    CHECK(pump(now, 8) == 0);
    CHECK(left.app.accepts == 2);
    CHECK(sample1_read_rsp(expect, 1U, 4U, 50U) == sizeof expect);
    CHECK(right.app.result_n == sizeof expect);
    CHECK(memcmp(right.app.result, expect, sizeof expect) == 0);
    CHECK(right.app.synchronized == 0);
    CHECK(right.app.init_failed == 1);
    CHECK(right.app.init_reads == 1);
    CHECK(right.app.live_index == 0U);
    return 0;
}

/* A2 steps 2 and 4. Consumer initialization timing comes from the selected
 * deployment manifest; reliability result_deadline_ms is a separate budget. */
static int test_sample_init_budget(void)
{
    dmp_reliability_handle handle;
    uint8_t late_payload[SAMPLE1_READ_BYTES];
    size_t late_payload_size;
    dmp_time_ms now = 1000U;
    const dmp_time_ms init_clock_ms = SAMPLE_INIT_DEADLINE_MS;
    CHECK(boot(&left, 1, now) == 0);
    CHECK(boot(&right, 0, now) == 0);
    right.app.init_deadline = now + init_clock_ms;
    left.app.have_sample = 1;
    left.app.epoch = 1U;
    left.app.index = 2U;
    left.app.value = 300U;
    left.app.hold_complete = 1;
    CHECK(designate_read(&right, now, &handle) == 0);
    CHECK(pump(now, 4) == 0);
    CHECK(left.app.accepts == 1);
    CHECK(right.app.results == 0);
    CHECK(right.app.init_failed == 0);
    CHECK(right.app.synchronized == 0);
    CHECK(right.app.init_reads == 1);
    CHECK(pump(now + init_clock_ms - 1U, 4) == 0);
    CHECK(right.app.init_failed == 0);
    CHECK(right.app.synchronized == 0);
    CHECK(right.app.live_index == 0U);
    CHECK(right.app.init_reads == 1);
    CHECK(pump(now + init_clock_ms, 4) == 0);
    CHECK(right.app.init_failed == 1);
    CHECK(right.app.synchronized == 0);
    CHECK(right.app.results == 0);
    CHECK(right.app.live_index == 0U);
    CHECK(right.app.init_reads == 1);
    CHECK(pump(now + init_clock_ms + (dmp_time_ms)SAMPLE_INIT_RETRY_MS, 4) == 0);
    CHECK(right.app.init_reads == 1);
    CHECK(right.app.init_failed == 1);
    CHECK(right.app.synchronized == 0);
    CHECK(right.app.live_index == 0U);
    left.app.hold_complete = 0;
    left.app.have_pending = 0;
    late_payload_size = sample1_read_rsp(late_payload, 1U, 2U, 300U);
    CHECK(dmp_endpoint_complete(&left.endpoint, left.app.pending, false, 0U,
                                span(late_payload, late_payload_size),
                                now + init_clock_ms + (dmp_time_ms)SAMPLE_INIT_RETRY_MS) ==
          DMP_STALE_HANDLE);
    CHECK(pump(now + init_clock_ms + (dmp_time_ms)SAMPLE_INIT_RETRY_MS, 8) == 0);
    CHECK(right.app.results == 0);
    CHECK(right.app.init_failed == 1);
    CHECK(right.app.synchronized == 0);
    CHECK(right.app.live_index == 0U);
    CHECK(right.app.live_value == 0U);
    CHECK(right.app.init_reads == 1);
    return 0;
}

/* The separately hashed two-attempt profile must fail closed after the second
 * protected-policy READ expires. Advancing beyond both retry and init windows
 * must not designate a third request. */
static int test_sample_init_retry_budget(void)
{
    dmp_reliability_handle first;
    dmp_time_ms now = 1000U;
    dmp_time_ms first_deadline;
    dmp_time_ms retry_at;
    dmp_time_ms second_deadline;
    dmp_time_ms init_deadline;

    CHECK(boot(&left, 1, now) == 0);
    CHECK(boot(&right, 0, now) == 0);
    init_deadline = now + SAMPLE_INIT_DEADLINE_MS;
    right.app.init_deadline = init_deadline;
    left.app.have_sample = 1;
    left.app.epoch = 1U;
    left.app.index = 2U;
    left.app.value = 300U;
    left.app.hold_complete = 1;
    CHECK(designate_read(&right, now, &first) == 0);
    CHECK(pump(now, 4) == 0);
    CHECK(left.app.accepts == 1 && right.app.init_reads == 1U);
    CHECK(right.app.results == 0 && right.app.init_failed == 0);

    first_deadline = now + SAMPLE_RESULT_DEADLINE_MS;
    CHECK(first_deadline < init_deadline);
    CHECK(pump(first_deadline, 4) == 0);
    CHECK(right.app.init_used == 1 && right.app.want_retry == 1);
    CHECK(right.app.init_failed == 0 && right.app.init_reads == 1U);

    retry_at = first_deadline + SAMPLE_INIT_RETRY_MS;
    CHECK(retry_at < init_deadline);
    CHECK(pump(retry_at, 4) == 0);
    CHECK(left.app.accepts == 2 && right.app.init_reads == 2U);
    CHECK(right.app.init_used == 1 && right.app.have_designated == 1);
    CHECK(right.app.results == 0 && right.app.synchronized == 0);

    second_deadline = retry_at + SAMPLE_RESULT_DEADLINE_MS;
    CHECK(pump(second_deadline < init_deadline ? second_deadline : init_deadline, 4) == 0);
    CHECK(right.app.init_failed == 1 && right.app.init_used == 2);
    CHECK(right.app.init_reads == 2U && left.app.accepts == 2);
    CHECK(right.app.have_designated == 0 && right.app.want_retry == 0);
    CHECK(right.app.results == 0 && right.app.synchronized == 0);

    CHECK(pump(init_deadline + SAMPLE_INIT_RETRY_MS + 1U, 4) == 0);
    CHECK(right.app.init_failed == 1 && right.app.init_reads == 2U);
    CHECK(left.app.accepts == 2 && right.app.results == 0);
    return 0;
}

/* A2 step 3 and A4 same-epoch reconnect. The older READ snapshot is visible
 * as the correlated result and must not replace the greater cached sample. */
static int test_sample_same_epoch(void)
{
    uint8_t older[SAMPLE1_READ_BYTES];
    dmp_reliability_handle handle;
    dmp_time_ms now = 1000U;
    CHECK(boot(&left, 1, now) == 0);
    CHECK(boot(&right, 0, now) == 0);
    left.app.have_sample = 1;
    left.app.epoch = 1U;
    left.app.index = 5U;
    left.app.value = 9U;
    CHECK(designate_read(&right, now, &handle) == 0);
    CHECK(pump(now, 8) == 0);
    CHECK(right.app.synchronized == 1);
    CHECK(right.app.live_index == 5U);
    CHECK(right.app.live_value == 9U);
    CHECK(right.app.cache_index == 5U);
    begin_init(&right.app, now);
    CHECK(right.app.synchronized == 0);
    CHECK(right.app.have_cache == 1);
    CHECK(right.app.cache_index == 5U);
    left.app.index = 2U;
    left.app.value = 1U;
    CHECK(designate_read(&right, now, &handle) == 0);
    CHECK(pump(now, 8) == 0);
    CHECK(sample1_read_rsp(older, 1U, 2U, 1U) == sizeof older);
    CHECK(right.app.result_n == sizeof older);
    CHECK(memcmp(right.app.result, older, sizeof older) == 0);
    CHECK(right.app.synchronized == 1);
    CHECK(right.app.epoch == 1U);
    CHECK(right.app.live_index == 5U);
    CHECK(right.app.live_value == 9U);
    CHECK(right.app.cache_index == 5U);
    return 0;
}

/* A2 step 3. A designated READ with a different epoch clears the cache.
 * Epochs are not ordered, so a numerically smaller epoch still replaces.
 * Telemetry of another epoch does not adopt it. */
static int test_sample_new_epoch(void)
{
    uint8_t telem[SAMPLE1_TELEM_BYTES];
    uint8_t expect[SAMPLE1_READ_BYTES];
    dmp_reliability_handle handle;
    dmp_time_ms now = 1000U;
    CHECK(boot(&left, 1, now) == 0);
    CHECK(boot(&right, 0, now) == 0);
    left.app.have_sample = 1;
    left.app.epoch = 9U;
    left.app.index = 5U;
    left.app.value = 1U;
    CHECK(designate_read(&right, now, &handle) == 0);
    CHECK(pump(now, 8) == 0);
    CHECK(right.app.synchronized == 1);
    CHECK(right.app.epoch == 9U);
    CHECK(right.app.cache_index == 5U);
    begin_init(&right.app, now);
    CHECK(right.app.synchronized == 0);
    CHECK(right.app.cache_epoch == 9U);
    left.app.epoch = 4U;
    left.app.index = 1U;
    left.app.value = 8U;
    CHECK(designate_read(&right, now, &handle) == 0);
    CHECK(pump(now, 8) == 0);
    CHECK(sample1_read_rsp(expect, 4U, 1U, 8U) == sizeof expect);
    CHECK(memcmp(right.app.result, expect, sizeof expect) == 0);
    CHECK(right.app.synchronized == 1);
    CHECK(right.app.epoch == 4U);
    CHECK(right.app.live_index == 1U);
    CHECK(right.app.live_value == 8U);
    CHECK(right.app.cache_epoch == 4U);
    CHECK(right.app.cache_index == 1U);
    CHECK(sample1_telem(telem, 9U, 100U, 3U) == sizeof telem);
    CHECK(dmp_endpoint_submit_data(&left.endpoint, 1U, false, span(telem, sizeof telem), (dmp_bytes){0}, now, &(dmp_reliability_handle){0}) == DMP_OK);
    CHECK(pump(now, 4) == 0);
    CHECK(right.app.violations == 1);
    CHECK(right.app.epoch == 4U);
    CHECK(right.app.live_index == 1U);
    CHECK(right.app.live_value == 8U);
    return 0;
}

/* A2 step 5 and A4 association replacement while a result is outstanding.
 * Generation and the designated handle still match; only the association
 * changes. The newer snapshot must not become the live sample. */
static int test_sample_late_assoc(void)
{
    dmp_reliability_handle handle;
    dmp_time_ms now = 1000U;
    CHECK(boot(&left, 1, now) == 0);
    CHECK(boot(&right, 0, now) == 0);
    left.app.have_sample = 1;
    left.app.epoch = 1U;
    left.app.index = 5U;
    left.app.value = 9U;
    CHECK(designate_read(&right, now, &handle) == 0);
    CHECK(pump(now, 8) == 0);
    CHECK(right.app.synchronized == 1);
    CHECK(right.app.cache_index == 5U);
    left.app.hold_complete = 1;
    left.app.index = 9U;
    left.app.value = 1U;
    CHECK(designate_read(&right, now, &handle) == 0);
    CHECK(pump(now, 8) == 0);
    CHECK(left.app.accepts == 2);
    CHECK(left.app.snap_index == 9U);
    CHECK(right.app.results == 1);
    right.app.association.epoch = 11U;
    right.app.synchronized = 0;
    left.app.hold_complete = 0;
    CHECK(pump(now, 8) == 0);
    CHECK(right.app.results == 2);
    CHECK(right.app.last_source.namespace_id == 1U);
    CHECK(right.app.last_source.origin_id == 10U);
    CHECK(right.app.last_source.epoch == 7U);
    CHECK(right.app.synchronized == 0);
    CHECK(right.app.cache_index == 5U);
    CHECK(right.app.live_index == 5U);
    CHECK(right.app.live_value == 9U);
    return 0;
}

/* A2 step 2. Cancel/supersession drops the previous designation. The result
 * still arrives and must not select an epoch. */
static int test_sample_superseded(void)
{
    uint8_t expect[SAMPLE1_READ_BYTES];
    dmp_reliability_handle handle;
    dmp_time_ms now = 1000U;
    CHECK(boot(&left, 1, now) == 0);
    CHECK(boot(&right, 0, now) == 0);
    left.app.have_sample = 1;
    left.app.epoch = 1U;
    left.app.index = 2U;
    left.app.value = 300U;
    left.app.hold_complete = 1;
    CHECK(designate_read(&right, now, &handle) == 0);
    CHECK(pump(now, 8) == 0);
    CHECK(left.app.accepts == 1);
    CHECK(right.app.results == 0);
    right.app.have_designated = 0;
    left.app.hold_complete = 0;
    CHECK(pump(now, 8) == 0);
    CHECK(sample1_read_rsp(expect, 1U, 2U, 300U) == sizeof expect);
    CHECK(right.app.results == 1);
    CHECK(right.app.result_n == sizeof expect);
    CHECK(memcmp(right.app.result, expect, sizeof expect) == 0);
    CHECK(right.app.synchronized == 0);
    CHECK(right.app.live_index == 0U);
    CHECK(right.app.init_failed == 0);
    return 0;
}

/* A2 step 4. An invalid correlated result never completes synchronization. */
static int test_sample_invalid(void)
{
    dmp_reliability_handle handle;
    dmp_time_ms now = 1000U;
    CHECK(boot(&left, 1, now) == 0);
    CHECK(boot(&right, 0, now) == 0);
    left.app.have_sample = 1;
    left.app.epoch = 1U;
    left.app.index = 2U;
    left.app.value = 300U;
    left.app.bad_result = 1;
    CHECK(designate_read(&right, now, &handle) == 0);
    CHECK(pump(now, 8) == 0);
    CHECK(left.app.accepts == 1);
    CHECK(right.app.results == 1);
    CHECK(right.app.invalid_results == 1);
    CHECK(right.app.synchronized == 0);
    CHECK(right.app.live_index == 0U);
    CHECK(right.app.init_failed == 0);
    return 0;
}

int main(int argc, char **argv)
{
    const char *name = argc > 1 ? argv[1] : "all";
    int failed = 0;
    if (strcmp(name, "sample1") == 0 || strcmp(name, "all") == 0) {
        failed |= test_sample1();
    }
    if (strcmp(name, "packet") == 0 || strcmp(name, "all") == 0) {
        failed |= test_packet_endpoint();
    }
    if (strcmp(name, "single_frame_profile") == 0 || strcmp(name, "all") == 0) {
        failed |= test_single_frame_profile();
    }
    if (strcmp(name, "selective_profile_runtime") == 0) {
        failed |= test_runtime_selective_profile_validation();
    }
    if (strcmp(name, "stream_timeout_profile") == 0 || strcmp(name, "all") == 0) {
        failed |= test_stream_partial_timeout_profile();
    }
    if (strcmp(name, "stream_recovery") == 0 || strcmp(name, "all") == 0) {
        failed |= test_stream_recovery();
    }
    if (strcmp(name, "sample_snapshot") == 0 || strcmp(name, "all") == 0) {
        failed |= test_sample_snapshot();
    }
    if (strcmp(name, "fragment") == 0 || strcmp(name, "all") == 0) {
        failed |= test_fragment();
        failed |= test_fragment_exchange();
        failed |= test_fragment_protocol_rejection();
        failed |= test_fragment_busy(false);
        failed |= test_fragment_busy(true);
    }
    if (strcmp(name, "data_modes") == 0 || strcmp(name, "all") == 0) {
        failed |= test_data_modes();
    }
    if (strcmp(name, "data_local_lifetime") == 0 || strcmp(name, "all") == 0) {
        failed |= test_data_local_lifetime();
    }
    if (strcmp(name, "data_settlement") == 0 || strcmp(name, "all") == 0) {
        failed |= test_data_settlement();
    }
    if (strcmp(name, "fragment_replay") == 0 || strcmp(name, "all") == 0) {
        failed |= test_fragment_replay();
    }
    if (strcmp(name, "fragment_tlv") == 0 || strcmp(name, "all") == 0) {
        failed |= test_fragment_tlv();
    }
    if (strcmp(name, "retry") == 0 || strcmp(name, "all") == 0) {
        failed |= test_retry();
    }
    if (strcmp(name, "result_loss") == 0 || strcmp(name, "all") == 0) {
        failed |= test_result_loss();
    }
    if (strcmp(name, "receipt_loss") == 0 || strcmp(name, "all") == 0) {
        failed |= test_receipt_loss();
    }
    if (strcmp(name, "request_outcomes") == 0 || strcmp(name, "all") == 0) {
        failed |= test_request_outcomes();
    }
    if (strcmp(name, "duplicate") == 0 || strcmp(name, "all") == 0) {
        failed |= test_duplicate();
    }
    if (strcmp(name, "quota") == 0 || strcmp(name, "all") == 0) {
        failed |= test_quota();
    }
    if (strcmp(name, "sample_no_sample") == 0 || strcmp(name, "all") == 0) {
        failed |= test_sample_no_sample();
    }
    if (strcmp(name, "sample_init_budget") == 0 || strcmp(name, "all") == 0) {
        failed |= test_sample_init_budget();
    }
    if (strcmp(name, "sample_init_retry_budget") == 0) {
        failed |= test_sample_init_retry_budget();
    }
    if (strcmp(name, "sample_same_epoch") == 0 || strcmp(name, "all") == 0) {
        failed |= test_sample_same_epoch();
    }
    if (strcmp(name, "sample_new_epoch") == 0 || strcmp(name, "all") == 0) {
        failed |= test_sample_new_epoch();
    }
    if (strcmp(name, "sample_late_assoc") == 0 || strcmp(name, "all") == 0) {
        failed |= test_sample_late_assoc();
    }
    if (strcmp(name, "sample_superseded") == 0 || strcmp(name, "all") == 0) {
        failed |= test_sample_superseded();
    }
    if (strcmp(name, "sample_invalid") == 0 || strcmp(name, "all") == 0) {
        failed |= test_sample_invalid();
    }
    if (strcmp(name, "sample_epoch_restart") == 0 || strcmp(name, "all") == 0) {
        failed |= test_sample_epoch_restart();
    }
    if (strcmp(name, "sample_epoch_fail") == 0 || strcmp(name, "all") == 0) {
        failed |= test_sample_epoch_fail();
    }
    if (strcmp(name, "sample_epoch_indeterminate") == 0 || strcmp(name, "all") == 0) {
        failed |= test_sample_epoch_indeterminate();
    }
    if (strcmp(name, "sample_epoch_index_exhaustion") == 0 || strcmp(name, "all") == 0) {
        failed |= test_sample_epoch_index_exhaustion();
    }
    if (strcmp(name, "sample1") != 0 && strcmp(name, "packet") != 0 &&
        strcmp(name, "single_frame_profile") != 0 &&
        strcmp(name, "selective_profile_runtime") != 0 &&
        strcmp(name, "stream_timeout_profile") != 0 &&
        strcmp(name, "stream_recovery") != 0 &&
        strcmp(name, "sample_snapshot") != 0 &&
        strcmp(name, "fragment") != 0 && strcmp(name, "fragment_replay") != 0 &&
        strcmp(name, "data_modes") != 0 && strcmp(name, "data_local_lifetime") != 0 &&
        strcmp(name, "data_settlement") != 0 &&
        strcmp(name, "fragment_tlv") != 0 && strcmp(name, "retry") != 0 &&
        strcmp(name, "result_loss") != 0 && strcmp(name, "receipt_loss") != 0 &&
        strcmp(name, "request_outcomes") != 0 &&
        strcmp(name, "duplicate") != 0 && strcmp(name, "quota") != 0 &&
        strcmp(name, "sample_no_sample") != 0 && strcmp(name, "sample_init_budget") != 0 &&
        strcmp(name, "sample_init_retry_budget") != 0 &&
        strcmp(name, "sample_same_epoch") != 0 && strcmp(name, "sample_new_epoch") != 0 &&
        strcmp(name, "sample_late_assoc") != 0 && strcmp(name, "sample_superseded") != 0 &&
        strcmp(name, "sample_invalid") != 0 && strcmp(name, "sample_epoch_restart") != 0 &&
        strcmp(name, "sample_epoch_fail") != 0 &&
        strcmp(name, "sample_epoch_indeterminate") != 0 &&
        strcmp(name, "sample_epoch_index_exhaustion") != 0 &&
        strcmp(name, "all") != 0) {
        (void)fprintf(stderr, "unknown test %s\n", name);
        return 2;
    }
    return failed == 0 ? 0 : 1;
}
