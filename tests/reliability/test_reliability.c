#include "dmp/reliability.h"
#include "dmp/integrity.h"

#include <stdio.h>
#include <string.h>

/* Host structural tests for direct REQ/RSP/ERR/ACK. Secured cases below use the
 * P09 test-only authenticated context and a compact REPLY_TO. They do not
 * perform a handshake, AEAD, or replay check and are not SEC-1 evidence. */

#define CHECK(condition)                                                     \
    do {                                                                     \
        if (!(condition)) {                                                  \
            (void)fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__,     \
                          __LINE__, #condition);                             \
            return 1;                                                        \
        }                                                                    \
    } while (0)

dmp_status dmp_test_open_authenticated_context(dmp_identity_table *table,
                                              const dmp_identity_context_config *config,
                                              dmp_identity_handle *out);

enum {
    MAX_SLOTS = 8,
    MAX_MSG = 48,
    MAX_MTU = 192,
    /* DIRECT-1-like result: 1024 bytes, 64-byte chunks, encoded MTU 263. */
    WIDE_MSG = 1024,
    WIDE_MTU = 320,
    MAX_NOTES = 32,
    TX_LOG = 48,
    Q_MS = 1000,
    RESP_MS = 50,
    JITTER_MS = 5,
    HORIZON_MS = 100000,
    RECEIPT_DELAY = 20,
    RECEIPT_LIMIT = 3,
    DEDUP_MS = 5000,
    REJECTION_MS = 5000,
    CACHE_MS = 500,
    RESULT_DL = 100000,
    CORR_MS = 200000,
    TOMB_MS = 300000
};

static const uint8_t PING[] = { 'p', 'i', 'n', 'g' };
static const uint8_t PONG[] = { 'p', 'o', 'n', 'g' };
static const uint8_t META1[] = { 0xA1, 0x5C };
static const uint8_t META2[] = { 0xA1, 0x5D };
static const uint8_t NONE_A_ID[] = {
    0x0b, 0x09, 0x01, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x0f, 0x01, 0x0a};
static const uint8_t NONE_B_CONTEXT[] = {
    0x0b, 0x09, 0x01, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x0f, 0x01, 0x0a};
static const uint8_t NONE_CRC[] = {0U, 0U, 0U, 0U};

typedef struct {
    int depth;
    int max_depth;
    int fail_status;
    int inline_complete;
    dmp_tx_outcome inline_outcome;
    int cancel_inline;
    dmp_tx_outcome cancel_outcome;
    int submits;
    int cancels;
    int pin_ok;
    struct {
        int used;
        int done;
        dmp_tx_token token;
        dmp_peer_handle peer;
        dmp_tx_complete_fn complete;
        void *owner;
        uint8_t frame[WIDE_MTU];
        size_t len;
        const uint8_t *borrowed;
        dmp_time_ms not_after;
    } hold[TX_LOG];
    int n;
} fake_tx;

typedef struct {
    int count;
    int overflow;
    int during_tx;
    int *depth;
    const uint8_t *expected_borrow;
    int borrowed_notices;
    dmp_reliability_notice items[MAX_NOTES];
    uint8_t bytes[MAX_NOTES][MAX_MSG];
} note_log;

typedef struct {
    int secured;
    int force_service;
    int descriptor;
    uint64_t pn;
    int calls;
    int probe_status;
    uint32_t default_service;
    dmp_core_limits limits;
    uint8_t ext[160];
    uint8_t trailer[16];
} enc_ctx;

typedef struct {
    dmp_reliability engine;
    dmp_admitted_profile profile;
    dmp_identity_slot ids[2];
    dmp_identity_table table;
    dmp_identity_handle handle;
    dmp_transport transport;
    fake_tx tx;
    enc_ctx enc;
    note_log notes;
    dmp_reliability_storage storage;
    dmp_reliability_sender_slot senders[MAX_SLOTS];
    uint8_t sender_payload[MAX_SLOTS * WIDE_MSG];
    dmp_reliability_result_slot results[MAX_SLOTS];
    uint8_t result_payload[MAX_SLOTS * WIDE_MSG];
    dmp_reliability_history_slot history[MAX_SLOTS];
    dmp_reliability_correlation_slot correlations[MAX_SLOTS];
    uint8_t history_metadata[MAX_SLOTS * DMP_RELIABILITY_METADATA_BYTES];
    uint8_t correlation_metadata[MAX_SLOTS * DMP_RELIABILITY_METADATA_BYTES];
    dmp_reliability_adapter_slot adapters[MAX_SLOTS];
    uint8_t frames[MAX_SLOTS * WIDE_MTU];
} node;

static node side_a;
static node side_b;

static dmp_bytes span(const void *data, size_t size)
{
    dmp_bytes bytes;
    bytes.data = (const uint8_t *)data;
    bytes.size = size;
    return bytes;
}

static dmp_message_origin origin_of(uint32_t id, uint64_t epoch)
{
    dmp_message_origin origin;
    memset(&origin, 0, sizeof origin);
    origin.namespace_id = 1U;
    origin.origin_id = id;
    origin.epoch = epoch;
    return origin;
}

static dmp_message_key origin_key(uint32_t id, uint64_t epoch, uint32_t seq)
{
    dmp_message_key key;
    key.origin = origin_of(id, epoch);
    key.seq = seq;
    return key;
}

static void fill_profile(dmp_admitted_profile *profile)
{
    memset(profile, 0, sizeof *profile);
    profile->security_mode = DMP_PROFILE_SECURITY_NONE;
    profile->namespace_id = 1U;
    profile->node_id[0] = 10U;
    profile->node_id[1] = 20U;
    profile->default_service = 1U;
    profile->service_id[0] = 1U;
    profile->service_id[1] = 2U;
    profile->peers = 1U;
    profile->operations_per_service = 2U;
    profile->assemblies_per_peer = 1U;
    /* Admission requires tombstones_per_peer >= assemblies_per_peer and
     * tombstone slots >= peers * that count. Reliability does not read them. */
    profile->assembly_tombstones_per_peer = 1U;
    profile->assembly_tombstone_slots = 1U;
    profile->sender_slots = 4U;
    profile->assembly_slots = 1U;
    profile->result_slots = 2U;
    profile->history_slots = 4U;
    profile->correlation_slots = 2U;
    profile->adapter_slots = 4U;
    profile->application_queue_slots = 2U;
    profile->control_slots = 2U;
    profile->message_bytes = MAX_MSG;
    profile->fragments = 2U;
    /* chunk_bytes must be below message_bytes for admission. Reliability does
     * not read chunk_bytes; adapter_slots 4 and control_slots 2 stay. */
    profile->chunk_bytes = MAX_MSG - 1U;
    profile->encoded_mtu = MAX_MTU;
    profile->forward_mtu = MAX_MTU;
    profile->return_mtu = MAX_MTU;
    profile->queue_ms = Q_MS;
    profile->response_timeout_ms = RESP_MS;
    profile->jitter_ms = JITTER_MS;
    profile->send_horizon_ms = HORIZON_MS;
    profile->receipt_delay_ms = RECEIPT_DELAY;
    profile->receipt_limit = RECEIPT_LIMIT;
    profile->dedup_ms = DEDUP_MS;
    profile->rejection_ms = REJECTION_MS;
    profile->result_cache_ms = CACHE_MS;
    profile->result_deadline_ms = RESULT_DL;
    profile->correlation_ms = CORR_MS;
    profile->tombstone_ms = TOMB_MS;
    profile->late_result_ms = 1000U;
}

static void add_uleb(uint8_t *data, size_t *n, size_t cap, uint32_t value)
{
    do {
        uint8_t byte = (uint8_t)(value & 0x7fU);
        value >>= 7U;
        if (value != 0U) {
            byte = (uint8_t)(byte | 0x80U);
        }
        if (*n < cap) {
            data[(*n)++] = byte;
        }
    } while (value != 0U);
}

static void add_u64le(uint8_t *data, size_t *n, size_t cap, uint64_t value)
{
    unsigned i;
    for (i = 0U; i < 8U; i++) {
        if (*n < cap) {
            data[(*n)++] = (uint8_t)(value & 0xffU);
        }
        value >>= 8U;
    }
}

static void add_tlv(uint8_t *data, size_t *n, size_t cap, uint32_t tag, const uint8_t *value,
                    size_t value_n)
{
    size_t i;
    add_uleb(data, n, cap, tag);
    add_uleb(data, n, cap, (uint32_t)value_n);
    for (i = 0U; i < value_n; i++) {
        if (*n < cap) {
            data[(*n)++] = value[i];
        }
    }
}

static dmp_status encode_frame(void *context, const dmp_reliability_logical *logical, dmp_buffer out,
                               size_t *written)
{
    enc_ctx *enc = context;
    dmp_frame_spec spec;
    uint8_t value[32];
    size_t value_n;
    size_t ext_n = 0U;
    uint32_t service;
    uint32_t crc;
    uint8_t crc_bytes[4] = {0U, 0U, 0U, 0U};

    if (enc == NULL || logical == NULL || written == NULL) {
        return DMP_INVALID_ARGUMENT;
    }
    /* NULL output is the admission size check. It must not count as a send.
     * DMP_OK means the exact non-FRAG frame fits; DMP_LIMIT_EXHAUSTED means
     * it does not. probe_status injects any other local failure. */
    if (out.data == NULL && enc->probe_status != 0) {
        *written = 0U;
        return (dmp_status)enc->probe_status;
    }
    if (out.data != NULL) {
        enc->calls++;
    }
    memset(&spec, 0, sizeof spec);
    spec.fields.type = (uint8_t)logical->type;
    spec.fields.options = DMP_OPT_SEQ;
    spec.fields.seq = logical->own.seq;
    if (logical->ack_req) {
        spec.fields.options = (uint8_t)(spec.fields.options | DMP_OPT_ACK_REQ);
    }
    if (enc->secured) {
        spec.fields.options = (uint8_t)(spec.fields.options | DMP_OPT_SECURITY);
        spec.fields.security.cipher = 1U;
        spec.fields.security.receive_cid = 1U;
        spec.fields.security.pn = out.data == NULL ? enc->pn : enc->pn++;
        if (out.data != NULL) {
            memset(enc->trailer, 0, sizeof enc->trailer);
            spec.trailer.data = enc->trailer;
        }
        spec.trailer.size = 16U;
    } else {
        spec.fields.options = (uint8_t)(spec.fields.options | DMP_OPT_INTEGRITY);
        spec.fields.integrity = 1U;
        spec.trailer.data = crc_bytes;
        spec.trailer.size = sizeof crc_bytes;
    }
    if (logical->has_reply_to) {
        value_n = 0U;
        if (enc->secured) {
            add_uleb(value, &value_n, sizeof value, logical->reply_to.seq);
        } else {
            add_uleb(value, &value_n, sizeof value, logical->reply_to.origin.namespace_id);
            add_uleb(value, &value_n, sizeof value, logical->reply_to.origin.origin_id);
            add_u64le(value, &value_n, sizeof value, logical->reply_to.origin.epoch);
            add_uleb(value, &value_n, sizeof value, logical->reply_to.seq);
        }
        add_tlv(enc->ext, &ext_n, sizeof enc->ext, 5U, value, value_n);
    }
    if (!enc->secured) {
        uint8_t context_value[16];
        uint8_t origin_value[5];
        size_t context_n = 0U;
        size_t origin_n = 0U;
        add_uleb(context_value, &context_n, sizeof context_value,
                 logical->own.origin.namespace_id);
        add_u64le(context_value, &context_n, sizeof context_value,
                  logical->own.origin.epoch);
        add_tlv(enc->ext, &ext_n, sizeof enc->ext, 11U, context_value, context_n);
        add_uleb(origin_value, &origin_n, sizeof origin_value,
                 logical->own.origin.origin_id);
        add_tlv(enc->ext, &ext_n, sizeof enc->ext, 15U, origin_value, origin_n);
    }
    service = enc->force_service != 0 ? (uint32_t)enc->force_service : logical->service_id;
    if (enc->force_service != 0 || (service != 0U && service != enc->default_service)) {
        value_n = 0U;
        add_uleb(value, &value_n, sizeof value, service);
        add_tlv(enc->ext, &ext_n, sizeof enc->ext, 17U, value, value_n);
    }
    if (logical->type == DMP_TYPE_ERR ||
        (logical->type == DMP_TYPE_RSP && logical->wire_status != 0U)) {
        value_n = 0U;
        add_uleb(value, &value_n, sizeof value, logical->wire_status);
        add_tlv(enc->ext, &ext_n, sizeof enc->ext, 21U, value, value_n);
    }
    if (ext_n != 0U) {
        spec.fields.options = (uint8_t)(spec.fields.options | DMP_OPT_EXT);
        spec.extensions.data = enc->ext;
        spec.extensions.size = ext_n;
    }
    if (enc->descriptor) {
        spec.fields.options = (uint8_t)(spec.fields.options | DMP_OPT_PAYLOAD_DESC);
        spec.fields.descriptor.flags = 0U;
        spec.fields.descriptor.codec = 7U;
    }
    if (logical->total_size != 0U) {
        spec.fields.options = (uint8_t)(spec.fields.options | DMP_OPT_FRAG);
        spec.fields.fragment.index = logical->fragment_index;
        spec.fields.fragment.chunk_size = logical->chunk_size;
        spec.fields.fragment.total_size = logical->total_size;
    }
    spec.payload = logical->payload;
    if (out.data == NULL) {
        uint8_t header[DMP_MAX_HEADER_BYTES];
        dmp_buffer header_buf;
        size_t header_len = 0U;
        *written = 0U;
        header_buf.data = header;
        header_buf.capacity = sizeof header;
        return dmp_core_encode_header(&spec, &enc->limits, header_buf, &header_len);
    }
    if (enc->secured) {
        return dmp_core_encode(&spec, &enc->limits, out, written);
    }
    {
        dmp_status status = dmp_core_encode(&spec, &enc->limits, out, written);
        if (status != DMP_OK) return status;
        if (*written < sizeof crc_bytes ||
            dmp_crc32c(span(out.data, *written - sizeof crc_bytes), &crc) != DMP_OK) {
            return DMP_INVALID_ARGUMENT;
        }
        crc_bytes[0] = (uint8_t)crc;
        crc_bytes[1] = (uint8_t)(crc >> 8U);
        crc_bytes[2] = (uint8_t)(crc >> 16U);
        crc_bytes[3] = (uint8_t)(crc >> 24U);
        return dmp_core_encode(&spec, &enc->limits, out, written);
    }
}

static dmp_status fake_submit(void *context, const dmp_tx_submission *submission)
{
    fake_tx *tx = context;
    if (tx == NULL || submission == NULL || submission->frame.size > WIDE_MTU) {
        return DMP_INVALID_ARGUMENT;
    }
    tx->depth++;
    if (tx->depth > tx->max_depth) {
        tx->max_depth = tx->depth;
    }
    if (tx->fail_status != 0) {
        tx->depth--;
        return (dmp_status)tx->fail_status;
    }
    if (tx->n >= TX_LOG) {
        tx->depth--;
        return DMP_BUSY;
    }
    tx->hold[tx->n].used = 1;
    tx->hold[tx->n].done = 0;
    tx->hold[tx->n].token = submission->token;
    tx->hold[tx->n].peer = submission->peer;
    tx->hold[tx->n].complete = submission->complete;
    tx->hold[tx->n].owner = submission->owner;
    tx->hold[tx->n].len = submission->frame.size;
    tx->hold[tx->n].borrowed = submission->frame.data;
    tx->hold[tx->n].not_after = submission->not_after;
    memcpy(tx->hold[tx->n].frame, submission->frame.data, submission->frame.size);
    tx->submits++;
    if (tx->inline_complete) {
        tx->pin_ok = memcmp(submission->frame.data, tx->hold[tx->n].frame, submission->frame.size) == 0;
        tx->hold[tx->n].done = 1;
        submission->complete(submission->owner, submission->token, tx->inline_outcome, 0U);
    }
    tx->n++;
    tx->depth--;
    return DMP_OK;
}

static dmp_status fake_cancel(void *context, dmp_tx_token token)
{
    fake_tx *tx = context;
    int i;
    tx->depth++;
    tx->cancels++;
    for (i = 0; i < tx->n; i++) {
        if (tx->hold[i].used && !tx->hold[i].done && tx->hold[i].token.slot == token.slot &&
            tx->hold[i].token.generation == token.generation) {
            if (tx->cancel_inline) {
                tx->hold[i].done = 1;
                tx->hold[i].complete(tx->hold[i].owner, tx->hold[i].token, tx->cancel_outcome, 0U);
            }
            break;
        }
    }
    tx->depth--;
    return DMP_OK;
}

static void on_notice(void *user, const dmp_reliability_notice *notice)
{
    note_log *log = user;
    dmp_reliability_notice copy;
    if (log->depth != NULL && *log->depth > 0) {
        log->during_tx++;
    }
    if (log->count >= MAX_NOTES) {
        log->overflow = 1;
        return;
    }
    copy = *notice;
    if (log->expected_borrow != NULL && notice->payload.size != 0U &&
        notice->payload.data == log->expected_borrow) {
        log->borrowed_notices++;
    }
    if (notice->payload.size > 0U && notice->payload.size <= MAX_MSG && notice->payload.data != NULL) {
        memcpy(log->bytes[log->count], notice->payload.data, notice->payload.size);
        copy.payload.data = log->bytes[log->count];
        copy.payload.size = notice->payload.size;
    } else {
        copy.payload.data = NULL;
        copy.payload.size = notice->payload.size;
    }
    log->items[log->count++] = copy;
}

static int event_count(const note_log *log, dmp_reliability_event event)
{
    int i;
    int count = 0;
    for (i = 0; i < log->count; i++) {
        if (log->items[i].event == event) {
            count++;
        }
    }
    return count;
}

static int prepare(node *n, int responder, int secured)
{
    dmp_identity_context_config config;
    dmp_message_origin local = origin_of(responder ? 20U : 10U, responder ? 9U : 7U);
    dmp_message_origin peer = origin_of(responder ? 10U : 20U, responder ? 7U : 9U);
    memset(n, 0, sizeof *n);
    fill_profile(&n->profile);
    n->profile.security_mode = secured ? DMP_PROFILE_SECURITY_SEC1 : DMP_PROFILE_SECURITY_NONE;
    {
        dmp_config in = n->profile;
        dmp_admitted_profile admitted;
        CHECK(dmp_config_admit(&in, &admitted) == DMP_OK);
        n->profile = admitted;
    }
    CHECK(dmp_identity_table_init(&n->table, n->ids, 2U) == DMP_OK);
    memset(&config, 0, sizeof config);
    config.local = local;
    config.peer = peer;
    config.security = 0U;
    if (secured) {
        CHECK(dmp_test_open_authenticated_context(&n->table, &config, &n->handle) == DMP_OK);
    } else {
        CHECK(dmp_identity_context_open(&n->table, &config, &n->handle) == DMP_OK);
    }
    n->tx.pin_ok = 1;
    n->notes.depth = &n->tx.depth;
    n->enc.pn = 1U;
    return 0;
}

static void bind_node(node *n)
{
    dmp_reliability_storage *storage = &n->storage;
    memset(storage, 0, sizeof *storage);
    n->transport.context = &n->tx;
    n->transport.submit = fake_submit;
    n->transport.cancel = fake_cancel;
    n->transport.caps.max_frame_bytes = n->profile.encoded_mtu;
    if (n->transport.caps.max_frame_bytes < n->profile.forward_mtu) {
        n->transport.caps.max_frame_bytes = n->profile.forward_mtu;
    }
    if (n->transport.caps.max_frame_bytes < n->profile.return_mtu) {
        n->transport.caps.max_frame_bytes = n->profile.return_mtu;
    }
    n->transport.caps.ownership = n->profile.tx_borrow ? DMP_TX_BORROW : DMP_TX_COPY;
    n->transport.caps.synchronous_completion = n->profile.synchronous_completion;
    n->enc.secured = n->ids[n->handle.slot].security == 1U;
    n->enc.default_service = n->profile.default_service;
    n->enc.limits.max_frame_bytes = n->profile.encoded_mtu;
    n->enc.limits.max_message_bytes = n->profile.message_bytes;
    n->enc.limits.max_fragments = 2U;
    storage->profile = &n->profile;
    storage->identity = &n->table;
    storage->context = n->handle;
    storage->transport = &n->transport;
    storage->encode = encode_frame;
    storage->encode_context = &n->enc;
    storage->notice = on_notice;
    storage->notice_user = &n->notes;
    storage->senders = n->senders;
    storage->sender_capacity = n->profile.sender_slots;
    storage->sender_payload = n->sender_payload;
    storage->sender_payload_capacity = (size_t)n->profile.sender_slots * n->profile.message_bytes;
    storage->results = n->results;
    storage->result_capacity = n->profile.result_slots;
    storage->result_payload = n->result_payload;
    storage->result_payload_capacity = (size_t)n->profile.result_slots * n->profile.message_bytes;
    storage->history = n->history;
    storage->history_capacity = n->profile.history_slots;
    storage->correlations = n->correlations;
    storage->correlation_capacity = n->profile.correlation_slots;
    storage->history_metadata = n->history_metadata;
    storage->history_metadata_capacity =
        (size_t)n->profile.history_slots * (size_t)DMP_RELIABILITY_METADATA_BYTES;
    storage->correlation_metadata = n->correlation_metadata;
    storage->correlation_metadata_capacity =
        (size_t)n->profile.correlation_slots * (size_t)DMP_RELIABILITY_METADATA_BYTES;
    storage->adapters = n->adapters;
    storage->adapter_capacity = n->profile.adapter_slots;
    storage->frames = n->frames;
    storage->frame_capacity = (size_t)n->profile.adapter_slots * n->profile.encoded_mtu;
}

static int boot(node *n, int responder, int secured)
{
    CHECK(prepare(n, responder, secured) == 0);
    bind_node(n);
    CHECK(dmp_reliability_init(&n->engine, &n->storage) == DMP_OK);
    CHECK(n->ids[n->handle.slot].retained == 1U);
    return 0;
}

static void finish_all(node *n, dmp_tx_outcome outcome, dmp_time_ms when)
{
    int i;
    for (i = 0; i < n->tx.n; i++) {
        if (n->tx.hold[i].used && !n->tx.hold[i].done) {
            n->tx.hold[i].done = 1;
            n->tx.depth++;
            n->tx.hold[i].complete(n->tx.hold[i].owner, n->tx.hold[i].token, outcome, when);
            n->tx.depth--;
        }
    }
}

static int parse_hold(const node *n, int index, dmp_frame_view *view)
{
    dmp_bytes input;
    dmp_core_limits limits;
    dmp_parse_result parsed;
    input.data = n->tx.hold[index].frame;
    input.size = n->tx.hold[index].len;
    limits.max_frame_bytes = n->profile.encoded_mtu;
    limits.max_message_bytes = n->profile.message_bytes;
    limits.max_fragments = n->profile.fragments < 2U ? 2U : n->profile.fragments;
    parsed = dmp_core_parse(input, &limits, view);
    return parsed.status == DMP_OK ? 0 : 1;
}

static int extension_value(const dmp_frame_view *frame, uint32_t id, dmp_bytes *value)
{
    size_t cursor = 0U;
    while (cursor < frame->extensions.size) {
        dmp_extension_view view;
        dmp_status status = dmp_extension_next(frame->extensions, &cursor, &view);
        if (status != DMP_OK) {
            return 1;
        }
        if ((view.tag >> 2) == id) {
            *value = view.value;
            return 0;
        }
    }
    return 1;
}

static int count_type(const node *n, uint8_t type)
{
    int i;
    int count = 0;
    for (i = 0; i < n->tx.n; i++) {
        dmp_frame_view view;
        if (parse_hold(n, i, &view) == 0 && view.fields.type == type) {
            count++;
        }
    }
    return count;
}

static int deliver_index(node *src, int index, node *dst, uint32_t service, dmp_bytes metadata,
                         dmp_bytes plaintext, dmp_time_ms now, dmp_status expect)
{
    dmp_frame_view view;
    dmp_reliability_input input;
    CHECK(parse_hold(src, index, &view) == 0);
    if (plaintext.data == NULL && plaintext.size == 0U) {
        plaintext = view.payload;
    }
    input.frame = &view;
    input.service_id = service;
    input.plaintext = plaintext;
    input.immutable_metadata = metadata;
    CHECK(dmp_reliability_on_rx(&dst->engine, &input, now) == expect);
    return 0;
}

static int test_init_and_close(void)
{
    dmp_reliability_handle stale;
    dmp_config config;
    dmp_admitted_profile admitted;
    dmp_peer_handle route = {0U, 1U};
    CHECK(prepare(&side_a, 0, 0) == 0);
    side_a.profile.sender_slots = 4U;
    bind_node(&side_a);
    side_a.storage.sender_capacity = 3U;
    CHECK(dmp_reliability_init(&side_a.engine, &side_a.storage) == DMP_INVALID_ARGUMENT);
    CHECK(side_a.ids[side_a.handle.slot].retained == 0U);
    CHECK(side_a.engine.initialized == 0U);

    CHECK(prepare(&side_a, 0, 0) == 0);
    config = side_a.profile;
    config.peers = 2U;
    config.assembly_slots = 2U;
    config.assembly_tombstone_slots = 2U;
    CHECK(dmp_config_admit(&config, &admitted) == DMP_OK);
    side_a.profile = admitted;
    bind_node(&side_a);
    CHECK(dmp_reliability_init(&side_a.engine, &side_a.storage) == DMP_OK);
    CHECK(side_a.ids[side_a.handle.slot].retained == 0U);
    CHECK(dmp_reliability_submit_req(&side_a.engine, 1U, span(PING, sizeof PING),
                                     0U, 0U, &stale) == DMP_INVALID_ARGUMENT);
    CHECK(dmp_reliability_select_route(&side_a.engine, route, side_a.handle) == DMP_OK);
    CHECK(dmp_reliability_close(&side_a.engine, 0U) == DMP_OK);

    CHECK(prepare(&side_a, 0, 0) == 0);
    bind_node(&side_a);
    side_a.storage.sender_capacity++;
    side_a.storage.sender_payload_capacity += side_a.profile.message_bytes;
    side_a.storage.result_capacity++;
    side_a.storage.result_payload_capacity += side_a.profile.message_bytes;
    side_a.storage.history_capacity++;
    side_a.storage.history_metadata_capacity += DMP_RELIABILITY_METADATA_BYTES;
    side_a.storage.correlation_capacity++;
    side_a.storage.correlation_metadata_capacity += DMP_RELIABILITY_METADATA_BYTES;
    side_a.storage.adapter_capacity++;
    side_a.storage.frame_capacity += side_a.profile.encoded_mtu;
    CHECK(dmp_reliability_init(&side_a.engine, &side_a.storage) == DMP_OK);
    CHECK(side_a.engine.storage.sender_capacity == side_a.profile.sender_slots);
    CHECK(side_a.engine.storage.result_capacity == side_a.profile.result_slots);
    CHECK(side_a.engine.storage.history_capacity == side_a.profile.history_slots);
    CHECK(side_a.engine.storage.correlation_capacity == side_a.profile.correlation_slots);
    CHECK(side_a.engine.storage.adapter_capacity == side_a.profile.adapter_slots);
    CHECK(dmp_reliability_close(&side_a.engine, 0U) == DMP_OK);

    CHECK(prepare(&side_a, 0, 0) == 0);
    side_a.profile.tx_borrow = true;
    bind_node(&side_a);
    side_a.transport.caps.ownership = DMP_TX_COPY;
    CHECK(dmp_reliability_init(&side_a.engine, &side_a.storage) == DMP_INVALID_ARGUMENT);
    CHECK(side_a.ids[side_a.handle.slot].retained == 0U);

    CHECK(prepare(&side_a, 0, 0) == 0);
    side_a.profile.control_slots = 0U;
    bind_node(&side_a);
    CHECK(dmp_reliability_init(&side_a.engine, &side_a.storage) == DMP_UNSUPPORTED);

    CHECK(prepare(&side_a, 0, 0) == 0);
    side_a.profile.control_slots = 2U;
    side_a.profile.adapter_slots = 2U;
    bind_node(&side_a);
    CHECK(dmp_reliability_init(&side_a.engine, &side_a.storage) == DMP_UNSUPPORTED);

    CHECK(prepare(&side_a, 0, 0) == 0);
    bind_node(&side_a);
    side_a.transport.caps.max_frame_bytes = 16U;
    CHECK(dmp_reliability_init(&side_a.engine, &side_a.storage) == DMP_INVALID_ARGUMENT);

    CHECK(boot(&side_a, 0, 0) == 0);
    CHECK(dmp_reliability_init(&side_a.engine, &side_a.storage) == DMP_INVALID_ARGUMENT);
    CHECK(side_a.ids[side_a.handle.slot].retained == 1U);
    CHECK(dmp_reliability_close(&side_a.engine, 0U) == DMP_OK);
    CHECK(side_a.ids[side_a.handle.slot].retained == 0U);
    CHECK(side_a.engine.initialized == 0U);

    CHECK(boot(&side_a, 0, 0) == 0);
    stale.slot = 9U;
    stale.generation = 99U;
    CHECK(dmp_reliability_submit_req(&side_a.engine, 1U, span(PING, sizeof PING), 1000U, JITTER_MS,
                                     &stale) == DMP_OK);
    CHECK(stale.slot == 0U);
    CHECK(stale.generation == 1U);
    CHECK(side_a.senders[0].own.seq == 0U);
    CHECK(side_a.senders[0].own.origin.origin_id == 10U);
    CHECK(side_a.senders[0].own.origin.epoch == 7U);
    CHECK(side_a.senders[0].own.origin.namespace_id == 1U);
    CHECK(side_a.senders[0].queue_deadline == 1000U + Q_MS);
    CHECK(side_a.senders[0].send_deadline == 1000U + HORIZON_MS);
    CHECK(side_a.senders[0].result_deadline == 1000U + RESULT_DL);
    CHECK(side_a.senders[0].retain_deadline == 1000U + TOMB_MS);
    CHECK(side_a.correlations[0].correlation_deadline == 1000U + CORR_MS);
    CHECK(side_a.correlations[0].tombstone_deadline == 1000U + TOMB_MS);
    CHECK(side_a.senders[0].phase == DMP_REL_PHASE_QUEUED);
    CHECK(dmp_reliability_close(&side_a.engine, 1000U) == DMP_BUSY);
    CHECK(side_a.ids[side_a.handle.slot].retained == 3U);
    CHECK(dmp_reliability_cancel(&side_a.engine, stale, 1000U) == DMP_OK);
    CHECK(event_count(&side_a.notes, DMP_REL_EVENT_LOCAL_UNSENT) == 1);
    CHECK(side_a.tx.submits == 0);
    CHECK(dmp_reliability_close(&side_a.engine, 1000U) == DMP_BUSY);
    CHECK(dmp_reliability_poll(&side_a.engine, 1000U + TOMB_MS) == DMP_OK);
    CHECK(side_a.correlations[0].live == 0U);
    CHECK(dmp_reliability_close(&side_a.engine, 1000U + TOMB_MS) == DMP_OK);
    CHECK(side_a.ids[side_a.handle.slot].retained == 0U);
    CHECK(side_a.notes.during_tx == 0);
    return 0;
}

static int test_quota_and_validation(void)
{
    dmp_reliability_handle first;
    dmp_reliability_handle second;
    uint8_t saved[sizeof PING];
    dmp_time_ms deadline;
    CHECK(boot(&side_a, 0, 0) == 0);
    second.slot = 4U;
    second.generation = 8U;
    CHECK(dmp_reliability_submit_req(&side_a.engine, 0U, span(PING, sizeof PING), 0U, 0U, &second) ==
          DMP_OK);
    CHECK(second.slot == 0U && second.generation != 0U);
    CHECK(dmp_reliability_cancel(&side_a.engine, second, 0U) == DMP_OK);
    second.slot = 4U;
    second.generation = 8U;
    CHECK(dmp_reliability_submit_req(&side_a.engine, 3U, span(PING, sizeof PING), 0U, 0U, &second) ==
          DMP_INVALID_ARGUMENT);
    CHECK(dmp_reliability_submit_req(&side_a.engine, 1U, span(PING, sizeof PING), 0U, JITTER_MS + 1U,
                                     &second) == DMP_INVALID_ARGUMENT);
    CHECK(second.slot == 4U && second.generation == 8U);
    CHECK(side_a.senders[0].live == 0U);

    CHECK(prepare(&side_a, 0, 0) == 0);
    side_a.profile.sender_slots = 1U;
    side_a.profile.application_queue_slots = 4U;
    side_a.profile.operations_per_service = 4U;
    side_a.profile.correlation_slots = 2U;
    bind_node(&side_a);
    CHECK(dmp_reliability_init(&side_a.engine, &side_a.storage) == DMP_OK);
    CHECK(dmp_reliability_submit_req(&side_a.engine, 1U, span(PING, sizeof PING), 50U, 1U, &first) ==
          DMP_OK);
    memcpy(saved, side_a.sender_payload, sizeof PING);
    deadline = side_a.correlations[0].correlation_deadline;
    second.slot = 4U;
    second.generation = 8U;
    CHECK(dmp_reliability_submit_req(&side_a.engine, 1U, span(PONG, sizeof PONG), 50U, 1U, &second) ==
          DMP_QUOTA_EXHAUSTED);
    CHECK(second.slot == 4U && second.generation == 8U);
    CHECK(side_a.senders[0].live == 1U);
    CHECK(memcmp(side_a.sender_payload, saved, sizeof PING) == 0);
    CHECK(side_a.correlations[0].correlation_deadline == deadline);
    CHECK(side_a.correlations[0].live == 1U);

    CHECK(prepare(&side_a, 0, 0) == 0);
    side_a.profile.application_queue_slots = 1U;
    side_a.profile.operations_per_service = 2U;
    bind_node(&side_a);
    CHECK(dmp_reliability_init(&side_a.engine, &side_a.storage) == DMP_OK);
    CHECK(dmp_reliability_submit_req(&side_a.engine, 1U, span(PING, sizeof PING), 0U, 0U, &first) ==
          DMP_OK);
    second.slot = 3U;
    second.generation = 5U;
    CHECK(dmp_reliability_submit_req(&side_a.engine, 2U, span(PONG, sizeof PONG), 0U, 0U, &second) ==
          DMP_BUSY);
    CHECK(second.slot == 3U && second.generation == 5U);
    CHECK(side_a.senders[0].live == 1U);
    CHECK(side_a.senders[0].payload_len == sizeof PING);
    CHECK(side_a.senders[1].live == 0U);

    CHECK(prepare(&side_a, 0, 0) == 0);
    side_a.profile.operations_per_service = 1U;
    bind_node(&side_a);
    CHECK(dmp_reliability_init(&side_a.engine, &side_a.storage) == DMP_OK);
    CHECK(dmp_reliability_submit_req(&side_a.engine, 1U, span(PING, sizeof PING), 0U, 0U, &first) ==
          DMP_OK);
    CHECK(dmp_reliability_submit_req(&side_a.engine, 1U, span(PONG, sizeof PONG), 0U, 0U, &second) ==
          DMP_BUSY);
    CHECK(side_a.senders[0].generation == first.generation);
    CHECK(side_a.correlations[1].live == 0U);

    /* Correlation exhaustion is independent of the sender and per-service
     * gates: a second service cannot consume or alter the first operation. */
    CHECK(prepare(&side_a, 0, 0) == 0);
    side_a.profile.sender_slots = 2U;
    side_a.profile.application_queue_slots = 2U;
    side_a.profile.operations_per_service = 1U;
    side_a.profile.correlation_slots = 1U;
    bind_node(&side_a);
    CHECK(dmp_reliability_init(&side_a.engine, &side_a.storage) == DMP_OK);
    CHECK(dmp_reliability_submit_req(&side_a.engine, 1U, span(PING, sizeof PING), 20U, 1U,
                                     &first) == DMP_OK);
    memcpy(saved, side_a.sender_payload, sizeof PING);
    deadline = side_a.correlations[0].correlation_deadline;
    second.slot = 4U;
    second.generation = 8U;
    CHECK(dmp_reliability_submit_req(&side_a.engine, 2U, span(PONG, sizeof PONG), 20U, 1U,
                                     &second) == DMP_QUOTA_EXHAUSTED);
    CHECK(second.slot == 4U && second.generation == 8U);
    CHECK(side_a.senders[first.slot].live == 1U);
    CHECK(side_a.senders[first.slot].service_id == 1U);
    CHECK(memcmp(side_a.sender_payload, saved, sizeof PING) == 0);
    CHECK(side_a.correlations[0].live == 1U);
    CHECK(side_a.correlations[0].correlation_deadline == deadline);
    CHECK(side_a.correlations[1].live == 0U);
    return 0;
}

static int submit_and_air(node *n, uint32_t service, dmp_bytes payload, dmp_time_ms now,
                          dmp_reliability_handle *out)
{
    int before = n->tx.n;
    CHECK(dmp_reliability_submit_req(&n->engine, service, payload, now, JITTER_MS, out) == DMP_OK);
    CHECK(dmp_reliability_poll(&n->engine, now) == DMP_OK);
    CHECK(n->tx.n == before + 1);
    finish_all(n, DMP_TX_TRANSMITTED, now);
    CHECK(dmp_reliability_poll(&n->engine, now) == DMP_OK);
    CHECK(n->senders[out->slot].possibly_sent == 1U);
    CHECK(n->senders[out->slot].phase == DMP_REL_PHASE_AWAIT_RECEIPT);
    return 0;
}

static int test_substitution_and_identity(void)
{
    dmp_reliability_handle req;
    dmp_frame_view view;
    dmp_bytes reply;
    dmp_message_key resolved;
    uint8_t expect_reply[11];
    size_t expect_n = 0U;
    CHECK(boot(&side_a, 0, 0) == 0);
    CHECK(boot(&side_b, 1, 0) == 0);
    CHECK(submit_and_air(&side_a, 1U, span(PING, sizeof PING), 0U, &req) == 0);
    CHECK(parse_hold(&side_a, 0, &view) == 0);
    CHECK(view.fields.type == DMP_TYPE_REQ);
    CHECK((view.fields.options & DMP_OPT_ACK_REQ) != 0U);
    CHECK(view.fields.seq == 0U);
    CHECK(extension_value(&view, 4U, &reply) != 0);
    CHECK(deliver_index(&side_a, 0, &side_b, 1U, span(META1, sizeof META1), span(NULL, 0), 0U,
                        DMP_OK) == 0);
    CHECK(event_count(&side_b.notes, DMP_REL_EVENT_REQUEST_ACCEPTED) == 1);
    CHECK(side_b.notes.items[0].payload.size == sizeof PING);
    CHECK(memcmp(side_b.notes.items[0].payload.data, PING, sizeof PING) == 0);
    CHECK(side_b.notes.items[0].key.origin.origin_id == 10U);
    CHECK(side_b.notes.items[0].key.seq == 0U);
    CHECK(side_b.history[0].deadline == DEDUP_MS);
    CHECK(side_b.history[0].destination.origin_id == 20U);
    CHECK(dmp_reliability_complete(&side_b.engine, side_b.notes.items[0].handle, false, 0U,
                                   span(PONG, sizeof PONG), 10U) == DMP_OK);
    CHECK(side_b.results[0].deadline == 10U + CACHE_MS);
    CHECK(dmp_reliability_poll(&side_b.engine, 10U) == DMP_OK);
    CHECK(count_type(&side_b, DMP_TYPE_ACK) == 0);
    CHECK(count_type(&side_b, DMP_TYPE_RSP) == 1);
    CHECK(parse_hold(&side_b, 0, &view) == 0);
    CHECK(view.fields.seq == 0U);
    CHECK((view.fields.options & DMP_OPT_ACK_REQ) != 0U);
    CHECK(extension_value(&view, 1U, &reply) == 0);
    add_uleb(expect_reply, &expect_n, sizeof expect_reply, 1U);
    add_uleb(expect_reply, &expect_n, sizeof expect_reply, 10U);
    add_u64le(expect_reply, &expect_n, sizeof expect_reply, 7U);
    add_uleb(expect_reply, &expect_n, sizeof expect_reply, 0U);
    CHECK(reply.size == expect_n);
    CHECK(memcmp(reply.data, expect_reply, expect_n) == 0);
    CHECK(dmp_identity_reply_to(&view, &side_a.table, side_a.handle, 10U, &resolved) == DMP_OK);
    CHECK(resolved.origin.origin_id == 10U);
    CHECK(resolved.origin.epoch == 7U);
    CHECK(resolved.seq == 0U);
    finish_all(&side_b, DMP_TX_TRANSMITTED, 10U);
    CHECK(dmp_reliability_poll(&side_b.engine, 10U) == DMP_OK);
    CHECK(deliver_index(&side_b, 0, &side_a, 1U, span(META1, sizeof META1), span(NULL, 0), 10U,
                        DMP_OK) == 0);
    CHECK(event_count(&side_a.notes, DMP_REL_EVENT_RECEIPT) == 0);
    CHECK(event_count(&side_a.notes, DMP_REL_EVENT_RESULT) == 1);
    CHECK(side_a.notes.items[0].payload.size == sizeof PONG);
    CHECK(memcmp(side_a.notes.items[0].payload.data, PONG, sizeof PONG) == 0);
    CHECK(side_a.notes.items[0].key.origin.origin_id == 20U);
    CHECK(side_a.notes.items[0].key.seq == 0U);
    CHECK(side_a.notes.items[0].handle.slot == req.slot);
    CHECK(count_type(&side_a, DMP_TYPE_ACK) == 1);
    CHECK(parse_hold(&side_a, 1, &view) == 0);
    CHECK(view.fields.seq == 1U);
    CHECK(extension_value(&view, 1U, &reply) == 0);
    expect_n = 0U;
    add_uleb(expect_reply, &expect_n, sizeof expect_reply, 1U);
    add_uleb(expect_reply, &expect_n, sizeof expect_reply, 20U);
    add_u64le(expect_reply, &expect_n, sizeof expect_reply, 9U);
    add_uleb(expect_reply, &expect_n, sizeof expect_reply, 0U);
    CHECK(reply.size == expect_n);
    CHECK(memcmp(reply.data, expect_reply, expect_n) == 0);
    CHECK(side_a.notes.during_tx == 0);
    return 0;
}

static int test_receipt_loss_and_retry(void)
{
    dmp_reliability_handle req;
    dmp_time_ms history_deadline;
    int encodes;
    int accepted;
    CHECK(boot(&side_a, 0, 0) == 0);
    CHECK(boot(&side_b, 1, 0) == 0);
    CHECK(submit_and_air(&side_a, 1U, span(PING, sizeof PING), 0U, &req) == 0);
    CHECK(side_a.senders[0].receipt_deadline == RESP_MS);
    CHECK(side_a.senders[0].next_attempt == RESP_MS + JITTER_MS);
    CHECK(deliver_index(&side_a, 0, &side_b, 1U, span(META1, sizeof META1), span(NULL, 0), 0U,
                        DMP_OK) == 0);
    history_deadline = side_b.history[0].deadline;
    CHECK(dmp_reliability_poll(&side_b.engine, RECEIPT_DELAY) == DMP_OK);
    CHECK(count_type(&side_b, DMP_TYPE_ACK) == 1);
    CHECK(dmp_reliability_poll(&side_a.engine, RESP_MS + JITTER_MS - 1U) == DMP_OK);
    CHECK(side_a.enc.calls == 1);
    encodes = side_a.enc.calls;
    CHECK(dmp_reliability_poll(&side_a.engine, RESP_MS + JITTER_MS) == DMP_OK);
    CHECK(side_a.enc.calls == encodes + 1);
    CHECK(side_a.tx.n >= 2);
    {
        dmp_frame_view first;
        dmp_frame_view second;
        CHECK(parse_hold(&side_a, 0, &first) == 0);
        CHECK(parse_hold(&side_a, side_a.tx.n - 1, &second) == 0);
        CHECK(first.fields.seq == 0U);
        CHECK(second.fields.seq == 0U);
        CHECK(first.fields.type == DMP_TYPE_REQ);
        CHECK(second.fields.type == DMP_TYPE_REQ);
    }
    finish_all(&side_a, DMP_TX_TRANSMITTED, RESP_MS + JITTER_MS);
    CHECK(dmp_reliability_poll(&side_a.engine, RESP_MS + JITTER_MS) == DMP_OK);
    accepted = event_count(&side_b.notes, DMP_REL_EVENT_REQUEST_ACCEPTED);
    CHECK(deliver_index(&side_a, side_a.tx.n - 1, &side_b, 1U, span(META1, sizeof META1), span(NULL, 0),
                        RESP_MS + JITTER_MS, DMP_OK) == 0);
    CHECK(event_count(&side_b.notes, DMP_REL_EVENT_REQUEST_ACCEPTED) == accepted);
    CHECK(side_b.history[0].deadline == history_deadline);
    CHECK(side_b.tx.n >= 2);
    {
        dmp_frame_view first;
        dmp_frame_view ack;
        CHECK(parse_hold(&side_b, 0, &first) == 0);
        CHECK(parse_hold(&side_b, side_b.tx.n - 1, &ack) == 0);
        CHECK(ack.fields.type == DMP_TYPE_ACK);
        CHECK(ack.fields.seq == first.fields.seq);
    }
    finish_all(&side_b, DMP_TX_TRANSMITTED, RECEIPT_DELAY);
    CHECK(deliver_index(&side_b, 0, &side_a, 1U, span(META1, sizeof META1), span(NULL, 0),
                        RESP_MS + JITTER_MS, DMP_OK) == 0);
    CHECK(event_count(&side_a.notes, DMP_REL_EVENT_RECEIPT) == 1);
    CHECK(event_count(&side_a.notes, DMP_REL_EVENT_RESULT) == 0);
    CHECK(side_a.senders[req.slot].phase == DMP_REL_PHASE_AWAIT_RESULT);
    encodes = side_a.enc.calls;
    CHECK(dmp_reliability_poll(&side_a.engine, RESP_MS + JITTER_MS + 1000U) == DMP_OK);
    CHECK(side_a.enc.calls == encodes);
    CHECK(dmp_reliability_complete(&side_b.engine, side_b.notes.items[0].handle, false, 0U,
                                   span(PONG, sizeof PONG), RECEIPT_DELAY + 5U) == DMP_OK);
    CHECK(dmp_reliability_poll(&side_b.engine, RECEIPT_DELAY + 5U) == DMP_OK);
    {
        int i;
        int rsp = -1;
        for (i = 0; i < side_b.tx.n; i++) {
            dmp_frame_view view;
            CHECK(parse_hold(&side_b, i, &view) == 0);
            if (view.fields.type == DMP_TYPE_RSP) {
                rsp = i;
                CHECK((view.fields.options & DMP_OPT_ACK_REQ) != 0U);
                CHECK(view.fields.seq != 0U);
            }
        }
        CHECK(rsp >= 0);
        finish_all(&side_b, DMP_TX_TRANSMITTED, RECEIPT_DELAY + 5U);
        CHECK(dmp_reliability_poll(&side_b.engine, RECEIPT_DELAY + 5U) == DMP_OK);
        CHECK(deliver_index(&side_b, rsp, &side_a, 1U, span(META1, sizeof META1), span(NULL, 0),
                            RECEIPT_DELAY + 5U, DMP_OK) == 0);
        {
            dmp_frame_view first;
            dmp_frame_view repeat;
            CHECK(parse_hold(&side_a, side_a.tx.n - 1, &first) == 0);
            CHECK(deliver_index(&side_b, rsp, &side_a, 1U, span(META1, sizeof META1),
                                span(NULL, 0), RECEIPT_DELAY + 6U, DMP_OK) == 0);
            CHECK(parse_hold(&side_a, side_a.tx.n - 1, &repeat) == 0);
            CHECK(repeat.fields.type == DMP_TYPE_ACK && repeat.fields.seq == first.fields.seq);
        }
    }
    CHECK(event_count(&side_a.notes, DMP_REL_EVENT_RESULT) == 1);
    CHECK(event_count(&side_a.notes, DMP_REL_EVENT_RECEIPT) == 1);
    return 0;
}

static int test_duplicate_metadata_and_service(void)
{
    dmp_reliability_handle req;
    dmp_frame_view view;
    dmp_frame_view ack_view;
    dmp_message_key original_key;
    dmp_message_key reply_key;
    dmp_reliability_input input;
    uint8_t mutated[MAX_MTU];
    dmp_bytes meta = span(META1, sizeof META1);
    dmp_bytes reply;
    uint8_t expect_reply[32];
    size_t expect_n = 0U;
    dmp_time_ms deadline;
    enc_ctx craft;
    dmp_reliability_logical logical;
    uint8_t raw[MAX_MTU];
    size_t written = 0U;
    dmp_buffer out;
    CHECK(boot(&side_a, 0, 0) == 0);
    CHECK(boot(&side_b, 1, 0) == 0);
    CHECK(submit_and_air(&side_a, 2U, span(PING, sizeof PING), 0U, &req) == 0);
    CHECK(parse_hold(&side_a, 0, &view) == 0);
    CHECK(dmp_identity_source_key(&view, &side_b.table, side_b.handle, 0U, &original_key) == DMP_OK);
    CHECK(original_key.origin.namespace_id == 1U);
    CHECK(original_key.origin.origin_id == 10U);
    CHECK(original_key.origin.epoch == 7U);
    CHECK(original_key.seq == 0U);
    CHECK(extension_value(&view, 4U, &meta) == 0);
    CHECK(meta.size == 1U && meta.data[0] == 2U);
    CHECK(deliver_index(&side_a, 0, &side_b, 2U, span(META1, sizeof META1), span(NULL, 0), 0U,
                        DMP_OK) == 0);
    deadline = side_b.history[0].deadline;
    memcpy(mutated, side_a.tx.hold[0].frame, side_a.tx.hold[0].len);
    CHECK(parse_hold(&side_a, 0, &view) == 0);
    CHECK(view.payload.size == sizeof PING);
    memcpy(mutated + (view.payload.data - side_a.tx.hold[0].frame), PONG, sizeof PONG);
    {
        dmp_bytes bytes = span(mutated, side_a.tx.hold[0].len);
        dmp_core_limits limits = side_b.enc.limits;
        dmp_parse_result parsed = dmp_core_parse(bytes, &limits, &view);
        CHECK(parsed.status == DMP_OK);
        input.frame = &view;
        input.service_id = 2U;
        input.plaintext = view.payload;
        input.immutable_metadata = span(META1, sizeof META1);
        CHECK(dmp_reliability_on_rx(&side_b.engine, &input, 10U) == DMP_OK);
    }
    CHECK(event_count(&side_b.notes, DMP_REL_EVENT_REQUEST_ACCEPTED) == 1);
    CHECK(side_b.history[0].deadline == deadline);
    CHECK(side_b.tx.n == 1);
    CHECK(parse_hold(&side_b, 0, &ack_view) == 0);
    CHECK(ack_view.fields.type == DMP_TYPE_ACK);
    CHECK(extension_value(&ack_view, 1U, &reply) == 0);
    add_uleb(expect_reply, &expect_n, sizeof expect_reply, original_key.origin.namespace_id);
    add_uleb(expect_reply, &expect_n, sizeof expect_reply, original_key.origin.origin_id);
    add_u64le(expect_reply, &expect_n, sizeof expect_reply, original_key.origin.epoch);
    add_uleb(expect_reply, &expect_n, sizeof expect_reply, original_key.seq);
    CHECK(reply.size == expect_n);
    CHECK(memcmp(reply.data, expect_reply, expect_n) == 0);
    CHECK(dmp_identity_reply_to(&ack_view, &side_a.table, side_a.handle, 10U, &reply_key) == DMP_OK);
    CHECK(reply_key.origin.namespace_id == original_key.origin.namespace_id);
    CHECK(reply_key.origin.origin_id == original_key.origin.origin_id);
    CHECK(reply_key.origin.epoch == original_key.origin.epoch);
    CHECK(reply_key.seq == original_key.seq);
    input.immutable_metadata = span(META2, sizeof META2);
    CHECK(dmp_reliability_on_rx(&side_b.engine, &input, 11U) == DMP_MALFORMED);
    CHECK(event_count(&side_b.notes, DMP_REL_EVENT_REQUEST_ACCEPTED) == 1);
    CHECK(side_b.history[0].deadline == deadline);

    memset(&craft, 0, sizeof craft);
    craft.default_service = 1U;
    craft.limits = side_a.enc.limits;
    craft.pn = 1U;
    craft.descriptor = 1;
    memset(&logical, 0, sizeof logical);
    logical.type = DMP_TYPE_REQ;
    logical.service_id = 2U;
    logical.own = side_a.senders[0].own;
    logical.ack_req = true;
    logical.payload = span(PING, sizeof PING);
    out.data = raw;
    out.capacity = sizeof raw;
    CHECK(encode_frame(&craft, &logical, out, &written) == DMP_OK);
    {
        dmp_bytes bytes = span(raw, written);
        dmp_parse_result parsed = dmp_core_parse(bytes, &craft.limits, &view);
        CHECK(parsed.status == DMP_OK);
        input.frame = &view;
        input.service_id = 2U;
        input.plaintext = span(PING, sizeof PING);
        input.immutable_metadata = span(META1, sizeof META1);
        CHECK(dmp_reliability_on_rx(&side_b.engine, &input, 12U) == DMP_MALFORMED);
    }
    CHECK(side_b.history[0].deadline == deadline);
    CHECK(event_count(&side_b.notes, DMP_REL_EVENT_REQUEST_ACCEPTED) == 1);

    craft.descriptor = 0;
    craft.force_service = 1;
    logical.service_id = 1U;
    logical.own.seq = 9U;
    CHECK(encode_frame(&craft, &logical, out, &written) == DMP_OK);
    {
        dmp_bytes bytes = span(raw, written);
        dmp_parse_result parsed = dmp_core_parse(bytes, &craft.limits, &view);
        CHECK(parsed.status == DMP_OK);
        input.frame = &view;
        input.service_id = 1U;
        input.plaintext = span(PING, sizeof PING);
        CHECK(dmp_reliability_on_rx(&side_b.engine, &input, 13U) == DMP_MALFORMED);
    }
    CHECK(event_count(&side_b.notes, DMP_REL_EVENT_REQUEST_ACCEPTED) == 1);

    memset(&view, 0, sizeof view);
    view.fields.type = DMP_TYPE_DATA;
    view.fields.options = (uint8_t)(DMP_OPT_SEQ | DMP_OPT_EXT | DMP_OPT_INTEGRITY);
    view.fields.integrity = 1U;
    view.extensions = span(NONE_A_ID, sizeof NONE_A_ID);
    view.trailer = span(NONE_CRC, sizeof NONE_CRC);
    input.frame = &view;
    CHECK(dmp_reliability_on_rx(&side_b.engine, &input, 14U) == DMP_UNSUPPORTED);
    view.fields.type = DMP_TYPE_REQ;
    view.fields.options = (uint8_t)(DMP_OPT_FRAG | DMP_OPT_ACK_REQ | DMP_OPT_SEQ |
                                    DMP_OPT_EXT | DMP_OPT_INTEGRITY);
    CHECK(dmp_reliability_on_rx(&side_b.engine, &input, 14U) == DMP_MALFORMED);
    view.fields.options = (uint8_t)(DMP_OPT_SEQ | DMP_OPT_EXT | DMP_OPT_INTEGRITY);
    CHECK(dmp_reliability_on_rx(&side_b.engine, &input, 14U) == DMP_MALFORMED);
    view.fields.options = (uint8_t)(DMP_OPT_ACK_REQ | DMP_OPT_SEQ |
                                    DMP_OPT_EXT | DMP_OPT_INTEGRITY);
    view.extensions = span(NONE_B_CONTEXT, sizeof NONE_B_CONTEXT);
    view.trailer = span(NONE_CRC, sizeof NONE_CRC);
    input.frame = &view;
    CHECK(dmp_reliability_on_rx(&side_b.engine, &input, 14U) == DMP_MALFORMED);
    CHECK(dmp_reliability_reject_req(&side_b.engine, &input, 4U, 14U) == DMP_MALFORMED);
    CHECK(side_b.history[1].live == 0U);
    return 0;
}

static int test_rejection_and_status(void)
{
    dmp_reliability_handle req;
    dmp_frame_view view;
    dmp_time_ms deadline;
    int err_frames;
    uint32_t first_seq = 0U;
    uint32_t second_seq = 0U;
    enc_ctx craft;
    dmp_reliability_logical logical;
    uint8_t raw[MAX_MTU];
    size_t written = 0U;
    dmp_buffer out;
    uint8_t ext[64];
    size_t ext_n;
    uint8_t value[24];
    size_t value_n;
    CHECK(boot(&side_a, 0, 0) == 0);
    CHECK(boot(&side_b, 1, 0) == 0);
    CHECK(submit_and_air(&side_a, 1U, span(PING, sizeof PING), 0U, &req) == 0);
    CHECK(deliver_index(&side_a, 0, &side_b, 1U, span(META1, sizeof META1), span(NULL, 0), 0U,
                        DMP_OK) == 0);
    CHECK(dmp_reliability_reject_req(&side_b.engine, NULL, 8U, 0U) == DMP_INVALID_ARGUMENT);
    {
        dmp_reliability_input input;
        dmp_frame_view held;
        CHECK(parse_hold(&side_a, 0, &held) == 0);
        input.frame = &held;
        input.service_id = 1U;
        input.plaintext = span(PING, sizeof PING);
        input.immutable_metadata = span(META1, sizeof META1);
        CHECK(dmp_reliability_reject_req(&side_b.engine, &input, 8U, 1U) == DMP_INVALID_ARGUMENT);
        CHECK(dmp_reliability_reject_req(&side_b.engine, &input, 64U, 1U) == DMP_INVALID_ARGUMENT);
        CHECK(side_b.history[0].decision == 0U);
        CHECK(dmp_reliability_reject_req(&side_b.engine, &input, 7U, 1U) == DMP_DUPLICATE);
        CHECK(side_b.history[0].deadline == DEDUP_MS);
    }
    CHECK(dmp_reliability_complete(&side_b.engine, side_b.notes.items[0].handle, true, 64U,
                                   span(PONG, sizeof PONG), 30U) == DMP_OK);
    CHECK(dmp_reliability_poll(&side_b.engine, 30U) == DMP_OK);
    {
        int i;
        int err = -1;
        for (i = 0; i < side_b.tx.n; i++) {
            CHECK(parse_hold(&side_b, i, &view) == 0);
            if (view.fields.type == DMP_TYPE_ERR) {
                err = i;
                CHECK((view.fields.options & DMP_OPT_ACK_REQ) != 0U);
                CHECK(view.fields.seq != 0U || count_type(&side_b, DMP_TYPE_ACK) == 0);
            }
        }
        CHECK(err >= 0);
        finish_all(&side_b, DMP_TX_TRANSMITTED, 30U);
        CHECK(dmp_reliability_poll(&side_b.engine, 30U) == DMP_OK);
        CHECK(deliver_index(&side_b, err, &side_a, 1U, span(META1, sizeof META1), span(NULL, 0), 30U,
                            DMP_OK) == 0);
    }
    CHECK(event_count(&side_a.notes, DMP_REL_EVENT_APPLICATION_ERROR) == 1);
    CHECK(event_count(&side_a.notes, DMP_REL_EVENT_RESULT) == 0);
    CHECK(side_a.notes.items[0].wire_status == 64U);
    CHECK(side_a.notes.items[0].handle.generation == req.generation);
    CHECK(side_a.notes.items[0].payload.size == sizeof PONG);
    CHECK(event_count(&side_a.notes, DMP_REL_EVENT_REJECTED) == 0);
    CHECK(count_type(&side_a, DMP_TYPE_ACK) == 1);

    CHECK(boot(&side_a, 0, 0) == 0);
    CHECK(boot(&side_b, 1, 0) == 0);
    CHECK(submit_and_air(&side_a, 1U, span(PING, sizeof PING), 0U, &req) == 0);
    {
        dmp_reliability_input input;
        dmp_frame_view held;
        CHECK(parse_hold(&side_a, 0, &held) == 0);
        input.frame = &held;
        input.service_id = 1U;
        input.plaintext = span(PING, sizeof PING);
        input.immutable_metadata = span(META1, sizeof META1);
        CHECK(dmp_reliability_reject_req(&side_b.engine, &input, 4U, 0U) == DMP_OK);
    }
    CHECK(event_count(&side_b.notes, DMP_REL_EVENT_REQUEST_ACCEPTED) == 0);
    CHECK(side_b.results[0].live == 0U);
    deadline = side_b.history[0].deadline;
    CHECK(deadline == REJECTION_MS);
    CHECK(dmp_reliability_poll(&side_b.engine, 0U) == DMP_OK);
    CHECK(count_type(&side_b, DMP_TYPE_ERR) == 1);
    CHECK(parse_hold(&side_b, 0, &view) == 0);
    CHECK((view.fields.options & DMP_OPT_ACK_REQ) == 0U);
    first_seq = view.fields.seq;
    finish_all(&side_b, DMP_TX_TRANSMITTED, 0U);
    CHECK(dmp_reliability_poll(&side_b.engine, 0U) == DMP_OK);
    CHECK(dmp_reliability_poll(&side_a.engine, RESP_MS + JITTER_MS) == DMP_OK);
    finish_all(&side_a, DMP_TX_TRANSMITTED, RESP_MS + JITTER_MS);
    CHECK(dmp_reliability_poll(&side_a.engine, RESP_MS + JITTER_MS) == DMP_OK);
    err_frames = side_b.tx.n;
    CHECK(deliver_index(&side_a, side_a.tx.n - 1, &side_b, 1U, span(META1, sizeof META1), span(NULL, 0),
                        RESP_MS + JITTER_MS, DMP_OK) == 0);
    CHECK(side_b.history[0].deadline == deadline);
    CHECK(event_count(&side_b.notes, DMP_REL_EVENT_REQUEST_ACCEPTED) == 0);
    CHECK(dmp_reliability_poll(&side_b.engine, RESP_MS + JITTER_MS) == DMP_OK);
    CHECK(side_b.tx.n > err_frames);
    CHECK(parse_hold(&side_b, side_b.tx.n - 1, &view) == 0);
    CHECK(view.fields.type == DMP_TYPE_ERR);
    CHECK((view.fields.options & DMP_OPT_ACK_REQ) == 0U);
    second_seq = view.fields.seq;
    CHECK(second_seq != first_seq);
    finish_all(&side_b, DMP_TX_TRANSMITTED, RESP_MS + JITTER_MS);
    CHECK(deliver_index(&side_b, side_b.tx.n - 1, &side_a, 1U, span(META1, sizeof META1), span(NULL, 0),
                        RESP_MS + JITTER_MS, DMP_OK) == 0);
    CHECK(event_count(&side_a.notes, DMP_REL_EVENT_REJECTED) == 1);
    CHECK(side_a.notes.items[0].wire_status == 4U);
    CHECK(event_count(&side_a.notes, DMP_REL_EVENT_RESULT) == 0);

    memset(&craft, 0, sizeof craft);
    craft.default_service = 1U;
    craft.limits = side_b.enc.limits;
    memset(&logical, 0, sizeof logical);
    logical.type = DMP_TYPE_ERR;
    logical.service_id = 1U;
    logical.own = origin_key(20U, 9U, 9U);
    logical.reply_to = origin_key(10U, 7U, 0U);
    logical.has_reply_to = true;
    logical.ack_req = false;
    logical.wire_status = 9U;
    out.data = raw;
    out.capacity = sizeof raw;
    CHECK(boot(&side_a, 0, 0) == 0);
    CHECK(submit_and_air(&side_a, 1U, span(PING, sizeof PING), 0U, &req) == 0);
    CHECK(encode_frame(&craft, &logical, out, &written) == DMP_OK);
    {
        dmp_bytes bytes = span(raw, written);
        dmp_reliability_input input;
        dmp_parse_result parsed = dmp_core_parse(bytes, &craft.limits, &view);
        CHECK(parsed.status == DMP_OK);
        input.frame = &view;
        input.service_id = 1U;
        input.plaintext = span(NULL, 0);
        input.immutable_metadata = span(META1, sizeof META1);
        CHECK(dmp_reliability_on_rx(&side_a.engine, &input, 10U) == DMP_MALFORMED);
    }
    CHECK(side_a.senders[req.slot].live == 1U);
    CHECK(event_count(&side_a.notes, DMP_REL_EVENT_REJECTED) == 0);
    CHECK(event_count(&side_a.notes, DMP_REL_EVENT_RESULT) == 0);

    ext_n = 0U;
    value_n = 0U;
    add_uleb(value, &value_n, sizeof value, 1U);
    add_uleb(value, &value_n, sizeof value, 10U);
    add_u64le(value, &value_n, sizeof value, 7U);
    add_uleb(value, &value_n, sizeof value, 0U);
    add_tlv(ext, &ext_n, sizeof ext, 5U, value, value_n);
    value_n = 0U;
    add_uleb(value, &value_n, sizeof value, 1U);
    add_u64le(value, &value_n, sizeof value, 9U);
    add_tlv(ext, &ext_n, sizeof ext, 11U, value, value_n);
    value_n = 0U;
    add_uleb(value, &value_n, sizeof value, 20U);
    add_tlv(ext, &ext_n, sizeof ext, 15U, value, value_n);
    value_n = 0U;
    add_uleb(value, &value_n, sizeof value, 7U);
    add_tlv(ext, &ext_n, sizeof ext, 21U, value, value_n);
    memset(&view, 0, sizeof view);
    view.fields.type = DMP_TYPE_ERR;
    view.fields.options = (uint8_t)(DMP_OPT_SEQ | DMP_OPT_ACK_REQ | DMP_OPT_EXT |
                                    DMP_OPT_INTEGRITY);
    view.fields.integrity = 1U;
    view.fields.seq = 11U;
    view.extensions = span(ext, ext_n);
    {
        dmp_reliability_input input;
        input.frame = &view;
        input.service_id = 1U;
        input.plaintext = span(NULL, 0);
        input.immutable_metadata = span(META1, sizeof META1);
        CHECK(dmp_reliability_on_rx(&side_a.engine, &input, 11U) == DMP_MALFORMED);
    }
    CHECK(side_a.senders[req.slot].live == 1U);
    CHECK(side_a.senders[req.slot].phase == DMP_REL_PHASE_AWAIT_RECEIPT);
    {
        static const uint8_t ignored_status[] = {0x80U, 0U};
        dmp_reliability_input input;

        /* Direct RX uses the first STATUS. Identity does not inspect its values. */
        add_tlv(ext, &ext_n, sizeof ext, 21U, ignored_status, sizeof ignored_status);
        view.fields.options &= (uint8_t)~DMP_OPT_ACK_REQ;
        view.extensions = span(ext, ext_n);
        input.frame = &view;
        input.service_id = 1U;
        input.plaintext = span(NULL, 0U);
        input.immutable_metadata = span(META1, sizeof META1);
        CHECK(dmp_reliability_on_rx(&side_a.engine, &input, 12U) == DMP_OK);
        CHECK(event_count(&side_a.notes, DMP_REL_EVENT_REJECTED) == 1);
        CHECK(side_a.notes.items[0].wire_status == 7U);
    }
    return 0;
}

static int test_late_cancel_and_retention(void)
{
    dmp_reliability_handle req;
    enc_ctx craft;
    dmp_reliability_logical logical;
    uint8_t raw[MAX_MTU];
    size_t written = 0U;
    dmp_buffer out;
    dmp_frame_view view;
    int acks;
    dmp_time_ms result_deadline;
    CHECK(prepare(&side_a, 0, 0) == 0);
    side_a.profile.result_deadline_ms = 400U;
    side_a.profile.correlation_ms = 800U;
    side_a.profile.tombstone_ms = 1200U;
    bind_node(&side_a);
    CHECK(dmp_reliability_init(&side_a.engine, &side_a.storage) == DMP_OK);
    CHECK(submit_and_air(&side_a, 1U, span(PING, sizeof PING), 1000U, &req) == 0);
    CHECK(side_a.correlations[0].correlation_deadline == 1800U);
    CHECK(side_a.correlations[0].tombstone_deadline == 2200U);
    memset(&craft, 0, sizeof craft);
    craft.default_service = 1U;
    craft.limits = side_a.enc.limits;
    memset(&logical, 0, sizeof logical);
    logical.type = DMP_TYPE_RSP;
    logical.service_id = 1U;
    logical.own = origin_key(20U, 9U, 4U);
    logical.reply_to = origin_key(10U, 7U, 0U);
    logical.has_reply_to = true;
    logical.ack_req = true;
    logical.payload = span(PONG, sizeof PONG);
    out.data = raw;
    out.capacity = sizeof raw;
    CHECK(encode_frame(&craft, &logical, out, &written) == DMP_OK);
    {
        dmp_bytes bytes = span(raw, written);
        dmp_reliability_input input;
        dmp_parse_result parsed = dmp_core_parse(bytes, &craft.limits, &view);
        CHECK(parsed.status == DMP_OK);
        input.frame = &view;
        input.service_id = 1U;
        input.plaintext = span(PONG, sizeof PONG);
        input.immutable_metadata = span(META1, sizeof META1);
        CHECK(dmp_reliability_on_rx(&side_a.engine, &input, 1500U) == DMP_OK);
    }
    CHECK(event_count(&side_a.notes, DMP_REL_EVENT_UNKNOWN) == 1);
    CHECK(event_count(&side_a.notes, DMP_REL_EVENT_RESULT) == 0);
    CHECK(event_count(&side_a.notes, DMP_REL_EVENT_LATE_RESULT) == 1);
    CHECK(side_a.notes.items[1].payload.size == 0U);
    CHECK(side_a.notes.items[1].key.seq == 4U);
    CHECK(side_a.notes.items[1].key.origin.origin_id == 20U);
    finish_all(&side_a, DMP_TX_TRANSMITTED, 1500U);
    CHECK(dmp_reliability_poll(&side_a.engine, 1500U) == DMP_OK);
    acks = count_type(&side_a, DMP_TYPE_ACK);
    CHECK(acks == 1);
    {
        dmp_bytes bytes = span(raw, written);
        dmp_reliability_input input;
        dmp_parse_result parsed = dmp_core_parse(bytes, &craft.limits, &view);
        CHECK(parsed.status == DMP_OK);
        input.frame = &view;
        input.service_id = 1U;
        input.plaintext = span(PONG, sizeof PONG);
        input.immutable_metadata = span(META1, sizeof META1);
        CHECK(dmp_reliability_on_rx(&side_a.engine, &input, 1600U) == DMP_OK);
        CHECK(event_count(&side_a.notes, DMP_REL_EVENT_LATE_RESULT) == 1);
        finish_all(&side_a, DMP_TX_TRANSMITTED, 1600U);
        CHECK(dmp_reliability_poll(&side_a.engine, 1600U) == DMP_OK);
        CHECK(dmp_reliability_on_rx(&side_a.engine, &input, 1800U) == DMP_OK);
        CHECK(event_count(&side_a.notes, DMP_REL_EVENT_LATE_RESULT) == 1);
        finish_all(&side_a, DMP_TX_TRANSMITTED, 1800U);
        CHECK(dmp_reliability_poll(&side_a.engine, 1800U) == DMP_OK);
        acks = count_type(&side_a, DMP_TYPE_ACK);
        CHECK(dmp_reliability_on_rx(&side_a.engine, &input, 2200U) == DMP_OK);
    }
    CHECK(count_type(&side_a, DMP_TYPE_ACK) == acks);
    CHECK(event_count(&side_a.notes, DMP_REL_EVENT_RESULT) == 0);
    CHECK(side_a.correlations[0].live == 0U);

    CHECK(boot(&side_a, 0, 0) == 0);
    CHECK(dmp_reliability_submit_req(&side_a.engine, 1U, span(PING, sizeof PING), 0U, 0U, &req) ==
          DMP_OK);
    CHECK(dmp_reliability_cancel(&side_a.engine, req, 0U) == DMP_OK);
    CHECK(event_count(&side_a.notes, DMP_REL_EVENT_LOCAL_UNSENT) == 1);
    CHECK(side_a.tx.submits == 0);
    CHECK(dmp_reliability_cancel(&side_a.engine, req, 1U) == DMP_STALE_HANDLE);

    CHECK(boot(&side_a, 0, 0) == 0);
    CHECK(submit_and_air(&side_a, 1U, span(PING, sizeof PING), 0U, &req) == 0);
    CHECK(dmp_reliability_cancel(&side_a.engine, req, 1U) == DMP_OK);
    CHECK(event_count(&side_a.notes, DMP_REL_EVENT_UNKNOWN) == 1);
    CHECK(event_count(&side_a.notes, DMP_REL_EVENT_LOCAL_UNSENT) == 0);

    CHECK(boot(&side_a, 0, 0) == 0);
    CHECK(dmp_reliability_submit_req(&side_a.engine, 1U, span(PING, sizeof PING), 0U, 0U, &req) ==
          DMP_OK);
    CHECK(dmp_reliability_poll(&side_a.engine, 0U) == DMP_OK);
    side_a.tx.cancel_inline = 1;
    side_a.tx.cancel_outcome = DMP_TX_CANCELLED_UNSENT;
    CHECK(dmp_reliability_cancel(&side_a.engine, req, 0U) == DMP_OK);
    CHECK(event_count(&side_a.notes, DMP_REL_EVENT_LOCAL_UNSENT) == 1);
    CHECK(side_a.notes.during_tx == 0);

    CHECK(boot(&side_a, 0, 0) == 0);
    CHECK(dmp_reliability_submit_req(&side_a.engine, 1U, span(PING, sizeof PING), 0U, 0U, &req) ==
          DMP_OK);
    CHECK(dmp_reliability_poll(&side_a.engine, 0U) == DMP_OK);
    finish_all(&side_a, DMP_TX_POSSIBLY_TRANSMITTED, 0U);
    CHECK(dmp_reliability_poll(&side_a.engine, 0U) == DMP_OK);
    CHECK(side_a.senders[req.slot].possibly_sent == 1U);
    CHECK(dmp_reliability_cancel(&side_a.engine, req, 1U) == DMP_OK);
    CHECK(event_count(&side_a.notes, DMP_REL_EVENT_UNKNOWN) == 1);

    CHECK(boot(&side_a, 0, 0) == 0);
    CHECK(dmp_reliability_submit_req(&side_a.engine, 1U, span(PING, sizeof PING), 0U, 0U, &req) ==
          DMP_OK);
    CHECK(dmp_reliability_poll(&side_a.engine, 0U) == DMP_OK);
    finish_all(&side_a, DMP_TX_FAILED_UNSENT, 0U);
    CHECK(dmp_reliability_poll(&side_a.engine, 0U) == DMP_OK);
    CHECK(event_count(&side_a.notes, DMP_REL_EVENT_UNKNOWN) == 0);
    CHECK(event_count(&side_a.notes, DMP_REL_EVENT_LOCAL_UNSENT) == 0);
    CHECK(side_a.senders[req.slot].possibly_sent == 0U);

    /* Reliable DATA uses its own terminal outcomes when an association closes. */
    CHECK(boot(&side_a, 0, 0) == 0);
    CHECK(dmp_reliability_submit_data(&side_a.engine, 2U, span(PING, sizeof PING), 0U, &req) ==
          DMP_OK);
    CHECK(dmp_reliability_cancel(&side_a.engine, req, 0U) == DMP_OK);
    CHECK(event_count(&side_a.notes, DMP_REL_EVENT_DATA_LOCAL_UNSENT) == 1);
    CHECK(event_count(&side_a.notes, DMP_REL_EVENT_DATA_UNKNOWN) == 0);
    CHECK(side_a.notes.items[1].event == DMP_REL_EVENT_DATA_RELEASED);
    CHECK(side_a.notes.items[1].data_local_outcome == DMP_REL_DATA_LOCAL_UNSENT);
    CHECK(side_a.tx.submits == 0);

    CHECK(boot(&side_a, 0, 0) == 0);
    CHECK(dmp_reliability_submit_data(&side_a.engine, 2U, span(PING, sizeof PING), 0U, &req) ==
          DMP_OK);
    CHECK(dmp_reliability_poll(&side_a.engine, 0U) == DMP_OK);
    finish_all(&side_a, DMP_TX_POSSIBLY_TRANSMITTED, 0U);
    CHECK(dmp_reliability_poll(&side_a.engine, 0U) == DMP_OK);
    CHECK(side_a.senders[req.slot].possibly_sent == 1U);
    CHECK(dmp_reliability_cancel(&side_a.engine, req, 1U) == DMP_OK);
    CHECK(event_count(&side_a.notes, DMP_REL_EVENT_DATA_UNKNOWN) == 1);
    CHECK(event_count(&side_a.notes, DMP_REL_EVENT_DATA_LOCAL_UNSENT) == 0);
    CHECK(side_a.notes.items[1].event == DMP_REL_EVENT_DATA_RELEASED);
    CHECK(side_a.notes.items[1].data_local_outcome == DMP_REL_DATA_LOCAL_UNCERTAIN);

    CHECK(boot(&side_b, 1, 0) == 0);
    CHECK(boot(&side_a, 0, 0) == 0);
    CHECK(submit_and_air(&side_a, 1U, span(PING, sizeof PING), 0U, &req) == 0);
    CHECK(deliver_index(&side_a, 0, &side_b, 1U, span(META1, sizeof META1), span(NULL, 0), 0U,
                        DMP_OK) == 0);
    CHECK(dmp_reliability_complete(&side_b.engine, side_b.notes.items[0].handle, false, 0U,
                                   span(PONG, sizeof PONG), 0U) == DMP_OK);
    result_deadline = side_b.results[0].deadline;
    CHECK(result_deadline == CACHE_MS);
    CHECK(dmp_reliability_poll(&side_b.engine, 0U) == DMP_OK);
    finish_all(&side_b, DMP_TX_TRANSMITTED, 0U);
    CHECK(dmp_reliability_poll(&side_b.engine, 0U) == DMP_OK);
    CHECK(deliver_index(&side_a, 0, &side_b, 1U, span(META1, sizeof META1), span(NULL, 0), 100U,
                        DMP_OK) == 0);
    CHECK(side_b.results[0].deadline == result_deadline);
    CHECK(event_count(&side_b.notes, DMP_REL_EVENT_REQUEST_ACCEPTED) == 1);
    {
        uint32_t seqs[8];
        int nseq = 0;
        int i;
        for (i = 0; i < side_b.tx.n; i++) {
            CHECK(parse_hold(&side_b, i, &view) == 0);
            if (view.fields.type == DMP_TYPE_RSP && nseq < 8) {
                seqs[nseq++] = view.fields.seq;
            }
        }
        CHECK(nseq >= 1);
        CHECK(dmp_reliability_poll(&side_b.engine, CACHE_MS) == DMP_OK);
        CHECK(side_b.results[0].live == 0U);
        CHECK(side_b.history[0].live == 1U);
        CHECK(deliver_index(&side_a, 0, &side_b, 1U, span(META1, sizeof META1), span(NULL, 0),
                            CACHE_MS, DMP_OK) == 0);
        CHECK(event_count(&side_b.notes, DMP_REL_EVENT_REQUEST_ACCEPTED) == 1);
        for (i = 0; i < side_b.tx.n; i++) {
            CHECK(parse_hold(&side_b, i, &view) == 0);
            if (view.fields.type == DMP_TYPE_RSP) {
                int seen = 0;
                int s;
                for (s = 0; s < nseq; s++) {
                    if (seqs[s] == view.fields.seq) {
                        seen = 1;
                    }
                }
                CHECK(seen == 1);
            }
        }
    }
    return 0;
}

static int test_gate_queue_and_ack_bypass(void)
{
    dmp_reliability_handle first;
    dmp_reliability_handle second;
    dmp_reliability_handle inbound;
    dmp_reliability_input rejection;
    dmp_frame_view view;
    uint32_t next_seq;
    uint32_t result_seq;
    int submits;
    CHECK(prepare(&side_a, 0, 0) == 0);
    side_a.profile.operations_per_service = 2U;
    side_a.profile.application_queue_slots = 2U;
    bind_node(&side_a);
    CHECK(dmp_reliability_init(&side_a.engine, &side_a.storage) == DMP_OK);
    CHECK(submit_and_air(&side_a, 1U, span(PING, sizeof PING), 0U, &first) == 0);
    CHECK(dmp_reliability_submit_req(&side_a.engine, 1U, span(PONG, sizeof PONG), 0U, 0U, &second) ==
          DMP_OK);
    submits = side_a.tx.submits;
    CHECK(dmp_reliability_poll(&side_a.engine, 0U) == DMP_OK);
    CHECK(side_a.tx.submits == submits);
    CHECK(side_a.senders[second.slot].phase == DMP_REL_PHASE_QUEUED);
    CHECK(boot(&side_b, 1, 0) == 0);
    CHECK(deliver_index(&side_a, 0, &side_b, 1U, span(META1, sizeof META1), span(NULL, 0), 0U,
                        DMP_OK) == 0);
    CHECK(dmp_reliability_poll(&side_b.engine, RECEIPT_DELAY) == DMP_OK);
    finish_all(&side_b, DMP_TX_TRANSMITTED, RECEIPT_DELAY);
    CHECK(deliver_index(&side_b, 0, &side_a, 1U, span(META1, sizeof META1), span(NULL, 0),
                        RECEIPT_DELAY, DMP_OK) == 0);
    CHECK(side_a.senders[first.slot].phase == DMP_REL_PHASE_AWAIT_RESULT);
    CHECK(dmp_reliability_poll(&side_a.engine, RECEIPT_DELAY) == DMP_OK);
    CHECK(side_a.tx.submits == submits + 1);
    CHECK(side_a.senders[second.slot].phase != DMP_REL_PHASE_QUEUED);

    CHECK(prepare(&side_b, 1, 0) == 0);
    side_b.profile.adapter_slots = 2U;
    side_b.profile.control_slots = 1U;
    side_b.profile.application_queue_slots = 1U;
    side_b.profile.operations_per_service = 4U;
    side_b.profile.sender_slots = 4U;
    bind_node(&side_b);
    CHECK(dmp_reliability_init(&side_b.engine, &side_b.storage) == DMP_OK);
    CHECK(boot(&side_a, 0, 0) == 0);
    CHECK(dmp_reliability_submit_req(&side_b.engine, 2U, span(PING, sizeof PING), 0U, 0U, &first) ==
          DMP_OK);
    CHECK(dmp_reliability_poll(&side_b.engine, 0U) == DMP_OK);
    CHECK(side_b.senders[first.slot].phase == DMP_REL_PHASE_TRANSMITTING);
    CHECK(dmp_reliability_submit_req(&side_b.engine, 2U, span(PONG, sizeof PONG), 0U, 0U, &second) ==
          DMP_OK);
    CHECK(dmp_reliability_submit_req(&side_b.engine, 2U, span(PING, sizeof PING), 0U, 0U, &inbound) ==
          DMP_BUSY);
    CHECK(submit_and_air(&side_a, 1U, span(PING, sizeof PING), 0U, &inbound) == 0);
    CHECK(deliver_index(&side_a, 0, &side_b, 1U, span(META1, sizeof META1), span(NULL, 0), 0U,
                        DMP_OK) == 0);
    CHECK(event_count(&side_b.notes, DMP_REL_EVENT_REQUEST_ACCEPTED) == 1);
    CHECK(dmp_reliability_complete(&side_b.engine, side_b.notes.items[0].handle, false, 0U,
                                   span(PONG, sizeof PONG), RECEIPT_DELAY) == DMP_OK);
    CHECK(side_b.results[0].reserved == 0U);
    next_seq = side_b.table.none_next_seq;
    CHECK(dmp_reliability_poll(&side_b.engine, RECEIPT_DELAY) == DMP_OK);
    CHECK(count_type(&side_b, DMP_TYPE_ACK) == 1);
    CHECK(side_b.senders[first.slot].tx_live);
    CHECK(side_b.senders[second.slot].attempts == 0U);
    CHECK(side_b.senders[second.slot].phase == DMP_REL_PHASE_QUEUED);
    /* The receipt occupies control storage. The result reserves a sequence
     * after the receipt even while the application adapter stays busy. */
    CHECK(side_b.results[0].reserved != 0U);
    result_seq = side_b.results[0].result.seq;
    CHECK(result_seq == next_seq + 1U);
    CHECK(side_b.table.none_next_seq == result_seq + 1U);
    CHECK(count_type(&side_b, DMP_TYPE_RSP) == 0);

    CHECK(submit_and_air(&side_a, 2U, span(PING, sizeof PING), RECEIPT_DELAY, &inbound) == 0);
    CHECK(parse_hold(&side_a, side_a.tx.n - 1, &view) == 0);
    rejection.frame = &view;
    rejection.service_id = 2U;
    rejection.plaintext = span(PING, sizeof PING);
    rejection.immutable_metadata = span(META1, sizeof META1);
    CHECK(dmp_reliability_reject_req(&side_b.engine, &rejection, 4U, RECEIPT_DELAY) == DMP_OK);
    CHECK(dmp_reliability_poll(&side_b.engine, RECEIPT_DELAY) == DMP_OK);
    /* Rejection cannot reserve a sequence until either adapter is free. */
    CHECK(side_b.table.none_next_seq == result_seq + 1U);
    CHECK(count_type(&side_b, DMP_TYPE_ERR) == 0);
    finish_all(&side_b, DMP_TX_TRANSMITTED, RECEIPT_DELAY);
    submits = side_b.tx.n;
    CHECK(dmp_reliability_poll(&side_b.engine, RECEIPT_DELAY) == DMP_OK);
    CHECK(side_b.tx.n == submits + 2);
    CHECK(parse_hold(&side_b, submits, &view) == 0);
    CHECK(view.fields.type == DMP_TYPE_RSP && view.fields.seq == result_seq);
    CHECK(parse_hold(&side_b, submits + 1, &view) == 0);
    CHECK(view.fields.type == DMP_TYPE_ERR && view.fields.seq == result_seq + 1U);
    return 0;
}

static int test_buffer_ownership(void)
{
    dmp_reliability_handle req;
    uint32_t adapter_index;
    uint32_t retained;
    uint64_t generation;
    size_t i;
    int calls;
    CHECK(prepare(&side_a, 0, 0) == 0);
    side_a.profile.tx_borrow = false;
    side_a.profile.synchronous_completion = false;
    bind_node(&side_a);
    CHECK(dmp_reliability_init(&side_a.engine, &side_a.storage) == DMP_OK);
    CHECK(dmp_reliability_submit_req(&side_a.engine, 1U, span(PING, sizeof PING), 0U, JITTER_MS,
                                     &req) == DMP_OK);
    retained = side_a.ids[side_a.handle.slot].retained;
    side_a.tx.fail_status = DMP_BUSY;
    CHECK(dmp_reliability_poll(&side_a.engine, 0U) == DMP_OK);
    CHECK(side_a.enc.calls > 0 && side_a.tx.max_depth == 1 && side_a.tx.n == 0);
    CHECK(side_a.senders[req.slot].phase == DMP_REL_PHASE_QUEUED);
    CHECK(side_a.senders[req.slot].attempts == 0U);
    CHECK(!side_a.senders[req.slot].tx_live);
    CHECK(side_a.ids[side_a.handle.slot].retained == retained);
    for (i = 0U; i < side_a.engine.storage.adapter_capacity; ++i) {
        CHECK(side_a.adapters[i].live == 0U);
    }
    adapter_index = side_a.profile.control_slots;
    generation = side_a.adapters[adapter_index].generation;
    CHECK(generation != 0U);
    calls = side_a.enc.calls;
    side_a.tx.fail_status = 0;
    CHECK(dmp_reliability_poll(&side_a.engine, 0U) == DMP_OK);
    CHECK(side_a.enc.calls == calls + 1);
    CHECK(side_a.tx.hold[0].token.slot == adapter_index);
    CHECK(side_a.tx.hold[0].token.generation == generation + 1U);
    CHECK(side_a.senders[req.slot].phase == DMP_REL_PHASE_TRANSMITTING);
    CHECK(side_a.senders[req.slot].tx_live);
    CHECK(memcmp(side_a.tx.hold[0].borrowed, side_a.tx.hold[0].frame, side_a.tx.hold[0].len) == 0);
    CHECK(dmp_reliability_poll(&side_a.engine, 0U) == DMP_OK);
    CHECK(side_a.enc.calls == calls + 1);
    CHECK(memcmp(side_a.tx.hold[0].borrowed, side_a.tx.hold[0].frame, side_a.tx.hold[0].len) == 0);
    finish_all(&side_a, DMP_TX_TRANSMITTED, 0U);
    CHECK(dmp_reliability_poll(&side_a.engine, 0U) == DMP_OK);
    calls = side_a.enc.calls;
    CHECK(dmp_reliability_poll(&side_a.engine, RESP_MS + JITTER_MS) == DMP_OK);
    CHECK(side_a.enc.calls == calls + 1);
    CHECK(side_a.notes.during_tx == 0);

    CHECK(prepare(&side_a, 0, 0) == 0);
    side_a.profile.tx_borrow = true;
    side_a.profile.synchronous_completion = true;
    side_a.tx.inline_complete = 1;
    side_a.tx.inline_outcome = DMP_TX_TRANSMITTED;
    bind_node(&side_a);
    CHECK(dmp_reliability_init(&side_a.engine, &side_a.storage) == DMP_OK);
    CHECK(dmp_reliability_submit_req(&side_a.engine, 1U, span(PING, sizeof PING), 0U, 0U, &req) ==
          DMP_OK);
    CHECK(dmp_reliability_poll(&side_a.engine, 0U) == DMP_OK);
    CHECK(side_a.tx.max_depth == 1);
    CHECK(side_a.tx.pin_ok == 1);
    CHECK(side_a.notes.during_tx == 0);
    CHECK(side_a.senders[req.slot].phase == DMP_REL_PHASE_AWAIT_RECEIPT);
    CHECK(side_a.senders[req.slot].possibly_sent == 1U);
    return 0;
}

static int test_secured_provisional(void)
{
    dmp_reliability_handle req;
    dmp_frame_view view;
    dmp_bytes reply;
    dmp_bytes plain;
    dmp_message_key resolved;
    uint8_t plain_buf[sizeof PONG];
    uint64_t first_pn;
    uint64_t second_pn;
    /* Provisional: authenticated context stub plus compact REPLY_TO only. */
    CHECK(boot(&side_a, 0, 1) == 0);
    CHECK(boot(&side_b, 1, 1) == 0);
    CHECK(side_a.ids[side_a.handle.slot].security == 1U);
    CHECK(submit_and_air(&side_a, 1U, span(PING, sizeof PING), 0U, &req) == 0);
    CHECK(parse_hold(&side_a, 0, &view) == 0);
    CHECK((view.fields.options & DMP_OPT_SECURITY) != 0U);
    first_pn = view.fields.security.pn;
    CHECK(dmp_reliability_poll(&side_a.engine, RESP_MS + JITTER_MS) == DMP_OK);
    CHECK(parse_hold(&side_a, side_a.tx.n - 1, &view) == 0);
    second_pn = view.fields.security.pn;
    CHECK(second_pn == first_pn + 1U);
    CHECK(view.fields.seq == 1U);
    finish_all(&side_a, DMP_TX_TRANSMITTED, RESP_MS + JITTER_MS);
    CHECK(dmp_reliability_poll(&side_a.engine, RESP_MS + JITTER_MS) == DMP_OK);
    memcpy(plain_buf, PING, sizeof PING);
    plain = span(plain_buf, sizeof PING);
    CHECK(plain.data != side_a.tx.hold[0].frame);
    CHECK(deliver_index(&side_a, 0, &side_b, 1U, span(META1, sizeof META1), plain, 0U, DMP_OK) == 0);
    CHECK(event_count(&side_b.notes, DMP_REL_EVENT_REQUEST_ACCEPTED) == 1);
    CHECK(memcmp(side_b.notes.items[0].payload.data, plain_buf, sizeof PING) == 0);
    CHECK(dmp_reliability_complete(&side_b.engine, side_b.notes.items[0].handle, false, 0U,
                                   span(PONG, sizeof PONG), 0U) == DMP_OK);
    CHECK(dmp_reliability_poll(&side_b.engine, 0U) == DMP_OK);
    CHECK(parse_hold(&side_b, 0, &view) == 0);
    CHECK(view.fields.type == DMP_TYPE_RSP);
    CHECK((view.fields.options & DMP_OPT_SECURITY) != 0U);
    CHECK(extension_value(&view, 1U, &reply) == 0);
    CHECK(reply.size == 1U);
    CHECK(reply.data[0] == 1U);
    CHECK(dmp_identity_reply_to(&view, &side_a.table, side_a.handle, 0U, &resolved) == DMP_OK);
    CHECK(resolved.origin.namespace_id == 1U);
    CHECK(resolved.origin.origin_id == 10U);
    CHECK(resolved.origin.epoch == 7U);
    CHECK(resolved.seq == 1U);
    memcpy(plain_buf, PONG, sizeof PONG);
    plain = span(plain_buf, sizeof PONG);
    finish_all(&side_b, DMP_TX_TRANSMITTED, 0U);
    CHECK(deliver_index(&side_b, 0, &side_a, 1U, span(META1, sizeof META1), plain, 0U, DMP_OK) == 0);
    CHECK(event_count(&side_a.notes, DMP_REL_EVENT_RESULT) == 1);
    CHECK(memcmp(side_a.notes.items[0].payload.data, PONG, sizeof PONG) == 0);
    CHECK(side_a.notes.during_tx == 0);
    return 0;
}

static int fragment_indexes(const node *n, int begin, uint32_t *out, int cap)
{
    int i;
    int found = 0;

    for (i = begin; i < n->tx.n; i++) {
        dmp_frame_view view;
        if (parse_hold(n, i, &view) != 0 || view.fields.type != DMP_TYPE_REQ ||
            (view.fields.options & DMP_OPT_FRAG) == 0U || found >= cap) {
            return -1;
        }
        out[found++] = view.fields.fragment.index;
    }
    return found;
}

static int flush_slices(node *n, dmp_time_ms now, int expect)
{
    int guard;

    for (guard = 0; guard < 24 && n->tx.n < expect; guard++) {
        dmp_status status = dmp_reliability_poll(&n->engine, now);
        if (status != DMP_OK) (void)fprintf(stderr, "poll status=%d encoded_mtu=%u calls=%d tx=%d\n", (int)status, n->profile.encoded_mtu, n->enc.calls, n->tx.n);
        CHECK(status == DMP_OK);
        finish_all(n, DMP_TX_TRANSMITTED, now);
    }
    if (n->tx.n != expect) (void)fprintf(stderr, "flush stalled expect=%d tx=%d sender_live=%u phase=%u next=%llu enc_calls=%d\n", expect, n->tx.n, n->senders[0].live, n->senders[0].phase, (unsigned long long)n->senders[0].next_attempt, n->enc.calls);
    return n->tx.n == expect ? 0 : 1;
}

static void arm_recovery(node *n, int selective)
{
    n->profile.chunk_bytes = 8U;
    n->profile.fragments = 8U;
    /* NONE's identity and CRC envelope leaves room for an 8-byte slice here,
     * while the complete 32-byte request selects fragmented transmission. */
    n->profile.encoded_mtu = 54U;
    n->profile.forward_mtu = 54U;
    n->profile.recovery[0] =
        selective ? DMP_PROFILE_RECOVERY_SELECTIVE32 : DMP_PROFILE_RECOVERY_RETRY_ALL;
    n->profile.recovery[1] = n->profile.recovery[0];
    n->profile.burst_span_ms = 1U;
    n->profile.forward_delay_ms = 1U;
    n->profile.return_delay_ms = 1U;
    n->profile.feedback_guard_ms = 1U;
    n->profile.feedback_delay_ms = 1U;
    n->profile.record_margin_ms = 1U;
    n->profile.max_probes = selective ? 1U : 0U;
    n->profile.max_status = selective ? 1U : 0U;
    n->profile.max_bursts = 4U;
    n->profile.collect_ms = 1U;
    n->profile.assembly_ms = 100002U;
    n->profile.response_timeout_ms = 50U;
    n->profile.jitter_ms = 0U;
    n->profile.return_mtu = MAX_MTU;
}

static int boot_recovery(node *n, int selective)
{
    dmp_config in;
    dmp_admitted_profile admitted;

    CHECK(prepare(n, 0, 0) == 0);
    arm_recovery(n, selective);
    in = n->profile;
    CHECK(dmp_config_admit(&in, &admitted) == DMP_OK);
    n->profile = admitted;
    bind_node(n);
    n->enc.limits.max_fragments = 8U;
    n->enc.limits.max_frame_bytes = n->profile.encoded_mtu;
    CHECK(dmp_reliability_init(&n->engine, &n->storage) == DMP_OK);
    return 0;
}

static int inject_status(node *dst, uint32_t ref_seq, uint32_t feedback_seq, uint32_t mask,
                         dmp_time_ms now, int secured)
{
    const dmp_identity_slot *slot = &dst->ids[dst->handle.slot];
    uint8_t value[32];
    uint8_t ext[64];
    uint8_t plain[4];
    size_t value_n = 0U;
    size_t ext_n = 0U;
    dmp_frame_view view;
    dmp_reliability_input input;
    dmp_core_limits limits = {MAX_MTU, MAX_MSG, 32U};

    if (secured) {
        add_uleb(value, &value_n, sizeof value, ref_seq);
    } else {
        add_uleb(value, &value_n, sizeof value, slot->local.namespace_id);
        add_uleb(value, &value_n, sizeof value, slot->local.origin_id);
        add_u64le(value, &value_n, sizeof value, slot->local.epoch);
        add_uleb(value, &value_n, sizeof value, ref_seq);
    }
    add_tlv(ext, &ext_n, sizeof ext, 5U, value, value_n);
    if (!secured) {
        uint8_t context_value[16];
        uint8_t origin_value[5];
        size_t context_n = 0U;
        size_t origin_n = 0U;
        add_uleb(context_value, &context_n, sizeof context_value,
                 slot->peer.namespace_id);
        add_u64le(context_value, &context_n, sizeof context_value,
                  slot->peer.epoch);
        add_tlv(ext, &ext_n, sizeof ext, 11U, context_value, context_n);
        add_uleb(origin_value, &origin_n, sizeof origin_value, slot->peer.origin_id);
        add_tlv(ext, &ext_n, sizeof ext, 15U, origin_value, origin_n);
    }
    plain[0] = (uint8_t)mask;
    plain[1] = (uint8_t)(mask >> 8U);
    plain[2] = (uint8_t)(mask >> 16U);
    plain[3] = (uint8_t)(mask >> 24U);
    memset(&view, 0, sizeof view);
    view.fields.type = (uint8_t)DMP_TYPE_FRAG_STATUS;
    view.fields.options = (uint8_t)(DMP_OPT_SEQ | DMP_OPT_EXT);
    if (secured) {
        view.fields.options = (uint8_t)(view.fields.options | DMP_OPT_SECURITY);
        view.fields.security.cipher = 1U;
        view.fields.security.receive_cid = 1U;
        view.fields.security.pn = 7U;
    }
    else {
        uint8_t crc_bytes[4] = {0U, 0U, 0U, 0U};
        dmp_frame_spec spec;
        uint8_t raw[MAX_MTU];
        size_t written = 0U;
        uint32_t crc;
        dmp_buffer output = {raw, sizeof raw};
        dmp_bytes encoded;
        dmp_parse_result parsed;
        view.fields.options = (uint8_t)(view.fields.options | DMP_OPT_INTEGRITY);
        view.fields.integrity = 1U;
        memset(&spec, 0, sizeof spec);
        spec.fields = view.fields;
        spec.extensions = span(ext, ext_n);
        spec.payload = span(plain, sizeof plain);
        spec.trailer = span(crc_bytes, sizeof crc_bytes);
        CHECK(dmp_core_encode(&spec, &limits, output, &written) == DMP_OK);
        CHECK(written >= sizeof crc_bytes);
        CHECK(dmp_crc32c(span(raw, written - sizeof crc_bytes), &crc) == DMP_OK);
        crc_bytes[0] = (uint8_t)crc;
        crc_bytes[1] = (uint8_t)(crc >> 8U);
        crc_bytes[2] = (uint8_t)(crc >> 16U);
        crc_bytes[3] = (uint8_t)(crc >> 24U);
        CHECK(dmp_core_encode(&spec, &limits, output, &written) == DMP_OK);
        encoded = span(raw, written);
        parsed = dmp_core_parse(encoded, &limits, &view);
        CHECK(parsed.status == DMP_OK);
    }
    view.fields.seq = feedback_seq;
    view.extensions = span(ext, ext_n);
    view.payload = span(plain, sizeof plain);
    memset(&input, 0, sizeof input);
    input.frame = &view;
    input.service_id = 1U;
    input.plaintext = view.payload;
    CHECK(dmp_reliability_on_rx(&dst->engine, &input, now) == DMP_OK);
    return 0;
}

static int test_selective_and_retry_all(void)
{
    uint8_t body[32];
    dmp_reliability_handle handle;
    dmp_frame_view first;
    uint32_t indexes[4];
    int found;
    int begin;
    dmp_time_ms now = 1000U;
    unsigned i;
    dmp_status submit_status;

    for (i = 0U; i < sizeof body; i++) {
        body[i] = (uint8_t)(0x30U + i);
    }
    CHECK(boot_recovery(&side_a, 1) == 0);
    submit_status = dmp_reliability_submit_req(&side_a.engine, 1U, span(body, sizeof body), now,
                                               0U, &handle);
    if (submit_status != DMP_OK) {
        (void)fprintf(stderr, "NONE selective request submit returned %d enc=%d tx=%d mtu=%zu\n",
                      (int)submit_status, side_a.enc.calls, side_a.tx.n,
                      side_a.enc.limits.max_frame_bytes);
    }
    CHECK(submit_status == DMP_OK);
    CHECK(flush_slices(&side_a, now, 1) == 0);
    CHECK(parse_hold(&side_a, 0, &first) == 0);
    found = fragment_indexes(&side_a, 0, indexes, 4);
    CHECK(found == 1);
    CHECK(indexes[0] == 0U);
    CHECK(inject_status(&side_a, first.fields.seq, 9U, 0x00000001U, now, 0) == 0);
    begin = side_a.tx.n;
    CHECK(flush_slices(&side_a, now, begin + 1) == 0);
    found = fragment_indexes(&side_a, begin, indexes, 4);
    CHECK(found == 1);
    CHECK(indexes[0] == 1U);

    CHECK(boot_recovery(&side_a, 0) == 0);
    CHECK(dmp_reliability_submit_req(&side_a.engine, 1U, span(body, sizeof body), now, 0U, &handle) ==
          DMP_OK);
    CHECK(flush_slices(&side_a, now, 4) == 0);
    begin = side_a.tx.n;
    CHECK(flush_slices(&side_a, now + 50U, begin + 4) == 0);
    found = fragment_indexes(&side_a, begin, indexes, 4);
    CHECK(found == 4);
    CHECK(indexes[0] == 0U && indexes[1] == 1U && indexes[2] == 2U && indexes[3] == 3U);
    return 0;
}

static int boot_wide(node *n, int responder, int selective, int secured)
{
    dmp_config in;
    dmp_admitted_profile admitted;

    CHECK(prepare(n, responder, secured) == 0);
    arm_recovery(n, selective);
    n->profile.message_bytes = WIDE_MSG;
    n->profile.chunk_bytes = 64U;
    n->profile.fragments = 16U;
    n->profile.encoded_mtu = 263U;
    n->profile.forward_mtu = 263U;
    n->profile.return_mtu = 263U;
    in = n->profile;
    CHECK(dmp_config_admit(&in, &admitted) == DMP_OK);
    n->profile = admitted;
    bind_node(n);
    n->enc.limits.max_fragments = 16U;
    n->enc.limits.max_frame_bytes = n->profile.encoded_mtu;
    n->enc.limits.max_message_bytes = n->profile.message_bytes;
    CHECK(dmp_reliability_init(&n->engine, &n->storage) == DMP_OK);
    return 0;
}

static int accept_ping(node *src, node *dst, dmp_time_ms now)
{
    dmp_reliability_handle req;
    CHECK(submit_and_air(src, 1U, span(PING, sizeof PING), now, &req) == 0);
    CHECK(deliver_index(src, 0, dst, 1U, span(META1, sizeof META1), span(PING, sizeof PING), now,
                        DMP_OK) == 0);
    CHECK(event_count(&dst->notes, DMP_REL_EVENT_REQUEST_ACCEPTED) == 1);
    return 0;
}

static int test_receive_borrow_and_maintenance(void)
{
    dmp_reliability_handle req;
    dmp_frame_view view;
    dmp_reliability_input input;
    dmp_time_ms now = 1000U;
    dmp_time_ms result_expires;
    int result_index;

    CHECK(boot(&side_a, 0, 0) == 0 && boot(&side_b, 1, 0) == 0);
    CHECK(submit_and_air(&side_a, 1U, span(PING, sizeof PING), now, &req) == 0);
    CHECK(parse_hold(&side_a, 0, &view) == 0);
    /* Both spans refer into the caller's frame storage. The callback gets the
     * same bytes and can retain its own copy before that storage is reused. */
    input = (dmp_reliability_input){.frame = &view, .service_id = 1U,
                                  .plaintext = view.payload,
                                  .immutable_metadata = view.extensions};
    side_b.notes.expected_borrow = view.payload.data;
    CHECK(dmp_reliability_on_rx(&side_b.engine, &input, now) == DMP_OK);
    CHECK(side_b.notes.borrowed_notices == 1 &&
          side_b.notes.items[0].event == DMP_REL_EVENT_REQUEST_ACCEPTED);
    CHECK(memcmp(side_b.notes.items[0].payload.data, PING, sizeof PING) == 0);
    side_b.notes.expected_borrow = NULL;
    CHECK(dmp_reliability_on_rx(&side_b.engine, &input, now) == DMP_OK);
    CHECK(event_count(&side_b.notes, DMP_REL_EVENT_REQUEST_ACCEPTED) == 1);

    CHECK(dmp_reliability_complete(&side_b.engine, side_b.notes.items[0].handle,
                                   false, 0U, span(PONG, sizeof PONG), now) == DMP_OK);
    result_index = side_b.tx.n;
    CHECK(dmp_reliability_poll(&side_b.engine, now) == DMP_OK);
    CHECK(side_b.tx.n == result_index + 1);
    CHECK(parse_hold(&side_b, result_index, &view) == 0 && view.fields.type == DMP_TYPE_RSP);
    input = (dmp_reliability_input){.frame = &view, .service_id = 1U,
                                  .plaintext = view.payload,
                                  .immutable_metadata = view.extensions};
    side_a.notes.expected_borrow = view.payload.data;
    CHECK(dmp_reliability_on_rx(&side_a.engine, &input, now) == DMP_OK);
    CHECK(side_a.notes.borrowed_notices == 1 && side_a.notes.items[0].event == DMP_REL_EVENT_RESULT);
    CHECK(memcmp(side_a.notes.items[0].payload.data, PONG, sizeof PONG) == 0);
    side_a.notes.expected_borrow = NULL;

    /* Expiry sees a pinned result before it cancels that result's sender.
     * The inline terminal callback must let the same maintain call reclaim
     * the result and sender. Maintenance itself makes no send offers. */
    CHECK(side_b.results[0].live != 0U && side_b.senders[side_b.results[0].sender_slot].tx_live);
    result_expires = side_b.results[0].deadline;
    side_b.tx.cancel_inline = 1;
    side_b.tx.cancel_outcome = DMP_TX_CANCELLED_UNSENT;
    CHECK(dmp_reliability_maintain(&side_b.engine, result_expires) == DMP_OK);
    CHECK(side_b.results[0].live == 0U && side_b.tx.cancels == 1);
    CHECK(side_b.tx.n == result_index + 1);

    /* An overdue result still held by the application can pin expired
     * history when examined first, even without any adapter completion. */
    CHECK(boot(&side_a, 0, 0) == 0 && boot(&side_b, 1, 0) == 0);
    CHECK(accept_ping(&side_a, &side_b, now) == 0);
    CHECK(side_b.results[0].live != 0U && side_b.results[0].deadline == 0U);
    CHECK(side_b.history[0].live != 0U);
    CHECK(dmp_reliability_maintain(&side_b.engine, now + RESULT_DL) == DMP_OK);
    CHECK(side_b.results[0].live == 0U && side_b.history[0].live == 0U);
    CHECK(side_b.tx.n == 0);
    return 0;
}

static int expect_ascending_slices(const node *n, int begin, int count, uint8_t type,
                                   const uint8_t *body, uint32_t total, uint32_t chunk, uint32_t seq)
{
    int i;

    for (i = 0; i < count; i++) {
        dmp_frame_view view;
        uint32_t offset = (uint32_t)i * chunk;
        uint32_t len;
        CHECK(parse_hold(n, begin + i, &view) == 0);
        CHECK(view.fields.type == type);
        CHECK(view.fields.seq == seq);
        CHECK((view.fields.options & DMP_OPT_ACK_REQ) != 0U);
        CHECK((view.fields.options & DMP_OPT_FRAG) != 0U);
        CHECK(view.fields.fragment.index == (uint32_t)i);
        CHECK(view.fields.fragment.chunk_size == chunk);
        CHECK(view.fields.fragment.total_size == total);
        len = total - offset;
        if (len > chunk) {
            len = chunk;
        }
        CHECK(view.payload.size == len);
        CHECK(memcmp(view.payload.data, body + offset, len) == 0);
    }
    return 0;
}

static int test_large_result_slices(void)
{
    uint8_t body[WIDE_MSG];
    uint8_t saved[WIDE_MTU];
    uint8_t keep = 0U;
    dmp_frame_view view;
    dmp_reliability_input input;
    dmp_reliability_sender_slot *sender;
    dmp_bytes status_value;
    dmp_time_ms now = 1000U;
    dmp_time_ms send_dl;
    dmp_time_ms result_dl;
    dmp_time_ms cache;
    uint32_t seq = 0U;
    uint32_t slot;
    uint64_t generation;
    uint64_t saved_pn = 0U;
    size_t saved_len;
    int begin;
    int calls;
    unsigned i;

    for (i = 0U; i < sizeof body; i++) {
        body[i] = (uint8_t)(0x40U + (i & 0x3fU));
    }

    CHECK(boot(&side_a, 0, 0) == 0);
    CHECK(boot_wide(&side_b, 1, 1, 0) == 0);
    CHECK(accept_ping(&side_a, &side_b, now) == 0);
    CHECK(dmp_reliability_complete(&side_b.engine, side_b.notes.items[0].handle, false, 0U,
                                   span(PONG, sizeof PONG), now) == DMP_OK);
    sender = &side_b.senders[side_b.results[0].sender_slot];
    CHECK(sender->frag_count == 0U);
    CHECK(sender->chunk_size == 0U);
    CHECK(sender->total_size == 0U);
    CHECK(sender->active_mask == 0U);
    CHECK(flush_slices(&side_b, now, 1) == 0);
    CHECK(parse_hold(&side_b, 0, &view) == 0);
    CHECK(view.fields.type == DMP_TYPE_RSP);
    CHECK((view.fields.options & DMP_OPT_FRAG) == 0U);
    CHECK(view.payload.size == sizeof PONG);

    CHECK(boot(&side_a, 0, 1) == 0);
    CHECK(boot_wide(&side_b, 1, 1, 1) == 0);
    CHECK(accept_ping(&side_a, &side_b, now) == 0);
    CHECK(dmp_reliability_complete(&side_b.engine, side_b.notes.items[0].handle, false, 0U,
                                   span(body, sizeof body), now) == DMP_OK);
    slot = side_b.results[0].sender_slot;
    sender = &side_b.senders[slot];
    generation = sender->generation;
    CHECK(sender->frag_count == 16U);
    CHECK(sender->chunk_size == 64U);
    CHECK(sender->total_size == WIDE_MSG);
    CHECK(sender->active_mask == 0xFFFFU);
    send_dl = sender->send_deadline;
    result_dl = sender->result_deadline;
    cache = side_b.results[0].deadline;
    CHECK(cache == now + CACHE_MS);
    CHECK(send_dl == cache && result_dl == cache);
    calls = side_b.enc.calls;
    CHECK(flush_slices(&side_b, now, 16) == 0);
    CHECK(side_b.enc.calls == calls + 16);
    CHECK(parse_hold(&side_b, 0, &view) == 0);
    seq = view.fields.seq;
    saved_pn = view.fields.security.pn;
    saved_len = side_b.tx.hold[0].len;
    CHECK(saved_len <= sizeof saved);
    memcpy(saved, side_b.tx.hold[0].frame, saved_len);
    CHECK(expect_ascending_slices(&side_b, 0, 16, (uint8_t)DMP_TYPE_RSP, body, WIDE_MSG, 64U, seq) ==
          0);
    for (i = 0U; i < 16U; i++) {
        CHECK(parse_hold(&side_b, (int)i, &view) == 0);
        CHECK((view.fields.options & DMP_OPT_SECURITY) != 0U);
        CHECK(view.fields.security.pn == saved_pn + i);
    }
    CHECK(inject_status(&side_b, seq, 9U, 0x00000005U, now, 1) == 0);
    begin = side_b.tx.n;
    CHECK(flush_slices(&side_b, now, begin + 2) == 0);
    CHECK(parse_hold(&side_b, begin, &view) == 0);
    CHECK(view.fields.type == DMP_TYPE_RSP);
    CHECK(view.fields.seq == seq);
    CHECK(view.fields.fragment.index == 0U);
    CHECK(view.payload.size == 64U);
    CHECK(memcmp(view.payload.data, body, 64U) == 0);
    CHECK(view.fields.security.pn != saved_pn);
    CHECK(side_b.tx.hold[begin].len != saved_len ||
          memcmp(side_b.tx.hold[begin].frame, saved, saved_len) != 0);
    CHECK(parse_hold(&side_b, begin + 1, &view) == 0);
    CHECK(view.fields.fragment.index == 2U);
    CHECK(view.fields.seq == seq);
    CHECK(view.payload.size == 64U);
    CHECK(memcmp(view.payload.data, body + 128U, 64U) == 0);
    CHECK(side_b.senders[slot].live == 1U);
    CHECK(side_b.senders[slot].generation == generation);
    CHECK(side_b.senders[slot].send_deadline == send_dl);
    CHECK(side_b.senders[slot].result_deadline == result_dl);
    CHECK(side_b.results[0].live == 1U);
    CHECK(side_b.results[0].deadline == cache);
    CHECK(parse_hold(&side_b, 0, &view) == 0);
    memset(&input, 0, sizeof input);
    input.frame = &view;
    input.service_id = 1U;
    input.plaintext = span(&keep, 0U);
    input.immutable_metadata = span(META1, sizeof META1);
    CHECK(dmp_reliability_on_rx(&side_a.engine, &input, now) == DMP_INCOMPLETE);
    CHECK(event_count(&side_a.notes, DMP_REL_EVENT_RESULT) == 0);

    CHECK(boot(&side_a, 0, 0) == 0);
    CHECK(boot_wide(&side_b, 1, 0, 0) == 0);
    CHECK(accept_ping(&side_a, &side_b, now) == 0);
    CHECK(dmp_reliability_complete(&side_b.engine, side_b.notes.items[0].handle, false, 0U,
                                   span(body, sizeof body), now) == DMP_OK);
    slot = side_b.results[0].sender_slot;
    generation = side_b.senders[slot].generation;
    send_dl = side_b.senders[slot].send_deadline;
    result_dl = side_b.senders[slot].result_deadline;
    cache = side_b.results[0].deadline;
    CHECK(flush_slices(&side_b, now, 16) == 0);
    CHECK(parse_hold(&side_b, 0, &view) == 0);
    seq = view.fields.seq;
    CHECK(expect_ascending_slices(&side_b, 0, 16, (uint8_t)DMP_TYPE_RSP, body, WIDE_MSG, 64U, seq) ==
          0);
    begin = side_b.tx.n;
    CHECK(flush_slices(&side_b, now + 50U, begin + 16) == 0);
    CHECK(expect_ascending_slices(&side_b, begin, 16, (uint8_t)DMP_TYPE_RSP, body, WIDE_MSG, 64U,
                                  seq) == 0);
    CHECK(side_b.senders[slot].live == 1U);
    CHECK(side_b.senders[slot].generation == generation);
    CHECK(side_b.senders[slot].send_deadline == send_dl);
    CHECK(side_b.senders[slot].result_deadline == result_dl);
    CHECK(side_b.results[0].deadline == cache);

    CHECK(boot(&side_a, 0, 0) == 0);
    CHECK(boot_wide(&side_b, 1, 1, 0) == 0);
    CHECK(accept_ping(&side_a, &side_b, now) == 0);
    CHECK(dmp_reliability_complete(&side_b.engine, side_b.notes.items[0].handle, true, 64U,
                                   span(body, sizeof body), now) == DMP_OK);
    slot = side_b.results[0].sender_slot;
    CHECK(side_b.senders[slot].frag_count == 16U);
    send_dl = side_b.senders[slot].send_deadline;
    result_dl = side_b.senders[slot].result_deadline;
    cache = side_b.results[0].deadline;
    CHECK(flush_slices(&side_b, now, 16) == 0);
    CHECK(parse_hold(&side_b, 0, &view) == 0);
    seq = view.fields.seq;
    CHECK(expect_ascending_slices(&side_b, 0, 16, (uint8_t)DMP_TYPE_ERR, body, WIDE_MSG, 64U, seq) ==
          0);
    CHECK(extension_value(&view, 5U, &status_value) == 0);
    CHECK(status_value.size == 1U && status_value.data[0] == 64U);
    CHECK(inject_status(&side_b, seq, 3U, 0x00000001U, now, 0) == 0);
    begin = side_b.tx.n;
    CHECK(flush_slices(&side_b, now, begin + 1) == 0);
    CHECK(parse_hold(&side_b, begin, &view) == 0);
    CHECK(view.fields.type == DMP_TYPE_ERR);
    CHECK(view.fields.seq == seq);
    CHECK(view.fields.fragment.index == 0U);
    CHECK(view.payload.size == 64U);
    CHECK(side_b.senders[slot].send_deadline == send_dl);
    CHECK(side_b.senders[slot].result_deadline == result_dl);
    CHECK(side_b.results[0].deadline == cache);
    return 0;
}

static int test_probe_rejection(void)
{
    dmp_reliability_handle handle;
    int i;
    int live;

    handle.slot = 99U;
    handle.generation = 99U;
    CHECK(boot(&side_a, 0, 0) == 0);
    side_a.enc.probe_status = (int)DMP_MALFORMED;
    CHECK(dmp_reliability_submit_req(&side_a.engine, 1U, span(PING, sizeof PING), 1000U, 0U, &handle) ==
          DMP_MALFORMED);
    CHECK(handle.slot == 99U);
    CHECK(handle.generation == 99U);
    CHECK(side_a.tx.submits == 0);
    CHECK(side_a.notes.count == 0);
    live = 0;
    for (i = 0; i < MAX_SLOTS; i++) {
        live += side_a.senders[i].live != 0U ? 1 : 0;
    }
    CHECK(live == 0);
    side_a.enc.probe_status = 0;
    CHECK(dmp_reliability_submit_req(&side_a.engine, 1U, span(PING, sizeof PING), 1000U, 0U, &handle) ==
          DMP_OK);
    CHECK(side_a.senders[handle.slot].live == 1U);
    CHECK(boot(&side_a, 0, 0) == 0);
    side_a.enc.probe_status = (int)DMP_MALFORMED;
    CHECK(dmp_reliability_submit_data(&side_a.engine, 1U, span(PING, sizeof PING),
                                      1000U, &handle) == DMP_MALFORMED);
    CHECK(side_a.notes.count == 0);
    CHECK(side_a.table.none_next_seq == 0U);
    CHECK(side_a.senders[0].live == 0U);
    return 0;
}

static int test_rejection_after_request_expiry(void)
{
    const dmp_bytes empty = {0};
    dmp_reliability_handle request;
    dmp_frame_view frame;
    dmp_reliability_input input = {0};
    dmp_time_ms deadline;

    CHECK(boot(&side_a, 0, 0) == 0 && boot(&side_b, 1, 0) == 0);
    CHECK(dmp_reliability_submit_req(&side_a.engine, 1U, span(PING, sizeof PING),
                                     0U, 0U, &request) == DMP_OK);
    CHECK(dmp_reliability_poll(&side_a.engine, 0U) == DMP_OK);
    CHECK(side_a.senders[request.slot].tx_live);
    CHECK(parse_hold(&side_a, 0, &frame) == 0);
    input.frame = &frame;
    input.service_id = 1U;
    input.plaintext = frame.payload;
    CHECK(dmp_reliability_reject_req(&side_b.engine, &input, 4U, 0U) == DMP_OK);
    CHECK(dmp_reliability_poll(&side_b.engine, 0U) == DMP_OK && side_b.tx.n == 1);

    deadline = side_a.senders[request.slot].result_deadline;
    CHECK(dmp_reliability_maintain(&side_a.engine, deadline) == DMP_OK);
    CHECK(side_a.senders[request.slot].phase == DMP_REL_PHASE_TERMINAL && side_a.tx.cancels == 1);
    CHECK(deliver_index(&side_b, 0, &side_a, 1U, empty, empty, deadline, DMP_OK) == 0);
    CHECK(side_a.senders[request.slot].possibly_sent == 1U);
    CHECK(side_a.notes.count == 0);
    finish_all(&side_a, DMP_TX_TRANSMITTED, deadline);
    CHECK(dmp_reliability_poll(&side_a.engine, deadline) == DMP_OK);
    CHECK(deliver_index(&side_b, 0, &side_a, 1U, empty, empty, deadline, DMP_OK) == 0);
    CHECK(side_a.notes.count == 1 && side_a.notes.items[0].event == DMP_REL_EVENT_UNKNOWN);
    CHECK(side_a.senders[request.slot].live == 0U);
    return 0;
}

static int test_request_ack_during_borrow(void)
{
    const dmp_bytes empty = {0};
    dmp_reliability_handle request;
    for (int cancelled = 0; cancelled < 2; cancelled++) {
        const dmp_time_ms now = RECEIPT_DELAY;
        CHECK(boot(&side_a, 0, 0) == 0 && boot(&side_b, 1, 0) == 0);
        CHECK(dmp_reliability_submit_req(&side_a.engine, 1U, span(PING, sizeof PING),
                                         0U, 0U, &request) == DMP_OK);
        CHECK(dmp_reliability_poll(&side_a.engine, 0U) == DMP_OK);
        CHECK(side_a.senders[request.slot].tx_live);
        CHECK(deliver_index(&side_a, 0, &side_b, 1U, empty, empty, 0U, DMP_OK) == 0);
        CHECK(dmp_reliability_poll(&side_b.engine, now) == DMP_OK);
        CHECK(count_type(&side_b, DMP_TYPE_ACK) == 1);
        if (cancelled) {
            CHECK(dmp_reliability_cancel(&side_a.engine, request, now) == DMP_OK);
        }
        CHECK(deliver_index(&side_b, 0, &side_a, 1U, empty, empty, now, DMP_OK) == 0);
        CHECK(deliver_index(&side_b, 0, &side_a, 1U, empty, empty, now, DMP_OK) == 0);
        CHECK(event_count(&side_a.notes, DMP_REL_EVENT_RECEIPT) == (cancelled ? 0 : 1));
        CHECK(side_a.senders[request.slot].possibly_sent == 1U);
        CHECK(side_a.senders[request.slot].phase == (cancelled ? DMP_REL_PHASE_TERMINAL
                                                             : DMP_REL_PHASE_AWAIT_RESULT));
        CHECK(event_count(&side_a.notes, DMP_REL_EVENT_UNKNOWN) == 0);
        finish_all(&side_a, DMP_TX_TRANSMITTED, now);
        CHECK(dmp_reliability_poll(&side_a.engine, now) == DMP_OK);
        CHECK(side_a.tx.submits == 1);
        if (!cancelled) {
            CHECK(side_a.senders[request.slot].phase == DMP_REL_PHASE_AWAIT_RESULT);
            CHECK(dmp_reliability_cancel(&side_a.engine, request, now) == DMP_OK);
        }
        CHECK(event_count(&side_a.notes, DMP_REL_EVENT_UNKNOWN) == 1);
        CHECK(event_count(&side_a.notes, DMP_REL_EVENT_LOCAL_UNSENT) == 0);
        CHECK(side_a.senders[request.slot].live == 0U);
    }
    return 0;
}

static int test_data_fenced_ack(void)
{
    static const uint8_t payload[16] = {0U, 1U, 2U, 3U, 4U, 5U, 6U, 7U,
                                        8U, 9U, 10U, 11U, 12U, 13U, 14U, 15U};
    uint8_t frame[WIDE_MTU];
    dmp_buffer out = {frame, sizeof frame};
    dmp_frame_view view;
    dmp_frame_view first_ack;
    dmp_frame_view second_ack;
    dmp_reliability_input input = {0};
    dmp_reliability_logical logical = {0};
    dmp_bytes first_reply;
    dmp_bytes second_reply;
    enc_ctx craft;
    size_t written = 0U;

    CHECK(boot(&side_a, 0, 1) == 0);
    CHECK(prepare(&side_b, 1, 1) == 0);
    side_b.profile.history_slots = 1U;
    side_b.profile.receipt_repeat_gap_ms = 10U;
    bind_node(&side_b);
    CHECK(dmp_reliability_init(&side_b.engine, &side_b.storage) == DMP_OK);
    craft = side_a.enc;
    logical.type = DMP_TYPE_DATA;
    logical.ack_req = true;
    logical.service_id = 1U;
    logical.own = origin_key(10U, 7U, 8U);
    logical.total_size = sizeof payload;
    logical.chunk_size = 8U;
    logical.payload = span(payload, 8U);
    CHECK(encode_frame(&craft, &logical, out, &written) == DMP_OK);
    CHECK(dmp_core_parse(span(frame, written), &craft.limits, &view).status == DMP_OK);
    input.frame = &view;
    input.service_id = 1U;
    input.plaintext = view.payload;
    CHECK(dmp_reliability_data_can_accept(&side_b.engine, &input, 0U) == DMP_INCOMPLETE);
    CHECK(dmp_reliability_repeat_data_receipt(&side_b.engine, &input, 0U) == DMP_OK);
    CHECK(side_b.history[0].live == 0U && side_b.tx.n == 0);
    input.plaintext = span(payload, sizeof payload);
    CHECK(dmp_reliability_data_can_accept(&side_b.engine, &input, 0U) == DMP_OK);
    CHECK(side_b.history[0].live == 0U);
    CHECK(dmp_reliability_on_rx(&side_b.engine, &input, 0U) == DMP_OK);
    CHECK(event_count(&side_b.notes, DMP_REL_EVENT_DATA_ACCEPTED) == 1);
    CHECK(side_b.notes.items[0].payload.size == sizeof payload);
    CHECK(memcmp(side_b.notes.items[0].payload.data, payload, sizeof payload) == 0);
    CHECK(side_b.history[0].receipt.count == 1U);

    logical.fragment_index = 1U;
    logical.payload = span(payload + 8U, 8U);
    CHECK(encode_frame(&craft, &logical, out, &written) == DMP_OK);
    CHECK(dmp_core_parse(span(frame, written), &craft.limits, &view).status == DMP_OK);
    input.plaintext = view.payload;
    CHECK(dmp_reliability_own_is_retained(&side_b.engine, &input, NULL, 1U) == DMP_DUPLICATE);
    CHECK(dmp_reliability_repeat_data_receipt(&side_b.engine, &input, 1U) == DMP_DUPLICATE);
    CHECK(side_b.history[0].receipt.count == 1U);
    finish_all(&side_b, DMP_TX_TRANSMITTED, 3U);
    CHECK(dmp_reliability_repeat_data_receipt(&side_b.engine, &input, 12U) == DMP_DUPLICATE);
    CHECK(side_b.history[0].receipt.count == 1U);
    CHECK(dmp_reliability_repeat_data_receipt(&side_b.engine, &input, 13U) == DMP_DUPLICATE);
    CHECK(side_b.history[0].receipt.count == 2U);
    CHECK(parse_hold(&side_b, 0, &first_ack) == 0 && parse_hold(&side_b, 1, &second_ack) == 0);
    CHECK(first_ack.fields.type == DMP_TYPE_ACK && second_ack.fields.type == DMP_TYPE_ACK);
    CHECK(first_ack.fields.seq == second_ack.fields.seq);
    CHECK(first_ack.fields.security.pn != second_ack.fields.security.pn);
    CHECK(extension_value(&first_ack, 1U, &first_reply) == 0);
    CHECK(extension_value(&second_ack, 1U, &second_reply) == 0);
    CHECK(first_reply.size == second_reply.size);
    CHECK(memcmp(first_reply.data, second_reply.data, first_reply.size) == 0);

    logical.type = DMP_TYPE_REQ;
    CHECK(encode_frame(&craft, &logical, out, &written) == DMP_OK);
    CHECK(dmp_core_parse(span(frame, written), &craft.limits, &view).status == DMP_OK);
    input.plaintext = span(payload, sizeof payload);
    CHECK(dmp_reliability_own_is_retained(&side_b.engine, &input, NULL, 14U) == DMP_MALFORMED);
    CHECK(dmp_reliability_reject_req(&side_b.engine, &input, 4U, 14U) == DMP_MALFORMED);
    CHECK(dmp_reliability_on_rx(&side_b.engine, &input, 14U) == DMP_MALFORMED);
    logical.type = DMP_TYPE_DATA;
    logical.total_size = 0U;
    logical.chunk_size = 0U;
    CHECK(encode_frame(&craft, &logical, out, &written) == DMP_OK);
    CHECK(dmp_core_parse(span(frame, written), &craft.limits, &view).status == DMP_OK);
    input.plaintext = view.payload;
    CHECK(dmp_reliability_own_is_retained(&side_b.engine, &input, NULL, 14U) == DMP_MALFORMED);
    CHECK(dmp_reliability_on_rx(&side_b.engine, &input, 14U) == DMP_MALFORMED);

    logical.own.seq++;
    CHECK(encode_frame(&craft, &logical, out, &written) == DMP_OK);
    CHECK(dmp_core_parse(span(frame, written), &craft.limits, &view).status == DMP_OK);
    input.plaintext = view.payload;
    CHECK(dmp_reliability_data_can_accept(&side_b.engine, &input, 14U) == DMP_QUOTA_EXHAUSTED);
    CHECK(dmp_reliability_on_rx(&side_b.engine, &input, 14U) == DMP_QUOTA_EXHAUSTED);
    CHECK(side_b.history[0].source.seq == 8U && side_b.history[0].deadline == DEDUP_MS);
    CHECK(side_b.tx.n == 2 && side_b.notes.count == 1);
    CHECK(dmp_reliability_repeat_data_receipt(&side_b.engine, &input, DEDUP_MS) == DMP_OK);
    CHECK(side_b.history[0].source.seq == 8U);
    CHECK(dmp_reliability_data_can_accept(&side_b.engine, &input, DEDUP_MS) == DMP_OK);
    CHECK(dmp_reliability_on_rx(&side_b.engine, &input, DEDUP_MS) == DMP_OK);
    CHECK(side_b.history[0].source.seq == 9U && side_b.notes.count == 2);

    CHECK(boot(&side_b, 1, 1) == 0);
    logical.type = DMP_TYPE_REQ;
    CHECK(encode_frame(&craft, &logical, out, &written) == DMP_OK);
    CHECK(dmp_core_parse(span(frame, written), &craft.limits, &view).status == DMP_OK);
    input.plaintext = view.payload;
    CHECK(dmp_reliability_on_rx(&side_b.engine, &input, 0U) == DMP_OK);
    logical.type = DMP_TYPE_DATA;
    logical.total_size = sizeof payload;
    logical.chunk_size = 8U;
    CHECK(encode_frame(&craft, &logical, out, &written) == DMP_OK);
    CHECK(dmp_core_parse(span(frame, written), &craft.limits, &view).status == DMP_OK);
    input.plaintext = span(payload, sizeof payload);
    CHECK(dmp_reliability_data_can_accept(&side_b.engine, &input, 1U) == DMP_MALFORMED);
    CHECK(dmp_reliability_repeat_data_receipt(&side_b.engine, &input, 1U) == DMP_MALFORMED);
    CHECK(event_count(&side_b.notes, DMP_REL_EVENT_REQUEST_ACCEPTED) == 1);
    CHECK(event_count(&side_b.notes, DMP_REL_EVENT_DATA_ACCEPTED) == 0);
    CHECK(side_b.tx.n == 0);
    return 0;
}

static int test_data_early_acceptance_release(void)
{
    const dmp_bytes empty = {NULL, 0U};
    dmp_reliability_handle send;
    dmp_reliability_handle next;
    uint32_t adapter_slot;

    CHECK(prepare(&side_a, 0, 0) == 0);
    side_a.profile.tx_borrow = true;
    bind_node(&side_a);
    CHECK(dmp_reliability_init(&side_a.engine, &side_a.storage) == DMP_OK);
    CHECK(boot(&side_b, 1, 0) == 0);
    CHECK(dmp_reliability_submit_data(&side_a.engine, 1U, span(PING, sizeof PING), 0U, &send) ==
          DMP_OK);
    CHECK(dmp_reliability_poll(&side_a.engine, 0U) == DMP_OK);
    adapter_slot = side_a.tx.hold[0].token.slot;
    CHECK(deliver_index(&side_a, 0, &side_b, 1U, empty, empty, 1U, DMP_OK) == 0);
    CHECK(deliver_index(&side_b, 0, &side_a, 1U, empty, empty, 1U, DMP_OK) == 0);
    CHECK(event_count(&side_a.notes, DMP_REL_EVENT_DATA_DELIVERED) == 1);
    CHECK(event_count(&side_a.notes, DMP_REL_EVENT_DATA_RELEASED) == 0);
    CHECK(side_a.senders[send.slot].live != 0U && side_a.adapters[adapter_slot].live != 0U);
    CHECK(deliver_index(&side_b, 0, &side_a, 1U, empty, empty, 2U, DMP_OK) == 0);
    CHECK(side_a.tx.cancels == 1);
    CHECK(memcmp(side_a.tx.hold[0].borrowed, side_a.tx.hold[0].frame, side_a.tx.hold[0].len) == 0);
    finish_all(&side_a, DMP_TX_TRANSMITTED, HORIZON_MS + 1U);
    CHECK(dmp_reliability_poll(&side_a.engine, HORIZON_MS + 1U) == DMP_OK);
    CHECK(side_a.senders[send.slot].live == 0U && side_a.adapters[adapter_slot].live == 0U);
    CHECK(side_a.notes.count == 2);
    CHECK(side_a.notes.items[1].event == DMP_REL_EVENT_DATA_RELEASED);
    CHECK(side_a.notes.items[1].handle.generation == send.generation);
    CHECK(side_a.notes.items[1].data_local_outcome == DMP_REL_DATA_LOCAL_COMPLETE);
    CHECK(dmp_reliability_submit_data(&side_a.engine, 1U, span(PONG, sizeof PONG),
                                      HORIZON_MS + 1U, &next) == DMP_OK);
    CHECK(next.slot == send.slot && next.generation != send.generation);
    CHECK(dmp_reliability_poll(&side_a.engine, HORIZON_MS + 1U) == DMP_OK);
    CHECK(side_a.tx.hold[1].token.slot == adapter_slot);
    side_a.tx.hold[0].complete(side_a.tx.hold[0].owner, side_a.tx.hold[0].token,
                              DMP_TX_FAILED_UNSENT, HORIZON_MS + 2U);
    CHECK(dmp_reliability_poll(&side_a.engine, HORIZON_MS + 2U) == DMP_OK);
    CHECK(side_a.senders[next.slot].tx_live && side_a.adapters[adapter_slot].live != 0U);
    CHECK(event_count(&side_a.notes, DMP_REL_EVENT_DATA_RELEASED) == 1);
    return 0;
}

static int test_ack_waits_for_return_slot(void)
{
    const dmp_bytes empty = {NULL, 0U};
    const dmp_time_ms arrival = 21U;
    const dmp_time_ms return_slot = 750U;
    const dmp_time_ms receipt_delay = 1500U;
    const dmp_time_ms not_after = arrival + receipt_delay;
    dmp_reliability_handle handle;
    dmp_frame_view ack;
    uint32_t receipt_seq;
    bool accepted;
    int attempts;

    CHECK(boot(&side_a, 0, 1) == 0);
    CHECK(boot(&side_b, 1, 1) == 0);
    side_b.engine.profile.receipt_delay_ms = (uint32_t)receipt_delay;
    side_b.tx.fail_status = DMP_BUSY;
    CHECK(dmp_reliability_submit_data(&side_a.engine, 1U, span(PING, sizeof PING), 0U, &handle) ==
          DMP_OK);
    CHECK(dmp_reliability_poll(&side_a.engine, 0U) == DMP_OK);
    CHECK(deliver_index(&side_a, 0, &side_b, 1U, empty, empty, arrival, DMP_OK) == 0);
    CHECK(side_b.history[0].receipt.scheduled != 0U && side_b.tx.n == 0);
    CHECK(side_b.history[0].receipt.next_time == not_after);
    receipt_seq = side_b.history[0].receipt.seq;
    attempts = side_b.enc.calls;
    CHECK(dmp_reliability_poll(&side_b.engine, return_slot - 1U) == DMP_OK);
    CHECK(side_b.enc.calls == attempts + 1 && side_b.tx.n == 0);
    side_b.tx.fail_status = DMP_OK;
    CHECK(dmp_reliability_poll_peer(&side_b.engine, return_slot, side_b.engine.selected_peer,
                                     &accepted) == DMP_OK && accepted);
    CHECK(side_b.tx.hold[0].not_after == not_after);
    CHECK(parse_hold(&side_b, 0, &ack) == 0);
    CHECK(ack.fields.type == DMP_TYPE_ACK && ack.fields.seq == receipt_seq);
    CHECK(ack.fields.security.pn > 1U);
    CHECK(side_b.history[0].receipt.count == 1U && side_b.history[0].receipt.scheduled == 0U);
    CHECK(event_count(&side_b.notes, DMP_REL_EVENT_DATA_ACCEPTED) == 1);

    CHECK(boot(&side_b, 1, 1) == 0);
    side_b.engine.profile.receipt_delay_ms = (uint32_t)receipt_delay;
    side_b.tx.fail_status = DMP_BUSY;
    CHECK(deliver_index(&side_a, 0, &side_b, 1U, empty, empty, arrival, DMP_OK) == 0);
    attempts = side_b.enc.calls;
    CHECK(deliver_index(&side_a, 0, &side_b, 1U, empty, empty, return_slot, DMP_OK) == 0);
    CHECK(side_b.history[0].receipt.next_time == not_after && side_b.enc.calls == attempts);
    side_b.tx.fail_status = DMP_OK;
    CHECK(dmp_reliability_poll(&side_b.engine, not_after) == DMP_OK);
    CHECK(side_b.history[0].receipt.scheduled == 0U && side_b.history[0].receipt.count == 0U);
    CHECK(side_b.tx.n == 0 && side_b.enc.calls == attempts);
    CHECK(event_count(&side_b.notes, DMP_REL_EVENT_DATA_ACCEPTED) == 1);

    /* An eligible duplicate can enter before maintenance at the old cutoff.
     * It offers a new window, clipped to the draining context's deadline. */
    CHECK(boot(&side_b, 1, 1) == 0);
    side_b.engine.profile.receipt_delay_ms = (uint32_t)receipt_delay;
    side_b.tx.fail_status = DMP_BUSY;
    CHECK(deliver_index(&side_a, 0, &side_b, 1U, empty, empty, arrival, DMP_OK) == 0);
    receipt_seq = side_b.history[0].receipt.seq;
    CHECK(dmp_identity_context_begin_drain(&side_b.table, side_b.handle, not_after + 100U) == DMP_OK);
    side_b.tx.fail_status = DMP_OK;
    CHECK(deliver_index(&side_a, 0, &side_b, 1U, empty, empty, not_after, DMP_OK) == 0);
    CHECK(side_b.tx.n == 1 && side_b.tx.hold[0].not_after == not_after + 100U);
    CHECK(parse_hold(&side_b, 0, &ack) == 0 && ack.fields.seq == receipt_seq);
    CHECK(event_count(&side_b.notes, DMP_REL_EVENT_DATA_ACCEPTED) == 1);
    return 0;
}

static int test_result_ack_waits_for_return_slot(void)
{
    const dmp_bytes empty = {NULL, 0U};
    dmp_reliability_handle request;
    CHECK(boot(&side_a, 0, 0) == 0);
    CHECK(boot(&side_b, 1, 0) == 0);
    side_a.engine.profile.receipt_delay_ms = 1500U;
    CHECK(submit_and_air(&side_a, 1U, span(PING, sizeof PING), 0U, &request) == 0);
    CHECK(deliver_index(&side_a, 0, &side_b, 1U, empty, empty, 0U, DMP_OK) == 0);
    CHECK(dmp_reliability_complete(&side_b.engine, side_b.notes.items[0].handle,
                                   false, 0U, span(PONG, sizeof PONG), 1U) == DMP_OK);
    CHECK(dmp_reliability_poll(&side_b.engine, 1U) == DMP_OK);
    CHECK(count_type(&side_b, DMP_TYPE_RSP) == 1 && count_type(&side_b, DMP_TYPE_ACK) == 0);
    side_a.tx.fail_status = DMP_BUSY;
    CHECK(deliver_index(&side_b, 0, &side_a, 1U, empty, empty, 21U, DMP_OK) == 0);
    CHECK(event_count(&side_a.notes, DMP_REL_EVENT_RESULT) == 1);
    CHECK(side_a.correlations[0].receipt.scheduled != 0U && side_a.tx.n == 1);
    side_a.tx.fail_status = DMP_OK;
    CHECK(dmp_reliability_poll(&side_a.engine, 750U) == DMP_OK);
    CHECK(count_type(&side_a, DMP_TYPE_ACK) == 1 && side_a.tx.hold[1].not_after == 1521U);
    CHECK(side_a.correlations[0].receipt.scheduled == 0U);
    finish_all(&side_a, DMP_TX_TRANSMITTED, 750U);
    side_a.tx.fail_status = DMP_BUSY;
    CHECK(deliver_index(&side_b, 0, &side_a, 1U, empty, empty, 751U, DMP_OK) == 0);
    CHECK(side_a.correlations[0].receipt.next_time == 2251U);
    side_a.tx.fail_status = DMP_OK;
    CHECK(deliver_index(&side_b, 0, &side_a, 1U, empty, empty, 2251U, DMP_OK) == 0);
    CHECK(count_type(&side_a, DMP_TYPE_ACK) == 2 && side_a.tx.hold[2].not_after == 3751U);
    CHECK(event_count(&side_a.notes, DMP_REL_EVENT_RESULT) == 1);
    return 0;
}

static int test_shared_engine_peer_routes(void)
{
    dmp_peer_handle peer_a = {0U, 17U};
    dmp_peer_handle peer_b = {1U, 23U};
    dmp_reliability_handle a;
    dmp_reliability_handle b;
    dmp_reliability_handle cross;
    dmp_config config;
    dmp_admitted_profile admitted;
    dmp_identity_handle stale_context;
    size_t i;

    CHECK(boot(&side_a, 0, 0) == 0);
    CHECK(dmp_reliability_close(&side_a.engine, 2000U) == DMP_OK);
    config = side_a.profile;
    config.peers = 2U;
    config.operations_per_service = 1U;
    config.assembly_slots = 2U;
    config.assembly_tombstone_slots = 2U;
    CHECK(dmp_config_admit(&config, &admitted) == DMP_OK);
    side_a.profile = admitted;
    bind_node(&side_a);
    CHECK(dmp_reliability_init(&side_a.engine, &side_a.storage) == DMP_OK);

    /* Multi-peer engines have no default route. */
    CHECK(dmp_reliability_submit_req(&side_a.engine, 1U, span(PING, sizeof PING),
                                     2000U, 0U, &a) == DMP_INVALID_ARGUMENT);
    stale_context = side_a.handle;
    stale_context.generation++;
    CHECK(dmp_reliability_select_route(&side_a.engine, peer_a, stale_context) == DMP_STALE_HANDLE);
    CHECK(dmp_reliability_select_route(&side_a.engine, peer_a, side_a.handle) == DMP_OK);
    CHECK(dmp_reliability_submit_req(&side_a.engine, 1U, span(PING, sizeof PING),
                                     2000U, 0U, &a) == DMP_OK);
    CHECK(a.peer.slot == peer_a.slot && a.peer.generation == peer_a.generation);
    CHECK(dmp_reliability_submit_req(&side_a.engine, 1U, span(PING, sizeof PING),
                                     2000U, 0U, &cross) == DMP_BUSY);

    CHECK(dmp_reliability_select_route(&side_a.engine, peer_b, side_a.handle) == DMP_OK);
    CHECK(dmp_reliability_submit_req(&side_a.engine, 1U, span(PING, sizeof PING),
                                     2000U, 0U, &b) == DMP_OK);
    CHECK(b.peer.slot == peer_b.slot && b.peer.generation == peer_b.generation);
    CHECK(dmp_reliability_poll(&side_a.engine, 2000U) == DMP_OK);
    CHECK(dmp_reliability_poll(&side_a.engine, 2000U) == DMP_OK);
    CHECK(side_a.tx.n == 2);
    CHECK(side_a.tx.hold[0].peer.slot == peer_a.slot &&
          side_a.tx.hold[0].peer.generation == peer_a.generation);
    CHECK(side_a.tx.hold[1].peer.slot == peer_b.slot &&
          side_a.tx.hold[1].peer.generation == peer_b.generation);

    finish_all(&side_a, DMP_TX_TRANSMITTED, 2000U);
    CHECK(dmp_reliability_poll(&side_a.engine, 2000U) == DMP_OK);
    CHECK(dmp_reliability_poll(&side_a.engine, 2050U) == DMP_OK);
    CHECK(dmp_reliability_poll(&side_a.engine, 2050U) == DMP_OK);
    CHECK(side_a.tx.n == 4);
    for (i = 0U; i < (size_t)side_a.tx.n; i++) {
        dmp_peer_handle expected = i % 2U == 0U ? peer_a : peer_b;
        CHECK(side_a.tx.hold[i].peer.slot == expected.slot &&
              side_a.tx.hold[i].peer.generation == expected.generation);
    }

    cross = b;
    cross.peer = peer_a;
    CHECK(dmp_reliability_cancel(&side_a.engine, cross, 2050U) == DMP_STALE_HANDLE);
    cross = b;
    cross.peer.generation++;
    CHECK(dmp_reliability_cancel(&side_a.engine, cross, 2050U) == DMP_STALE_HANDLE);
    CHECK(dmp_reliability_cancel(&side_a.engine, a, 2050U) == DMP_OK);
    CHECK(dmp_reliability_cancel(&side_a.engine, b, 2050U) == DMP_OK);
    finish_all(&side_a, DMP_TX_CANCELLED_UNSENT, 2050U);
    CHECK(dmp_reliability_poll(&side_a.engine, 2050U) == DMP_OK);

    /* Inbound completion also follows the notice's original peer route. */
    CHECK(boot(&side_b, 1, 0) == 0);
    CHECK(dmp_reliability_submit_req(&side_b.engine, 1U, span(PING, sizeof PING),
                                     3000U, 0U, &b) == DMP_OK);
    CHECK(dmp_reliability_poll(&side_b.engine, 3000U) == DMP_OK);
    CHECK(dmp_reliability_select_route(&side_a.engine, peer_b, side_a.handle) == DMP_OK);
    CHECK(deliver_index(&side_b, 0, &side_a, 1U, span(NULL, 0U),
                        span(PING, sizeof PING), 3000U, DMP_OK) == 0);
    {
        int notice_index = -1;
        int j;
        dmp_reliability_handle request;
        for (j = 0; j < side_a.notes.count; j++) {
            if (side_a.notes.items[j].event == DMP_REL_EVENT_REQUEST_ACCEPTED) {
                notice_index = j;
                break;
            }
        }
        CHECK(notice_index >= 0);
        CHECK(side_a.notes.items[notice_index].peer.slot == peer_b.slot);
        request = side_a.notes.items[notice_index].handle;
        cross = request;
        cross.peer = peer_a;
        CHECK(dmp_reliability_complete(&side_a.engine, cross, false, 0U,
                                       span(PONG, sizeof PONG), 3000U) == DMP_STALE_HANDLE);
        CHECK(dmp_reliability_complete(&side_a.engine, request, false, 0U,
                                       span(PONG, sizeof PONG), 3000U) == DMP_OK);
    }
    {
        int start = side_a.tx.n;
        CHECK(dmp_reliability_poll(&side_a.engine, 3020U) == DMP_OK);
        CHECK(side_a.tx.n >= start + 1);
        for (i = (size_t)start; i < (size_t)side_a.tx.n; i++) {
            CHECK(side_a.tx.hold[i].peer.slot == peer_b.slot &&
                  side_a.tx.hold[i].peer.generation == peer_b.generation);
        }
    }
    return 0;
}

static int test_shared_poll_peer_fairness(void)
{
    dmp_peer_handle peer_a = {0U, 31U};
    dmp_peer_handle peer_b = {1U, 37U};
    dmp_reliability_handle handles[4];
    dmp_config config;
    dmp_admitted_profile admitted;
    size_t i;

    CHECK(boot(&side_a, 0, 0) == 0);
    CHECK(dmp_reliability_close(&side_a.engine, 4000U) == DMP_OK);
    config = side_a.profile;
    config.peers = 2U;
    config.operations_per_service = 2U;
    config.application_queue_slots = 4U;
    config.correlation_slots = 4U;
    config.assembly_slots = 2U;
    config.assembly_tombstone_slots = 2U;
    CHECK(dmp_config_admit(&config, &admitted) == DMP_OK);
    side_a.profile = admitted;
    bind_node(&side_a);
    CHECK(dmp_reliability_init(&side_a.engine, &side_a.storage) == DMP_OK);

    /* Give the lower peer two ready senders before admitting any work for B.
     * Slot-order scheduling would therefore accept A repeatedly. */
    for (i = 0U; i < 2U; i++) {
        uint32_t service = (uint32_t)(i % 2U) + 1U;
        CHECK(dmp_reliability_select_route(&side_a.engine, peer_a, side_a.handle) == DMP_OK);
        CHECK(dmp_reliability_submit_req(&side_a.engine, service, span(PING, sizeof PING),
                                         4000U, 0U, &handles[i]) == DMP_OK);
    }
    for (i = 2U; i < 4U; i++) {
        uint32_t service = (uint32_t)(i % 2U) + 1U;
        CHECK(dmp_reliability_select_route(&side_a.engine, peer_b, side_a.handle) == DMP_OK);
        CHECK(dmp_reliability_submit_req(&side_a.engine, service, span(PING, sizeof PING),
                                         4000U, 0U, &handles[i]) == DMP_OK);
    }

    for (i = 0U; i < 4U; i++) {
        dmp_peer_handle expected = i % 2U == 0U ? peer_a : peer_b;
        int before = side_a.tx.n;
        CHECK(dmp_reliability_poll(&side_a.engine, 4000U + i) == DMP_OK);
        CHECK(side_a.tx.n == before + 1);
        CHECK(side_a.tx.hold[before].peer.slot == expected.slot &&
              side_a.tx.hold[before].peer.generation == expected.generation);
        finish_all(&side_a, DMP_TX_TRANSMITTED, 4000U + i);
    }
    CHECK(side_a.tx.n == 4);
    return 0;
}

int main(void)
{
    int failed = 0;
    failed |= test_init_and_close();
    failed |= test_quota_and_validation();
    failed |= test_substitution_and_identity();
    failed |= test_receipt_loss_and_retry();
    failed |= test_duplicate_metadata_and_service();
    failed |= test_rejection_and_status();
    failed |= test_late_cancel_and_retention();
    failed |= test_gate_queue_and_ack_bypass();
    failed |= test_buffer_ownership();
    failed |= test_secured_provisional();
    failed |= test_selective_and_retry_all();
    failed |= test_large_result_slices();
    failed |= test_receive_borrow_and_maintenance();
    failed |= test_probe_rejection();
    failed |= test_rejection_after_request_expiry();
    failed |= test_request_ack_during_borrow();
    failed |= test_data_fenced_ack();
    failed |= test_data_early_acceptance_release();
    failed |= test_ack_waits_for_return_slot();
    failed |= test_result_ack_waits_for_return_slot();
    failed |= test_shared_engine_peer_routes();
    failed |= test_shared_poll_peer_fairness();
    if (failed != 0) {
        (void)fprintf(stderr, "reliability tests failed\n");
        return 1;
    }
    return 0;
}
