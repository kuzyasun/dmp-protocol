#include "handshake.h"
#include "replay_window.h"

#include "dmp/core.h"
#include "../core/byte_span.h"
#include "../core/extension_values.h"
#include "../core/little_endian.h"

#include <noise/protocol.h>

#include <string.h>

#ifdef DMP_HANDSHAKE_QUAL_DIAGNOSTICS
extern void dmp_handshake_qual_diagnostic(void *context, const char *stage, int status);
#define DMP_HS_QUAL_DIAGNOSTIC(hs, stage, status) \
    dmp_handshake_qual_diagnostic((hs)->ports.ctx, (stage), (int)(status))
#else
#define DMP_HS_QUAL_DIAGNOSTIC(hs, stage, status) ((void)0)
#endif

#define DMP_HS_MAGIC 0xD3131301u
#define DMP_HS_PROLOGUE_LEN 85u
#define DMP_HS_PREFIX_LEN 72u
#define DMP_HS_CONT_LEN 18u
#define DMP_HS_PROTECTED_MAX 96u
#define DMP_HS_AAD_DOMAIN "DMP2-SEC1-DATA"
#define DMP_HS_AAD_DOMAIN_SIZE (sizeof(DMP_HS_AAD_DOMAIN) - 1U)
#define DMP_HS_AAD_MAX (DMP_HS_AAD_DOMAIN_SIZE + 32U + DMP_MAX_HEADER_BYTES)
#define DMP_HS_PN_LIMIT (UINT64_C(1) << 24)
#define DMP_HS_PLAIN_LIMIT (UINT64_C(1) << 30)
#define DMP_HS_LIFETIME_DEFAULT_MS UINT64_C(86400000)
#define DMP_HS_AEAD_CEILING 65536u
#define DMP_HS_CONTEXT_TAG 0x0BU
#define DMP_HS_ADMISSION_MAGIC 0xD313AD01u
#define DMP_HS_ADMISSION_CID_MAX 32U
#define DMP_HS_ADMISSION_KEY_MAX 64U
#define DMP_HS_ADMISSION_TOKEN_MAX 256U
#if !DMP_HS_SHARED_ADMISSION_ONLY
#define DMP_HS_LOCAL_ADMISSION_TOKEN_MAX 48U
#endif

typedef enum admission_kind {
    ADMISSION_PENDING = 1,
    ADMISSION_SCRATCH = 2,
    ADMISSION_CID = 3,
    ADMISSION_KEY = 4
} admission_kind;

struct admission_entry {
    uint64_t generation;
    /* A root owns the CID or epoch key. A retained row names its root
     * by slot and generation. A root's resource_slot is its own index. */
    union {
        struct {
            uint64_t epoch;
            uint32_t namespace_id;
            uint32_t origin_id;
        } key;
        uint64_t resource_generation;
        uint32_t cid;
    } value;
    uint32_t references;
    uint32_t resource_slot;
    uint8_t kind;
    uint8_t used;
    uint8_t token_live;
};

struct dmp_hs_admission {
    uint32_t magic;
    uint32_t pending_limit;
    uint32_t scratch_limit;
    uint32_t global_limit;
    uint32_t ingress_limit;
    uint32_t pending_used;
    uint32_t scratch_used;
    uint32_t global_work;
    uint32_t ingress_work;
    uint32_t entry_capacity;
    uint64_t generation_clock;
};

struct shared_admission {
    dmp_hs_admission header;
    struct admission_entry entries[DMP_HS_ADMISSION_TOKEN_MAX];
};

#if !DMP_HS_SHARED_ADMISSION_ONLY
struct local_admission {
    dmp_hs_admission header;
    struct admission_entry entries[DMP_HS_LOCAL_ADMISSION_TOKEN_MAX];
};
_Static_assert(DMP_HS_LOCAL_ADMISSION_TOKEN_MAX < DMP_HS_ADMISSION_TOKEN_MAX,
               "admission capacities must distinguish the registry types");
#endif

static struct admission_entry *admission_entries(dmp_hs_admission *admission)
{
    /* Initialization records the array capacity in the registry's first member.
     * Convert that member pointer back to its enclosing registry type. */
#if !DMP_HS_SHARED_ADMISSION_ONLY
    if (admission->entry_capacity == DMP_HS_LOCAL_ADMISSION_TOKEN_MAX) {
        return ((struct local_admission *)admission)->entries;
    }
#endif
    return ((struct shared_admission *)admission)->entries;
}

struct hs_attempt {
    bool used;
    bool terminal;
    bool awaiting;
    bool initiator;
    bool handshake_open;
    bool send_open;
    bool recv_open;
    bool scratch_held;
    bool pending_held;
    bool key_i_held;
    bool key_r_held;
    dmp_hs_admission_token pending_token;
    dmp_hs_admission_token scratch_token;
    dmp_hs_admission_token cid_token;
    dmp_hs_admission_token key_i_token;
    dmp_hs_admission_token key_r_token;
    bool candidate;
    bool enrolled;
    bool remote_public_valid;
    bool hash_valid;
    uint64_t generation;
    uint64_t deadline_ms;
    uint64_t boot_epoch;
    uint64_t epoch_i;
    uint64_t epoch_r;
    uint32_t initiator_id;
    uint32_t responder_id;
    uint32_t namespace_id;
    uint32_t key_hint;
    uint32_t local_rx_cid;
    uint32_t remote_rx_cid;
    uint32_t noise_writes;
    uint32_t noise_reads;
    uint32_t retransmits;
    uint8_t mode;
    uint8_t cipher;
    uint8_t expect_flight;
    uint8_t read_flight;
    dmp_hs_view view;
    uint8_t attempt_id[16];
    uint8_t profile_hash[32];
    uint8_t prologue[DMP_HS_PROLOGUE_LEN];
    uint8_t prefix[DMP_HS_PREFIX_LEN];
    uint8_t ephemeral[32];
    uint8_t psk[32];
    uint8_t remote_public[32];
    uint8_t handshake_hash[32];
    /* The awaiting inbound flight owns an unseen slot until accept. */
    uint8_t seen[3][DMP_HS_PAYLOAD_MAX];
    uint16_t seen_len[3];
    uint8_t seen_ok[3];
    uint8_t cached[DMP_HS_PAYLOAD_MAX];
    uint16_t cached_len;
    uint8_t cached_flight;
    uint16_t cached_tx_fragment_count;
    uint8_t cached_tx_fragments[(DMP_HS_CACHED_FRAGMENT_MAX + 7U) / 8U];
    uint8_t cached_tx_permit_open;
    uint8_t cached_tx_retransmit;
    uint8_t cached_tx_refunded;
    bool active;
    bool waiting_ready;
    bool ready_sent;
    uint64_t split_ms;
    uint64_t confirm_deadline;
    uint64_t next_pn;
    uint64_t send_plain;
    uint64_t recv_plain;
    uint32_t next_seq;
    uint32_t confirm_sends;
    uint32_t failed_aead;
    uint32_t send_frames;
    dmp_replay_window replay;
    uint8_t protected_frame[DMP_HS_PROTECTED_MAX];
    uint16_t protected_len;
#if DMP_ENABLE_TEST_APIS
    uint8_t accepted[DMP_HS_APP_PLAIN_MAX];
    uint16_t accepted_len;
#endif
    dmp_provider_handshake handshake;
    dmp_provider_cipher send_cipher;
    dmp_provider_cipher recv_cipher;
};

struct dmp_hs {
    uint32_t magic;
    dmp_provider *provider;
    dmp_hs_admission *admission;
#if !DMP_HS_SHARED_ADMISSION_ONLY
    /* Preserve the handshake manager's inline registry alignment. */
    _Alignas(struct local_admission) _Alignas(void *) _Alignas(long double)
        struct local_admission local_admission;
#endif
    NoiseHashState *epoch_hash;
    dmp_hs_config config;
    dmp_hs_ports ports;
    uint64_t generation_clock;
    uint64_t episode_start_ms;
    uint64_t next_attempt_ms;
    uint64_t admit_window_start;
    uint32_t episode_attempts_used;
    uint32_t episode_work;
    uint32_t episode_traffic;
    uint32_t global_work;
    uint32_t ingress_work;
    uint32_t later_remaining;
    uint32_t episodes_started;
    uint32_t admits_in_window;
    uint32_t scratch_held;
    uint32_t total_reads;
    uint32_t next_cid;
    uint32_t replay_width;
    uint32_t failed_limit;
    uint64_t lifetime_ms;
    int episode_open;
    struct hs_attempt attempts[DMP_HS_ATTEMPT_MAX];
    dmp_hs_retained retained[DMP_HS_ASSOCIATION_MAX];
    dmp_hs_admission_token retained_cid_tokens[DMP_HS_ASSOCIATION_MAX];
    dmp_hs_admission_token retained_epoch_tokens[DMP_HS_ASSOCIATION_MAX];
    int retained_used[DMP_HS_ASSOCIATION_MAX];
    uint8_t partial[DMP_HS_PAYLOAD_MAX];
    uint16_t partial_len;
    int partial_used;
};

static void wipe(void *data, size_t size)
{
    volatile uint8_t *bytes = (volatile uint8_t *)data;
    size_t index;

    if (data == NULL || size == 0U) {
        return;
    }
    for (index = 0U; index < size; ++index) {
        bytes[index] = 0U;
    }
}

static int live(const dmp_hs *hs)
{
    return hs != NULL && hs->magic == DMP_HS_MAGIC && hs->provider != NULL;
}

static int admission_live(const dmp_hs_admission *admission)
{
    return admission != NULL && admission->magic == DMP_HS_ADMISSION_MAGIC;
}

int dmp_hs_uses_admission(const dmp_hs *hs, const dmp_hs_admission *admission)
{
    return live(hs) && admission_live(admission) && hs->admission == admission;
}

static void admission_fail_closed(dmp_hs *hs)
{
    if (hs != NULL && hs->admission != NULL) hs->admission->magic = 0U;
}

size_t dmp_hs_admission_size(void)
{
    return sizeof(struct shared_admission);
}

size_t dmp_hs_admission_alignment(void)
{
    return _Alignof(struct shared_admission);
}

static dmp_hs_status admission_init_capacity(dmp_hs_admission *admission,
                                             struct admission_entry *entries,
                                             const dmp_hs_admission_limits *limits,
                                             uint32_t entry_capacity)
{
    if (limits == NULL || limits->max_pending == 0U ||
        limits->max_scratch == 0U || limits->global_work == 0U || limits->ingress_work == 0U ||
        limits->max_pending > DMP_HS_ATTEMPT_MAX || limits->max_scratch > DMP_HS_ATTEMPT_MAX) {
        return DMP_HS_INVALID;
    }
    memset(admission, 0, sizeof(*admission));
    memset(entries, 0, entry_capacity * sizeof(*entries));
    admission->pending_limit = limits->max_pending;
    admission->scratch_limit = limits->max_scratch;
    admission->global_limit = limits->global_work;
    admission->ingress_limit = limits->ingress_work;
    admission->entry_capacity = entry_capacity;
    admission->magic = DMP_HS_ADMISSION_MAGIC;
    return DMP_HS_OK;
}

dmp_hs_status dmp_hs_admission_init(dmp_hs_admission *admission,
                                    const dmp_hs_admission_limits *limits)
{
    struct shared_admission *registry = (struct shared_admission *)admission;

    if (registry == NULL) return DMP_HS_INVALID;
    return admission_init_capacity(&registry->header, registry->entries, limits,
                                   DMP_HS_ADMISSION_TOKEN_MAX);
}

static int admission_token_entry(dmp_hs_admission *admission, dmp_hs_admission_token token,
                                 struct admission_entry **entry)
{
    if (!admission_live(admission) || token.slot >= admission->entry_capacity) {
        return 0;
    }
    *entry = &admission_entries(admission)[token.slot];
    return (*entry)->used && (*entry)->token_live && (*entry)->generation == token.generation;
}

static int admission_next_generation(dmp_hs_admission *admission, uint64_t *generation)
{
    if (admission->generation_clock == UINT64_MAX) {
        admission->magic = 0U;
        return 0;
    }
    *generation = ++admission->generation_clock;
    return 1;
}

static int admission_reserve(dmp_hs_admission *admission, admission_kind kind,
                             dmp_hs_admission_token *token)
{
    struct admission_entry *entries;
    uint32_t index;
    uint32_t *used = NULL;
    uint32_t limit = 0U;

    if (!admission_live(admission) || token == NULL) return 0;
    if (kind == ADMISSION_PENDING) { used = &admission->pending_used; limit = admission->pending_limit; }
    if (kind == ADMISSION_SCRATCH) { used = &admission->scratch_used; limit = admission->scratch_limit; }
    if (used != NULL && *used >= limit) return 0;
    entries = admission_entries(admission);
    for (index = 0U; index < admission->entry_capacity; ++index) {
        struct admission_entry *entry = &entries[index];
        if (entry->used) continue;
        memset(entry, 0, sizeof(*entry));
        entry->used = 1;
        entry->token_live = 1;
        entry->kind = (uint8_t)kind;
        entry->references = 1U;
        if (!admission_next_generation(admission, &entry->generation)) {
            memset(entry, 0, sizeof(*entry));
            return 0;
        }
        entry->resource_slot = index;
        if (used != NULL) (*used)++;
        token->slot = index;
        token->generation = entry->generation;
        return 1;
    }
    return 0;
}

static int admission_reserve_cid(dmp_hs_admission *admission, uint32_t cid,
                                 dmp_hs_admission_token *token)
{
    struct admission_entry *entries;
    uint32_t index;
    uint32_t count = 0U;
    if (!admission_live(admission) || cid == 0U || token == NULL) return 0;
    entries = admission_entries(admission);
    for (index = 0U; index < admission->entry_capacity; ++index) {
        const struct admission_entry *entry = &entries[index];
        if (entry->used && entry->resource_slot == index && entry->kind == ADMISSION_CID) {
            count++;
            if (entry->value.cid == cid) return 0;
        }
    }
    if (count >= DMP_HS_ADMISSION_CID_MAX) return 0;
    if (!admission_reserve(admission, ADMISSION_CID, token)) return 0;
    entries[token->slot].value.cid = cid;
    return 1;
}

static int admission_reserve_key(dmp_hs_admission *admission, uint32_t namespace_id,
                                 uint32_t origin_id, uint64_t epoch,
                                 dmp_hs_admission_token *token)
{
    struct admission_entry *entries;
    uint32_t index;
    uint32_t count = 0U;
    if (!admission_live(admission) || token == NULL) return 0;
    entries = admission_entries(admission);
    for (index = 0U; index < admission->entry_capacity; ++index) {
        const struct admission_entry *entry = &entries[index];
        if (entry->used && entry->resource_slot == index && entry->kind == ADMISSION_KEY) {
            count++;
            if (entry->value.key.namespace_id == namespace_id &&
                entry->value.key.origin_id == origin_id &&
                entry->value.key.epoch == epoch) return 0;
        }
    }
    if (count >= DMP_HS_ADMISSION_KEY_MAX) return 0;
    if (!admission_reserve(admission, ADMISSION_KEY, token)) return 0;
    entries[token->slot].value.key.namespace_id = namespace_id;
    entries[token->slot].value.key.origin_id = origin_id;
    entries[token->slot].value.key.epoch = epoch;
    return 1;
}

static int admission_release_one(dmp_hs_admission *admission, dmp_hs_admission_token token)
{
    struct admission_entry *token_entry;
    struct admission_entry *resource;
    uint32_t resource_slot;
    if (!admission_token_entry(admission, token, &token_entry)) return 0;
    resource_slot = token_entry->resource_slot;
    if (resource_slot >= admission->entry_capacity) return 0;
    resource = &admission_entries(admission)[resource_slot];
    if (!resource->used || (resource_slot != token.slot &&
        resource->generation != token_entry->value.resource_generation) || resource->references == 0U) return 0;
    token_entry->token_live = 0;
    if (resource_slot != token.slot) memset(token_entry, 0, sizeof(*token_entry));
    resource->references--;
    if (resource->references == 0U) {
        if (resource->kind == ADMISSION_PENDING && admission->pending_used != 0U) admission->pending_used--;
        if (resource->kind == ADMISSION_SCRATCH && admission->scratch_used != 0U) admission->scratch_used--;
        memset(resource, 0, sizeof(*resource));
    }
    return 1;
}

dmp_hs_status dmp_hs_admission_retain(dmp_hs_admission *admission,
                                      dmp_hs_admission_token token,
                                      dmp_hs_admission_token *retained_token)
{
    struct admission_entry *entry;
    struct admission_entry *entries;
    struct admission_entry *resource;
    uint32_t resource_slot;
    uint32_t index;
    if (!admission_token_entry(admission, token, &entry) || retained_token == NULL) {
        return DMP_HS_STALE;
    }
    resource_slot = entry->resource_slot;
    if (resource_slot >= admission->entry_capacity) return DMP_HS_STALE;
    entries = admission_entries(admission);
    resource = &entries[resource_slot];
    if (!resource->used || (resource_slot != token.slot &&
        resource->generation != entry->value.resource_generation) || resource->references == UINT32_MAX)
        return DMP_HS_STALE;
    for (index = 0U; index < admission->entry_capacity; ++index) {
        struct admission_entry *copy = &entries[index];
        if (copy->used) continue;
        memset(copy, 0, sizeof(*copy));
        copy->used = 1;
        copy->token_live = 1;
        copy->kind = resource->kind;
        copy->resource_slot = resource_slot;
        copy->value.resource_generation = resource->generation;
        if (!admission_next_generation(admission, &copy->generation)) {
            memset(copy, 0, sizeof(*copy));
            return DMP_HS_REFUSED;
        }
        resource->references++;
        retained_token->slot = index;
        retained_token->generation = copy->generation;
        return DMP_HS_OK;
    }
    return DMP_HS_REFUSED;
}

dmp_hs_status dmp_hs_admission_release(dmp_hs_admission *admission,
                                       dmp_hs_admission_token token)
{
    struct admission_entry *entry;
    if (!admission_token_entry(admission, token, &entry) || entry->resource_slot == token.slot ||
        !admission_release_one(admission, token)) return DMP_HS_STALE;
    return DMP_HS_OK;
}

static int store_uleb32(uint8_t *out, size_t cap, size_t *written, uint32_t value)
{
    size_t used = 0U;
    if (out == NULL || written == NULL) {
        return 0;
    }
    do {
        uint8_t byte;
        if (used >= cap) {
            return 0;
        }
        byte = (uint8_t)(value & 0x7FU);
        value >>= 7U;
        if (value != 0U) {
            byte = (uint8_t)(byte | 0x80U);
        }
        out[used++] = byte;
    } while (value != 0U);
    *written = used;
    return 1;
}

static uint64_t now_ms(const dmp_hs *hs)
{
    return hs->ports.now_ms(hs->ports.ctx);
}

/* Noise's public SHA-256 API allocates inside noise_hashstate_new_by_id.
 * One HashState is created in dmp_hs_init and reused here, so offer and
 * accept do not allocate for the epoch label. */
static int sha256(NoiseHashState *state, const uint8_t *data, size_t length, uint8_t out[32])
{
    int error;

    if (state == NULL || data == NULL) {
        return 0;
    }
    error = noise_hashstate_hash_one(state, data, length, out, 32U);
    (void)noise_hashstate_reset(state);
    return error == NOISE_ERROR_NONE;
}

static int boot_epoch_of(NoiseHashState *state, const uint8_t attempt_id[16], uint64_t *epoch)
{
    uint8_t input[36];
    uint8_t hash[32];
    int ok;

    memcpy(input, "DMP2-SEC1-BOOT-EPOCH", 20U);
    memcpy(input + 20U, attempt_id, 16U);
    ok = sha256(state, input, sizeof(input), hash);
    if (ok) {
        *epoch = dmp_load_le64(hash);
    }
    wipe(input, sizeof(input));
    wipe(hash, sizeof(hash));
    return ok;
}

static int traffic_epoch_of(NoiseHashState *state, const uint8_t handshake_hash[32],
                            uint8_t direction, uint64_t *epoch)
{
    uint8_t input[48];
    uint8_t hash[32];
    int ok;

    memcpy(input, "DMP2-SEC1-EPOCH", 15U);
    memcpy(input + 15U, handshake_hash, 32U);
    input[47] = direction;
    ok = sha256(state, input, sizeof(input), hash);
    if (ok) {
        *epoch = dmp_load_le64(hash);
    }
    wipe(input, sizeof(input));
    wipe(hash, sizeof(hash));
    return ok;
}

static size_t noise_length(uint8_t mode, uint8_t flight)
{
    if (mode == 1U && flight == 1U) {
        return 48U;
    }
    if (mode == 1U && flight == 2U) {
        return 52U;
    }
    if (mode == 2U && flight == 1U) {
        return 32U;
    }
    if (mode == 2U && flight == 2U) {
        return 100U;
    }
    if (mode == 2U && flight == 3U) {
        return 64U;
    }
    return 0U;
}

static size_t payload_length(uint8_t mode, uint8_t flight)
{
    size_t noise = noise_length(mode, flight);

    if (noise == 0U) {
        return 0U;
    }
    return flight == 1U ? DMP_HS_PREFIX_LEN + noise : DMP_HS_CONT_LEN + noise;
}

static const char *suite_name(uint8_t mode)
{
    if (mode == 1U) {
        return "Noise_NNpsk0_25519_ChaChaPoly_SHA256";
    }
    if (mode == 2U) {
        return "Noise_XX_25519_ChaChaPoly_SHA256";
    }
    return NULL;
}

static uint32_t pending_count(const dmp_hs *hs)
{
    uint32_t count = 0U;
    uint32_t index;

    for (index = 0U; index < DMP_HS_ATTEMPT_MAX; ++index) {
        /* alloc_attempt() marks a slot used before reserve_pending(). Count
         * only acquired reservations so a new slot does not count itself. */
        if (hs->attempts[index].used && hs->attempts[index].pending_held &&
            !hs->attempts[index].terminal && !hs->attempts[index].active) {
            count++;
        }
    }
    return count;
}

static int take_cid(dmp_hs *hs, struct hs_attempt *attempt)
{
    uint32_t candidate = hs->next_cid == 0U ? 1U : hs->next_cid;
    uint32_t guard;

    for (guard = 0U; guard < 64U; ++guard) {
        if (admission_reserve_cid(hs->admission, candidate, &attempt->cid_token)) {
            attempt->local_rx_cid = candidate;
            hs->next_cid = candidate + 1U;
            if (hs->next_cid == 0U) {
                hs->next_cid = 1U;
            }
            return 1;
        }
        candidate++;
        if (candidate == 0U) {
            candidate = 1U;
        }
    }
    return 0;
}

static int reserve_pending(dmp_hs *hs, struct hs_attempt *attempt)
{
    if (pending_count(hs) >= hs->config.budget.max_pending ||
        !admission_reserve(hs->admission, ADMISSION_PENDING, &attempt->pending_token)) return 0;
    attempt->pending_held = true;
    return 1;
}

static int work_room(const dmp_hs *hs)
{
    const dmp_hs_budget *budget = &hs->config.budget;

    if (!admission_live(hs->admission) || hs->global_work >= budget->global_work || hs->ingress_work >= budget->ingress_work ||
        hs->admission->global_work >= hs->admission->global_limit ||
        hs->admission->ingress_work >= hs->admission->ingress_limit) {
        return 0;
    }
    if (hs->episode_open && hs->episode_work >= budget->episode_work) {
        return 0;
    }
    return 1;
}

static int charge(dmp_hs *hs)
{
    if (!work_room(hs)) {
        return 0;
    }
    hs->global_work++;
    hs->ingress_work++;
    hs->admission->global_work++;
    hs->admission->ingress_work++;
    if (hs->episode_open) {
        hs->episode_work++;
    }
    return 1;
}

static int traffic_room(const dmp_hs *hs, size_t bytes)
{
    const dmp_hs_budget *budget = &hs->config.budget;

    if (!hs->episode_open) {
        return 1;
    }
    if (hs->episode_traffic >= budget->episode_traffic) {
        return 0;
    }
    return bytes <= (size_t)(budget->episode_traffic - hs->episode_traffic);
}

static void add_traffic(dmp_hs *hs, size_t bytes)
{
    if (!hs->episode_open || bytes > UINT32_MAX) {
        return;
    }
    if (hs->episode_traffic > UINT32_MAX - (uint32_t)bytes) {
        hs->episode_traffic = UINT32_MAX;
        return;
    }
    hs->episode_traffic += (uint32_t)bytes;
}

static int release_scratch(dmp_hs *hs, struct hs_attempt *attempt)
{
    if (attempt->scratch_held) {
        if (hs->scratch_held > 0U) {
            hs->scratch_held--;
        }
        attempt->scratch_held = false;
        if (!admission_release_one(hs->admission, attempt->scratch_token)) {
            admission_fail_closed(hs);
            return 0;
        }
    }
    return admission_live(hs->admission);
}

static int reserve_scratch(dmp_hs *hs, struct hs_attempt *attempt)
{
    if (attempt->scratch_held) {
        return 1;
    }
    if (hs->scratch_held >= hs->config.budget.max_scratch ||
        !admission_reserve(hs->admission, ADMISSION_SCRATCH, &attempt->scratch_token)) {
        return 0;
    }
    hs->scratch_held++;
    attempt->scratch_held = true;
    return 1;
}

static void close_crypto(dmp_hs *hs, struct hs_attempt *attempt)
{
    if (attempt->handshake_open) {
        (void)dmp_provider_handshake_close(hs->provider, &attempt->handshake);
        attempt->handshake_open = false;
    }
    if (attempt->send_open) {
        (void)dmp_provider_cipher_close(hs->provider, &attempt->send_cipher);
        attempt->send_open = false;
    }
    if (attempt->recv_open) {
        (void)dmp_provider_cipher_close(hs->provider, &attempt->recv_cipher);
        attempt->recv_open = false;
    }
    wipe(attempt->ephemeral, sizeof(attempt->ephemeral));
    wipe(attempt->psk, sizeof(attempt->psk));
    wipe(attempt->prologue, sizeof(attempt->prologue));
    if (attempt->awaiting) {
        uint8_t slot = (uint8_t)(attempt->read_flight - 1U);
        wipe(attempt->seen[slot], sizeof attempt->seen[slot]);
        attempt->seen_len[slot] = 0U;
        attempt->awaiting = false;
    }
}

/* S3.1 allows any jitter. This build uses zero until a deployment defines a distribution. */
static void schedule_restart(dmp_hs *hs)
{
    uint64_t now = now_ms(hs);
    const uint32_t jitter_ms = 0U;
    uint32_t backoff = hs->config.budget.restart_backoff_ms;
    uint64_t delay = (uint64_t)backoff + (uint64_t)jitter_ms;

    hs->next_attempt_ms = delay > UINT64_MAX - now ? UINT64_MAX : now + delay;
}

static void release_admission_checked(dmp_hs *hs, dmp_hs_admission_token token)
{
    if (!admission_release_one(hs->admission, token)) {
        admission_fail_closed(hs);
    }
}

static void release_attempt_keys(dmp_hs *hs, struct hs_attempt *attempt)
{
    if (attempt->key_i_held) {
        release_admission_checked(hs, attempt->key_i_token);
        attempt->key_i_held = false;
    }
    if (attempt->key_r_held) {
        release_admission_checked(hs, attempt->key_r_token);
        attempt->key_r_held = false;
    }
}

static void abort_attempt(dmp_hs *hs, struct hs_attempt *attempt, dmp_hs_view view)
{
    if (!attempt->used || attempt->terminal) {
        return;
    }
    attempt->terminal = true;
    attempt->candidate = false;
    attempt->enrolled = false;
    attempt->active = false;
    attempt->waiting_ready = false;
    attempt->ready_sent = false;
    attempt->protected_len = 0U;
#if DMP_ENABLE_TEST_APIS
    attempt->accepted_len = 0U;
#endif
    wipe(attempt->protected_frame, sizeof(attempt->protected_frame));
#if DMP_ENABLE_TEST_APIS
    wipe(attempt->accepted, sizeof(attempt->accepted));
#endif
    dmp_replay_window_clear(&attempt->replay);
    attempt->view = view;
    attempt->generation = ++hs->generation_clock;
    attempt->expect_flight = 0U;
    attempt->cached_len = 0U;
    attempt->cached_flight = 0U;
    attempt->cached_tx_fragment_count = 0U;
    memset(attempt->cached_tx_fragments, 0, sizeof(attempt->cached_tx_fragments));
    attempt->cached_tx_permit_open = 0U;
    attempt->cached_tx_retransmit = 0U;
    attempt->cached_tx_refunded = 0U;
    close_crypto(hs, attempt);
    release_scratch(hs, attempt);
    if (attempt->pending_held) {
        attempt->pending_held = false;
        release_admission_checked(hs, attempt->pending_token);
    }
    if (attempt->cid_token.generation != 0U) {
        release_admission_checked(hs, attempt->cid_token);
        memset(&attempt->cid_token, 0, sizeof(attempt->cid_token));
    }
    release_attempt_keys(hs, attempt);
    wipe(attempt->remote_public, sizeof(attempt->remote_public));
    wipe(attempt->handshake_hash, sizeof(attempt->handshake_hash));
    attempt->remote_public_valid = false;
    attempt->hash_valid = false;
    if (attempt->initiator) {
        schedule_restart(hs);
    }
}

static int episode_finished(const dmp_hs *hs, uint64_t now)
{
    uint64_t end;

    if (!hs->episode_open) {
        return 1;
    }
    if (hs->config.budget.episode_deadline_ms > UINT64_MAX - hs->episode_start_ms) {
        end = UINT64_MAX;
    } else {
        end = hs->episode_start_ms + hs->config.budget.episode_deadline_ms;
    }
    if (now >= end) {
        return 1;
    }
    return hs->episode_attempts_used >= hs->config.budget.episode_attempts;
}

static struct hs_attempt *alloc_attempt(dmp_hs *hs)
{
    uint32_t index;

    if (pending_count(hs) >= hs->config.budget.max_pending) {
        return NULL;
    }
    for (index = 0U; index < DMP_HS_ATTEMPT_MAX; ++index) {
        struct hs_attempt *attempt = &hs->attempts[index];

        if (!attempt->used || attempt->terminal) {
            close_crypto(hs, attempt);
            memset(attempt, 0, sizeof(*attempt));
            attempt->used = true;
            attempt->generation = ++hs->generation_clock;
            return attempt;
        }
    }
    return NULL;
}

static uint32_t attempt_index(const dmp_hs *hs, const struct hs_attempt *attempt)
{
    return (uint32_t)(attempt - hs->attempts);
}

static struct hs_attempt *find_attempt(dmp_hs *hs, const uint8_t attempt_id[16])
{
    uint32_t index;

    for (index = 0U; index < DMP_HS_ATTEMPT_MAX; ++index) {
        struct hs_attempt *attempt = &hs->attempts[index];

        if (attempt->used && !attempt->terminal &&
            memcmp(attempt->attempt_id, attempt_id, 16U) == 0) {
            return attempt;
        }
    }
    return NULL;
}

static void build_prologue(uint8_t prologue[DMP_HS_PROLOGUE_LEN], const uint8_t prefix[DMP_HS_PREFIX_LEN])
{
    memcpy(prologue, "DMP2-SEC1-BOOT", 14U);
    memcpy(prologue + 14U, prefix, 3U);
    memcpy(prologue + 17U, prefix + 4U, 68U);
}

static void build_prefix(struct hs_attempt *attempt)
{
    memset(attempt->prefix, 0, sizeof(attempt->prefix));
    attempt->prefix[0] = 2U;
    attempt->prefix[1] = attempt->mode;
    attempt->prefix[2] = attempt->cipher;
    attempt->prefix[3] = 1U;
    memcpy(attempt->prefix + 4U, attempt->attempt_id, 16U);
    dmp_store_le32(attempt->prefix + 20U, attempt->namespace_id);
    dmp_store_le32(attempt->prefix + 24U, attempt->initiator_id);
    dmp_store_le32(attempt->prefix + 28U, attempt->responder_id);
    memcpy(attempt->prefix + 32U, attempt->profile_hash, 32U);
    dmp_store_le32(attempt->prefix + 64U, attempt->key_hint);
    dmp_store_le32(attempt->prefix + 68U, attempt->local_rx_cid);
    build_prologue(attempt->prologue, attempt->prefix);
}

static int open_handshake(dmp_hs *hs, struct hs_attempt *attempt)
{
    dmp_provider_handshake_keys keys;
    const char *name = suite_name(attempt->mode);
    int role = attempt->initiator ? DMP_PROVIDER_ROLE_INITIATOR : DMP_PROVIDER_ROLE_RESPONDER;
    dmp_provider_status status;

    if (name == NULL) {
        DMP_HS_QUAL_DIAGNOSTIC(hs, "provider-suite", DMP_HS_UNSUPPORTED);
        return 0;
    }
    memset(&keys, 0, sizeof(keys));
    keys.local_ephemeral = attempt->ephemeral;
    keys.local_ephemeral_len = 32U;
    keys.prologue = attempt->prologue;
    keys.prologue_len = DMP_HS_PROLOGUE_LEN;
    if (attempt->mode == 1U) {
        keys.psk = attempt->psk;
        keys.psk_len = 32U;
    } else {
        keys.local_static = hs->config.local_static;
        keys.local_static_len = 32U;
    }
    status = dmp_provider_handshake_open(hs->provider, &attempt->handshake, name, role, &keys);
    if (status != DMP_PROVIDER_OK) {
        DMP_HS_QUAL_DIAGNOSTIC(hs, "provider-open", status);
        return 0;
    }
    attempt->handshake_open = true;
    return 1;
}

static void store_flight(struct hs_attempt *attempt, uint8_t slot,
                         const uint8_t *bytes, size_t length)
{
    memcpy(attempt->seen[slot], bytes, length);
    if (length < DMP_HS_PAYLOAD_MAX) {
        memset(attempt->seen[slot] + length, 0, DMP_HS_PAYLOAD_MAX - length);
    }
    attempt->seen_len[slot] = (uint16_t)length;
}

static void reset_cached_flight_tx(struct hs_attempt *attempt, int retransmit)
{
    attempt->cached_tx_fragment_count = 0U;
    memset(attempt->cached_tx_fragments, 0, sizeof(attempt->cached_tx_fragments));
    attempt->cached_tx_permit_open = 1U;
    attempt->cached_tx_retransmit = retransmit != 0;
    attempt->cached_tx_refunded = 0U;
}

static int cached_flight_tx_has_fragment(const struct hs_attempt *attempt,
                                         uint32_t fragment_index)
{
    return (attempt->cached_tx_fragments[fragment_index / 8U] &
            (uint8_t)(1U << (fragment_index % 8U))) != 0U;
}

static int cached_flight_tx_has_any_fragment(const struct hs_attempt *attempt)
{
    size_t index;

    for (index = 0U; index < sizeof(attempt->cached_tx_fragments); ++index) {
        if (attempt->cached_tx_fragments[index] != 0U) return 1;
    }
    return 0;
}

static int cached_flight_tx_all_fragments(const struct hs_attempt *attempt)
{
    uint32_t index;

    if (attempt->cached_tx_fragment_count == 0U) return 0;
    for (index = 0U; index < attempt->cached_tx_fragment_count; ++index) {
        if (!cached_flight_tx_has_fragment(attempt, index)) return 0;
    }
    return 1;
}

static int write_flight(dmp_hs *hs, struct hs_attempt *attempt, uint8_t flight)
{
    uint8_t noise[100];
    uint8_t body[4];
    size_t noise_len = 0U;
    size_t prefix_len = flight == 1U ? DMP_HS_PREFIX_LEN : DMP_HS_CONT_LEN;
    size_t total;
    size_t expect = noise_length(attempt->mode, flight);
    const uint8_t *plain = NULL;
    size_t plain_len = 0U;
    dmp_provider_status status;

    if (expect == 0U) {
        DMP_HS_QUAL_DIAGNOSTIC(hs, "flight-size-invalid", DMP_HS_INVALID);
        return 0;
    }
    if (!charge(hs)) {
        DMP_HS_QUAL_DIAGNOSTIC(hs, "flight-work-budget", DMP_HS_REFUSED);
        return 0;
    }
    if (!traffic_room(hs, prefix_len + expect)) {
        DMP_HS_QUAL_DIAGNOSTIC(hs, "flight-traffic-budget", DMP_HS_REFUSED);
        return 0;
    }
    if (flight == 2U) {
        dmp_store_le32(body, attempt->local_rx_cid);
        plain = body;
        plain_len = 4U;
    }
    status = dmp_provider_handshake_write(hs->provider, &attempt->handshake, plain, plain_len,
                                          noise, sizeof(noise), &noise_len);
    wipe(body, sizeof(body));
    if (status != DMP_PROVIDER_OK || noise_len != expect || prefix_len + noise_len > DMP_HS_PAYLOAD_MAX) {
        DMP_HS_QUAL_DIAGNOSTIC(hs, status != DMP_PROVIDER_OK ? "provider-write" : "flight-length",
                               status != DMP_PROVIDER_OK ? status : DMP_HS_INVALID);
        wipe(noise, sizeof(noise));
        return 0;
    }
    total = prefix_len + noise_len;
    if (flight == 1U) {
        memcpy(attempt->cached, attempt->prefix, DMP_HS_PREFIX_LEN);
    } else {
        attempt->cached[0] = 2U;
        attempt->cached[1] = flight;
        memcpy(attempt->cached + 2U, attempt->attempt_id, 16U);
    }
    memcpy(attempt->cached + prefix_len, noise, noise_len);
    wipe(noise, sizeof(noise));
    attempt->cached_len = (uint16_t)total;
    attempt->cached_flight = flight;
    reset_cached_flight_tx(attempt, 0);
    attempt->noise_writes++;
    add_traffic(hs, total);
    if (flight == 1U) {
        store_flight(attempt, 0U, attempt->cached, total);
        attempt->seen_ok[0] = 1U;
    }
    return 1;
}

static int epoch_collision(const dmp_hs *hs, uint32_t origin, uint64_t epoch)
{
    uint32_t index;

    for (index = 0U; index < DMP_HS_ASSOCIATION_MAX; ++index) {
        if (hs->retained_used[index] && hs->retained[index].namespace_id == hs->config.namespace_id &&
            hs->retained[index].origin_id == origin && hs->retained[index].epoch == epoch) {
            return 1;
        }
    }
    return 0;
}

static dmp_hs_status finish_candidate(dmp_hs *hs, struct hs_attempt *attempt)
{
    uint8_t hash[32];
    dmp_provider_status status;

    memset(hash, 0, sizeof(hash));
    status = dmp_provider_handshake_hash(hs->provider, &attempt->handshake, hash);
    if (status != DMP_PROVIDER_OK ||
        !traffic_epoch_of(hs->epoch_hash, hash, 0U, &attempt->epoch_i) ||
        !traffic_epoch_of(hs->epoch_hash, hash, 1U, &attempt->epoch_r)) {
        wipe(hash, sizeof(hash));
        abort_attempt(hs, attempt, DMP_HS_VIEW_REJECTED);
        return DMP_HS_ABORTED;
    }
    memcpy(attempt->handshake_hash, hash, 32U);
    attempt->hash_valid = true;
    wipe(hash, sizeof(hash));
    if (epoch_collision(hs, attempt->initiator_id, attempt->epoch_i) ||
        epoch_collision(hs, attempt->responder_id, attempt->epoch_r) ||
        !admission_reserve_key(hs->admission, attempt->namespace_id, attempt->initiator_id,
                               attempt->epoch_i, &attempt->key_i_token)) {
        abort_attempt(hs, attempt, DMP_HS_VIEW_REJECTED);
        return DMP_HS_ABORTED;
    }
    attempt->key_i_held = true;
    if (!admission_reserve_key(hs->admission, attempt->namespace_id, attempt->responder_id,
                               attempt->epoch_r, &attempt->key_r_token)) {
        abort_attempt(hs, attempt, DMP_HS_VIEW_REJECTED);
        return DMP_HS_ABORTED;
    }
    attempt->key_r_held = true;
    status = dmp_provider_handshake_split(hs->provider, &attempt->handshake, &attempt->send_cipher,
                                          &attempt->recv_cipher);
    if (status != DMP_PROVIDER_OK) {
        abort_attempt(hs, attempt, DMP_HS_VIEW_REJECTED);
        return DMP_HS_ABORTED;
    }
    attempt->send_open = true;
    attempt->recv_open = true;
    attempt->split_ms = now_ms(hs);
    attempt->next_pn = 0U;
    attempt->next_seq = 0U;
    dmp_replay_window_init(&attempt->replay, hs->replay_width);
    (void)dmp_provider_handshake_close(hs->provider, &attempt->handshake);
    attempt->handshake_open = false;
    wipe(attempt->ephemeral, sizeof(attempt->ephemeral));
    wipe(attempt->psk, sizeof(attempt->psk));
    wipe(attempt->prologue, sizeof(attempt->prologue));
    attempt->expect_flight = 0U;
    attempt->candidate = true;
    if (attempt->mode == 2U && !hs->config.has_pin && hs->config.pairing_allowed) {
        attempt->view = DMP_HS_VIEW_AWAITING_VERIFICATION;
    } else {
        attempt->view = DMP_HS_VIEW_CANDIDATE;
    }
    return DMP_HS_CANDIDATE;
}

static int decrypted_payload_ok(struct hs_attempt *attempt, uint8_t flight, const uint8_t *payload,
                                size_t payload_len)
{
    uint32_t cid;

    if (flight == 2U) {
        if (payload_len != 4U) {
            return 0;
        }
        cid = dmp_load_le32(payload);
        if (cid == 0U) {
            return 0;
        }
        attempt->remote_rx_cid = cid;
        return 1;
    }
    return payload_len == 0U;
}

static int peer_key_ok(dmp_hs *hs, struct hs_attempt *attempt)
{
    uint8_t remote[32];
    dmp_provider_status status;

    if (attempt->mode != 2U) {
        return 1;
    }
    memset(remote, 0, sizeof(remote));
    status = dmp_provider_handshake_remote_public(hs->provider, &attempt->handshake, remote);
    if (status == DMP_PROVIDER_REJECTED) {
        wipe(remote, sizeof(remote));
        return 1;
    }
    if (status != DMP_PROVIDER_OK) {
        wipe(remote, sizeof(remote));
        return 0;
    }
    memcpy(attempt->remote_public, remote, 32U);
    attempt->remote_public_valid = true;
    wipe(remote, sizeof(remote));
    if (hs->config.has_pin) {
        return memcmp(attempt->remote_public, hs->config.pinned_remote, 32U) == 0;
    }
    return hs->config.pairing_allowed != 0;
}

static uint32_t flight_sender(const struct hs_attempt *attempt, uint8_t flight)
{
    return flight == 2U ? attempt->responder_id : attempt->initiator_id;
}

static int outer_matches(const dmp_hs *hs, const struct hs_attempt *attempt, uint8_t flight,
                         const dmp_hs_ingress *ingress)
{
    return ingress->origin_id == flight_sender(attempt, flight) &&
           ingress->destination_id == hs->config.local_id &&
           ingress->namespace_id == attempt->namespace_id &&
           ingress->context_epoch == attempt->boot_epoch && ingress->seq == flight &&
           !ingress->route_to_root && !ingress->route_broadcast;
}

static int retransmit_cached(dmp_hs *hs, struct hs_attempt *attempt)
{
    if (attempt->cached_len == 0U || now_ms(hs) >= attempt->deadline_ms) {
        return 0;
    }
    /* Do not start another logical flight while a fragmented flight is only
     * partly accepted by the binding. Finish those slices under the existing
     * permit first; after a complete flight the peer may request a retry. */
    if (attempt->cached_tx_permit_open &&
        cached_flight_tx_has_any_fragment(attempt) &&
        !cached_flight_tx_all_fragments(attempt)) {
        return 0;
    }
    /* A transport BUSY returned the unused send grant. Repeated retry requests
     * keep using that same permit instead of charging a fresh response. */
    if (attempt->cached_tx_permit_open && attempt->cached_tx_retransmit &&
        attempt->cached_tx_refunded &&
        !cached_flight_tx_has_any_fragment(attempt)) {
        return 1;
    }
    if (attempt->retransmits >= hs->config.budget.cached_responses ||
        !traffic_room(hs, attempt->cached_len)) {
        return 0;
    }
    attempt->retransmits++;
    add_traffic(hs, attempt->cached_len);
    reset_cached_flight_tx(attempt, 1);
    return 1;
}

static int fill_entropy(dmp_hs *hs, uint8_t *bytes, size_t size)
{
    if (hs->ports.entropy == NULL || hs->ports.entropy(hs->ports.ctx, bytes, size) != 0) {
        wipe(bytes, size);
        return 0;
    }
    return 1;
}

static void copy_identity(dmp_hs *hs, struct hs_attempt *attempt, bool initiator)
{
    attempt->initiator = initiator;
    attempt->mode = hs->config.mode;
    attempt->cipher = hs->config.cipher;
    attempt->namespace_id = hs->config.namespace_id;
    attempt->initiator_id = initiator ? hs->config.local_id : hs->config.peer_id;
    attempt->responder_id = initiator ? hs->config.peer_id : hs->config.local_id;
    attempt->key_hint = hs->config.mode == 2U ? 0U : hs->config.key_hint;
    memcpy(attempt->profile_hash, hs->config.profile_hash, 32U);
    if (hs->config.mode == 1U && hs->config.has_psk) {
        memcpy(attempt->psk, hs->config.psk, 32U);
    }
    {
        uint64_t now = now_ms(hs);
        uint32_t life = hs->config.budget.attempt_deadline_ms;

        attempt->deadline_ms = life > UINT64_MAX - now ? UINT64_MAX : now + life;
    }
    if (hs->config.pairing_allowed) {
        attempt->view = DMP_HS_VIEW_PAIRING_ALLOWED;
    }
}

static int read_noise(dmp_hs *hs, struct hs_attempt *attempt, const uint8_t *message, size_t message_len,
                      uint8_t *payload, size_t payload_cap, size_t *payload_len)
{
    dmp_provider_status status;

    attempt->noise_reads++;
    hs->total_reads++;
    status = dmp_provider_handshake_read(hs->provider, &attempt->handshake, message, message_len, payload,
                                        payload_cap, payload_len);
    return status == DMP_PROVIDER_OK;
}

static dmp_hs_status fail_read(dmp_hs *hs, struct hs_attempt *attempt)
{
    abort_attempt(hs, attempt, DMP_HS_VIEW_REJECTED);
    return DMP_HS_ABORTED;
}

static dmp_hs_status hold_for_accept(struct hs_attempt *attempt, const dmp_hs_ingress *ingress,
                                     uint8_t flight, dmp_hs_completion *completion, dmp_hs *hs)
{
    uint8_t slot = (uint8_t)(flight - 1U);
    if (completion == NULL || ingress->payload_len > DMP_HS_PAYLOAD_MAX ||
        slot >= 3U || attempt->seen_ok[slot]) {
        return fail_read(hs, attempt);
    }
    store_flight(attempt, slot, ingress->payload, ingress->payload_len);
    attempt->read_flight = flight;
    attempt->awaiting = true;
    completion->attempt_index = attempt_index(hs, attempt);
    completion->flight = flight;
    completion->generation = attempt->generation;
    return DMP_HS_AWAITING;
}

static dmp_hs_status read_expected(dmp_hs *hs, struct hs_attempt *attempt, uint8_t flight,
                                   const dmp_hs_ingress *ingress, dmp_hs_completion *completion)
{
    uint8_t payload[16];
    size_t payload_len = 0U;
    size_t prefix_len = flight == 1U ? DMP_HS_PREFIX_LEN : DMP_HS_CONT_LEN;
    size_t expect = payload_length(attempt->mode, flight);

    memset(payload, 0, sizeof(payload));
    if (!outer_matches(hs, attempt, flight, ingress) || ingress->payload_len != expect) {
        if (!charge(hs)) {
            return DMP_HS_REFUSED;
        }
        return DMP_HS_DROPPED;
    }
    if (!traffic_room(hs, ingress->payload_len) || !charge(hs) || !reserve_scratch(hs, attempt)) {
        return DMP_HS_REFUSED;
    }
    if (ingress->payload_len < prefix_len ||
        !read_noise(hs, attempt, ingress->payload + prefix_len, ingress->payload_len - prefix_len, payload,
                    sizeof(payload), &payload_len) ||
        !decrypted_payload_ok(attempt, flight, payload, payload_len) || !peer_key_ok(hs, attempt)) {
        wipe(payload, sizeof(payload));
        return fail_read(hs, attempt);
    }
    wipe(payload, sizeof(payload));
    add_traffic(hs, ingress->payload_len);
    return hold_for_accept(attempt, ingress, flight, completion, hs);
}

static int admit_burst(dmp_hs *hs)
{
    uint64_t now = now_ms(hs);
    uint32_t window = hs->config.budget.admit_window_ms;
    uint32_t burst = hs->config.budget.admit_burst;

    if (burst == 0U) {
        return 0;
    }
    if (window == 0U) {
        if (hs->admits_in_window >= burst) {
            return 0;
        }
        hs->admits_in_window++;
        return 1;
    }
    if (hs->admit_window_start == 0U || now - hs->admit_window_start >= window) {
        hs->admit_window_start = now;
        hs->admits_in_window = 0U;
    }
    if (hs->admits_in_window >= burst) {
        return 0;
    }
    hs->admits_in_window++;
    return 1;
}

static dmp_hs_status admit_flight1(dmp_hs *hs, const dmp_hs_ingress *ingress, dmp_hs_completion *completion)
{
    struct hs_attempt *attempt;
    uint8_t mode;
    uint8_t cipher;
    uint32_t initiator_id;
    uint32_t responder_id;
    uint32_t namespace_id;
    uint32_t key_hint;
    uint32_t remote_cid;
    uint64_t epoch = 0U;
    size_t expect;

    if (ingress->payload_len < DMP_HS_PREFIX_LEN) {
        (void)charge(hs);
        return DMP_HS_DROPPED;
    }
    mode = ingress->payload[1];
    cipher = ingress->payload[2];
    initiator_id = dmp_load_le32(ingress->payload + 24U);
    responder_id = dmp_load_le32(ingress->payload + 28U);
    namespace_id = dmp_load_le32(ingress->payload + 20U);
    key_hint = dmp_load_le32(ingress->payload + 64U);
    remote_cid = dmp_load_le32(ingress->payload + 68U);
    if (mode != hs->config.mode || cipher != 1U || cipher != hs->config.cipher ||
        initiator_id == responder_id || responder_id != hs->config.local_id ||
        initiator_id != hs->config.peer_id || namespace_id != hs->config.namespace_id ||
        memcmp(ingress->payload + 32U, hs->config.profile_hash, 32U) != 0) {
        (void)charge(hs);
        return mode != hs->config.mode || cipher != 1U ? DMP_HS_UNSUPPORTED : DMP_HS_DROPPED;
    }
    if ((mode == 2U && key_hint != 0U) || (mode == 1U && key_hint != hs->config.key_hint) || remote_cid == 0U) {
        (void)charge(hs);
        return DMP_HS_DROPPED;
    }
    if (mode == 2U && !hs->config.has_pin && !hs->config.pairing_allowed) {
        (void)charge(hs);
        return DMP_HS_DROPPED;
    }
    expect = payload_length(mode, 1U);
    if (ingress->payload_len != expect) {
        (void)charge(hs);
        return DMP_HS_DROPPED;
    }
    if (!boot_epoch_of(hs->epoch_hash, ingress->payload + 4U, &epoch) ||
        ingress->context_epoch != epoch ||
        ingress->origin_id != initiator_id || ingress->destination_id != hs->config.local_id ||
        ingress->seq != 1U) {
        (void)charge(hs);
        return DMP_HS_DROPPED;
    }
    if (pending_count(hs) >= hs->config.budget.max_pending ||
        hs->scratch_held >= hs->config.budget.max_scratch ||
        hs->admission->scratch_used >= hs->admission->scratch_limit || !traffic_room(hs, expect) ||
        !work_room(hs)) {
        return DMP_HS_REFUSED;
    }
    if (!admit_burst(hs)) {
        return DMP_HS_REFUSED;
    }
    attempt = alloc_attempt(hs);
    if (attempt == NULL) {
        return DMP_HS_REFUSED;
    }
    if (!reserve_pending(hs, attempt)) {
        abort_attempt(hs, attempt, DMP_HS_VIEW_REJECTED);
        return DMP_HS_REFUSED;
    }
    if (!take_cid(hs, attempt)) {
        abort_attempt(hs, attempt, DMP_HS_VIEW_REJECTED);
        return DMP_HS_REFUSED;
    }
    if (!reserve_scratch(hs, attempt)) {
        abort_attempt(hs, attempt, DMP_HS_VIEW_REJECTED);
        return DMP_HS_REFUSED;
    }
    copy_identity(hs, attempt, false);
    memcpy(attempt->attempt_id, ingress->payload + 4U, 16U);
    memcpy(attempt->prefix, ingress->payload, DMP_HS_PREFIX_LEN);
    attempt->boot_epoch = epoch;
    attempt->remote_rx_cid = remote_cid;
    build_prologue(attempt->prologue, attempt->prefix);
    if (!fill_entropy(hs, attempt->ephemeral, 32U) || !open_handshake(hs, attempt)) {
        return fail_read(hs, attempt);
    }
    {
        dmp_hs_status status = read_expected(hs, attempt, 1U, ingress, completion);

        if (status != DMP_HS_AWAITING && attempt->used && !attempt->terminal) {
            abort_attempt(hs, attempt, DMP_HS_VIEW_REJECTED);
        }
        return status;
    }
}

static int extract_flight(const dmp_hs_ingress *ingress, uint8_t *flight, uint8_t attempt_id[16])
{
    if (ingress->payload == NULL) {
        return 0;
    }
    if (ingress->seq == 1U) {
        if (ingress->payload_len < 20U || ingress->payload[0] != 2U || ingress->payload[3] != 1U) {
            return 0;
        }
        *flight = 1U;
        memcpy(attempt_id, ingress->payload + 4U, 16U);
        return 1;
    }
    if (ingress->seq == 2U || ingress->seq == 3U) {
        if (ingress->payload_len < DMP_HS_CONT_LEN || ingress->payload[0] != 2U ||
            ingress->payload[1] != ingress->seq) {
            return 0;
        }
        *flight = (uint8_t)ingress->seq;
        memcpy(attempt_id, ingress->payload + 2U, 16U);
        return 1;
    }
    return 0;
}

static dmp_hs_status hold_partial(dmp_hs *hs, const dmp_hs_ingress *ingress)
{
    uint32_t index;
    uint8_t flight;
    size_t overlap;

    if (ingress->payload == NULL || ingress->payload_len > DMP_HS_PAYLOAD_MAX ||
        ingress->payload_len > hs->config.budget.provisional_bytes) {
        return DMP_HS_DROPPED;
    }
    for (index = 0U; index < DMP_HS_ATTEMPT_MAX; ++index) {
        struct hs_attempt *attempt = &hs->attempts[index];

        if (!attempt->used) {
            continue;
        }
        for (flight = 0U; flight < 3U; ++flight) {
            overlap = attempt->seen_len[flight] < ingress->payload_len ? attempt->seen_len[flight]
                                                                       : ingress->payload_len;
            if (attempt->seen_ok[flight] && overlap > 0U &&
                memcmp(attempt->seen[flight], ingress->payload, overlap) != 0) {
                (void)charge(hs);
                return DMP_HS_DROPPED;
            }
        }
    }
    if (hs->partial_used) {
        overlap = hs->partial_len < ingress->payload_len ? hs->partial_len : ingress->payload_len;
        if (overlap > 0U && memcmp(hs->partial, ingress->payload, overlap) != 0) {
            (void)charge(hs);
            return DMP_HS_DROPPED;
        }
        if (ingress->payload_len <= hs->partial_len) {
            return DMP_HS_DROPPED;
        }
    }
    memcpy(hs->partial, ingress->payload, ingress->payload_len);
    if (ingress->payload_len < DMP_HS_PAYLOAD_MAX) {
        memset(hs->partial + ingress->payload_len, 0, DMP_HS_PAYLOAD_MAX - ingress->payload_len);
    }
    hs->partial_len = (uint16_t)ingress->payload_len;
    hs->partial_used = 1;
    return DMP_HS_DROPPED;
}

static const struct hs_attempt *attempt_at(const dmp_hs *hs, uint32_t index)
{
    if (!live(hs) || index >= DMP_HS_ATTEMPT_MAX || !hs->attempts[index].used) {
        return NULL;
    }
    return &hs->attempts[index];
}

size_t dmp_hs_size(void)
{
    return sizeof(dmp_hs);
}

dmp_hs_status dmp_hs_entropy(dmp_hs *hs, uint8_t *bytes, size_t size)
{
    if (!live(hs) || (size != 0U && bytes == NULL)) {
        return DMP_HS_INVALID;
    }
    if (size == 0U) {
        return DMP_HS_OK;
    }
    return fill_entropy(hs, bytes, size) ? DMP_HS_OK : DMP_HS_ABORTED;
}

size_t dmp_hs_attempt_size(void)
{
    return sizeof(struct hs_attempt);
}

uint32_t dmp_hs_replay_width(const dmp_hs *hs)
{
    return live(hs) ? hs->replay_width : 0U;
}

static dmp_hs_status hs_init_with_owner(dmp_hs *hs, dmp_provider *provider,
                                        const dmp_hs_config *config, const dmp_hs_ports *ports,
                                        dmp_hs_admission *admission, int local_owner)
{
#if DMP_HS_SHARED_ADMISSION_ONLY
    if (local_owner) {
        return DMP_HS_UNSUPPORTED;
    }
#endif
    if (hs == NULL || provider == NULL || config == NULL || ports == NULL || ports->now_ms == NULL ||
        ports->entropy == NULL) {
        return DMP_HS_INVALID;
    }
    if (config->cipher == 2U) {
        return DMP_HS_UNSUPPORTED;
    }
    if ((config->mode != 1U && config->mode != 2U) || config->cipher != 1U ||
        config->local_id == config->peer_id || config->budget.max_pending > DMP_HS_ATTEMPT_MAX ||
        config->budget.max_scratch > DMP_HS_ATTEMPT_MAX ||
        config->confirmation_route_ttl > 15U || (!local_owner && !admission_live(admission))) {
        return DMP_HS_INVALID;
    }
    if (config->mode == 1U && !config->has_psk) {
        return DMP_HS_INVALID;
    }
    if (config->mode == 2U && (!config->has_static || config->key_hint != 0U)) {
        return DMP_HS_INVALID;
    }
    /* SEC-1 allows W up to 65536. This build rejects anything above
     * DMP_REPLAY_WINDOW_MAX (default 1024) because the bitmap is that size.
     * Zero still selects the default 1024, which the ceiling must hold. */
    if (config->budget.replay_window != 0U &&
        (config->budget.replay_window < DMP_REPLAY_WINDOW_MIN ||
         config->budget.replay_window > DMP_REPLAY_WINDOW_MAX ||
         (config->budget.replay_window & (config->budget.replay_window - 1U)) != 0U)) {
        return DMP_HS_INVALID;
    }
    if (config->budget.failed_aead_limit > DMP_HS_AEAD_CEILING) {
        return DMP_HS_INVALID;
    }
    memset(hs, 0, sizeof(*hs));
    hs->provider = provider;
    hs->admission = admission;
#if !DMP_HS_SHARED_ADMISSION_ONLY
    if (local_owner) {
        dmp_hs_admission_limits limits;
        limits.max_pending = config->budget.max_pending == 0U ? 1U : config->budget.max_pending;
        limits.max_scratch = config->budget.max_scratch == 0U ? 1U : config->budget.max_scratch;
        limits.global_work = config->budget.global_work == 0U ? 1U : config->budget.global_work;
        limits.ingress_work = config->budget.ingress_work == 0U ? 1U : config->budget.ingress_work;
        hs->admission = &hs->local_admission.header;
        if (admission_init_capacity(hs->admission, hs->local_admission.entries, &limits,
                                    DMP_HS_LOCAL_ADMISSION_TOKEN_MAX) != DMP_HS_OK) {
            wipe(hs, sizeof(*hs));
            return DMP_HS_INVALID;
        }
    }
#endif
    hs->config = *config;
    hs->ports = *ports;
    hs->later_remaining = config->budget.later_episodes;
    hs->next_cid = config->next_rx_cid == 0U ? 1U : config->next_rx_cid;
    hs->replay_width = config->budget.replay_window == 0U ? DMP_REPLAY_WINDOW_DEFAULT
                                                          : config->budget.replay_window;
    hs->failed_limit = config->budget.failed_aead_limit == 0U ? DMP_HS_AEAD_CEILING
                                                              : config->budget.failed_aead_limit;
    hs->lifetime_ms = config->budget.association_lifetime_ms == 0U
                          ? DMP_HS_LIFETIME_DEFAULT_MS
                          : config->budget.association_lifetime_ms;
    if (noise_hashstate_new_by_id(&hs->epoch_hash, NOISE_HASH_SHA256) != NOISE_ERROR_NONE ||
        hs->epoch_hash == NULL) {
        wipe(hs, sizeof(*hs));
        return DMP_HS_REFUSED;
    }
    hs->magic = DMP_HS_MAGIC;
    return DMP_HS_OK;
}

dmp_hs_status dmp_hs_init_shared(dmp_hs *hs, dmp_provider *provider,
                                 const dmp_hs_config *config, const dmp_hs_ports *ports,
                                 dmp_hs_admission *admission)
{
    return hs_init_with_owner(hs, provider, config, ports, admission, 0);
}

dmp_hs_status dmp_hs_init(dmp_hs *hs, dmp_provider *provider, const dmp_hs_config *config,
                          const dmp_hs_ports *ports)
{
    /* Standalone compatibility path has an explicit per-instance registry. */
    return hs_init_with_owner(hs, provider, config, ports, NULL, 1);
}

void dmp_hs_cleanup(dmp_hs *hs)
{
    uint32_t index;

    if (!live(hs)) {
        return;
    }
    for (index = 0U; index < DMP_HS_ATTEMPT_MAX; ++index) {
        struct hs_attempt *attempt = &hs->attempts[index];
        close_crypto(hs, attempt);
        if (attempt->scratch_held) release_admission_checked(hs, attempt->scratch_token);
        if (attempt->pending_held) release_admission_checked(hs, attempt->pending_token);
        if (attempt->cid_token.generation != 0U) release_admission_checked(hs, attempt->cid_token);
        if (attempt->key_i_held) release_admission_checked(hs, attempt->key_i_token);
        if (attempt->key_r_held) release_admission_checked(hs, attempt->key_r_token);
    }
    for (index = 0U; index < DMP_HS_ASSOCIATION_MAX; ++index) {
        if (hs->retained_used[index]) {
            release_admission_checked(hs, hs->retained_cid_tokens[index]);
            release_admission_checked(hs, hs->retained_epoch_tokens[index]);
        }
    }
    if (hs->epoch_hash != NULL) {
        (void)noise_hashstate_free(hs->epoch_hash);
        hs->epoch_hash = NULL;
    }
    wipe(hs, sizeof(*hs));
}

dmp_hs_status dmp_hs_begin_episode(dmp_hs *hs)
{
    uint64_t now;

    if (!live(hs)) {
        return DMP_HS_INVALID;
    }
    now = now_ms(hs);
    if (hs->episode_open && !episode_finished(hs, now)) {
        return DMP_HS_OK;
    }
    if (hs->episodes_started > 0U) {
        if (hs->later_remaining == 0U) {
            return DMP_HS_REFUSED;
        }
        hs->later_remaining--;
    }
    hs->episode_open = 1;
    hs->episode_start_ms = now;
    hs->episode_attempts_used = 0U;
    hs->episode_work = 0U;
    hs->episode_traffic = 0U;
    hs->episodes_started++;
    return DMP_HS_OK;
}

dmp_hs_status dmp_hs_schedule(dmp_hs *hs, uint32_t *attempt_index_out)
{
    struct hs_attempt *attempt;
    uint64_t now;
    size_t flight_bytes;

    if (!live(hs) || attempt_index_out == NULL || hs->config.local_id == hs->config.peer_id) {
        return DMP_HS_INVALID;
    }
    now = now_ms(hs);
    flight_bytes = payload_length(hs->config.mode, 1U);
    if (!hs->episode_open || episode_finished(hs, now) ||
        (hs->next_attempt_ms != 0U && now < hs->next_attempt_ms) ||
        hs->episode_attempts_used >= hs->config.budget.episode_attempts ||
        pending_count(hs) >= hs->config.budget.max_pending ||
        hs->admission->pending_used >= hs->admission->pending_limit ||
        hs->global_work >= hs->config.budget.global_work || !traffic_room(hs, flight_bytes)) {
        return DMP_HS_REFUSED;
    }
    attempt = alloc_attempt(hs);
    if (attempt == NULL) {
        return DMP_HS_REFUSED;
    }
    if (!reserve_pending(hs, attempt)) {
        if (attempt->used) abort_attempt(hs, attempt, DMP_HS_VIEW_REJECTED);
        return DMP_HS_REFUSED;
    }
    if (!take_cid(hs, attempt)) {
        if (attempt != NULL && attempt->used) abort_attempt(hs, attempt, DMP_HS_VIEW_REJECTED);
        return DMP_HS_REFUSED;
    }
    hs->episode_attempts_used++;
    if (!reserve_scratch(hs, attempt)) {
        abort_attempt(hs, attempt, DMP_HS_VIEW_REJECTED);
        return DMP_HS_REFUSED;
    }
    copy_identity(hs, attempt, true);
    if (!fill_entropy(hs, attempt->attempt_id, 16U)) {
        DMP_HS_QUAL_DIAGNOSTIC(hs, "attempt-id-entropy", DMP_HS_ABORTED);
        abort_attempt(hs, attempt, DMP_HS_VIEW_REJECTED);
        return DMP_HS_ABORTED;
    }
    if (!fill_entropy(hs, attempt->ephemeral, 32U)) {
        DMP_HS_QUAL_DIAGNOSTIC(hs, "ephemeral-entropy", DMP_HS_ABORTED);
        abort_attempt(hs, attempt, DMP_HS_VIEW_REJECTED);
        return DMP_HS_ABORTED;
    }
    if (!boot_epoch_of(hs->epoch_hash, attempt->attempt_id, &attempt->boot_epoch)) {
        DMP_HS_QUAL_DIAGNOSTIC(hs, "boot-epoch-hash", DMP_HS_ABORTED);
        abort_attempt(hs, attempt, DMP_HS_VIEW_REJECTED);
        return DMP_HS_ABORTED;
    }
    build_prefix(attempt);
    if (!open_handshake(hs, attempt)) {
        abort_attempt(hs, attempt, DMP_HS_VIEW_REJECTED);
        return DMP_HS_ABORTED;
    }
    if (!write_flight(hs, attempt, 1U)) {
        DMP_HS_QUAL_DIAGNOSTIC(hs, "first-flight-write-invalid", DMP_HS_ABORTED);
        abort_attempt(hs, attempt, DMP_HS_VIEW_REJECTED);
        return DMP_HS_ABORTED;
    }
    if (!release_scratch(hs, attempt)) {
        DMP_HS_QUAL_DIAGNOSTIC(hs, "scratch-release", DMP_HS_ABORTED);
        abort_attempt(hs, attempt, DMP_HS_VIEW_REJECTED);
        return DMP_HS_ABORTED;
    }
    attempt->expect_flight = 2U;
    *attempt_index_out = attempt_index(hs, attempt);
    return DMP_HS_OK;
}

dmp_hs_status dmp_hs_offer(dmp_hs *hs, const dmp_hs_ingress *ingress, dmp_hs_completion *completion)
{
    uint8_t flight = 0U;
    uint8_t attempt_id[16];
    struct hs_attempt *attempt;

    if (!live(hs) || !admission_live(hs->admission) || ingress == NULL) {
        return DMP_HS_INVALID;
    }
    if (completion != NULL) {
        memset(completion, 0, sizeof(*completion));
    }
    if (ingress->partial || (ingress->payload != NULL && ingress->payload_len < 2U && ingress->seq == 0U)) {
        return hold_partial(hs, ingress);
    }
    if (ingress->route_to_root || ingress->route_broadcast || ingress->destination_id != hs->config.local_id ||
        ingress->namespace_id != hs->config.namespace_id) {
        (void)charge(hs);
        return DMP_HS_DROPPED;
    }
    if (!extract_flight(ingress, &flight, attempt_id)) {
        (void)charge(hs);
        return DMP_HS_DROPPED;
    }
    attempt = find_attempt(hs, attempt_id);
    if (attempt != NULL && attempt->awaiting) {
        return DMP_HS_SERIAL;
    }
    if (attempt != NULL && now_ms(hs) >= attempt->deadline_ms) {
        abort_attempt(hs, attempt, DMP_HS_VIEW_EXPIRED);
        return DMP_HS_EXPIRED;
    }
    if (attempt != NULL && flight >= 1U && flight <= 3U && attempt->seen_ok[flight - 1U]) {
        int same = ingress->payload_len == attempt->seen_len[flight - 1U] &&
                   memcmp(ingress->payload, attempt->seen[flight - 1U], ingress->payload_len) == 0 &&
                   outer_matches(hs, attempt, flight, ingress);

        if (!same) {
            (void)charge(hs);
            return DMP_HS_DROPPED;
        }
        if (attempt->cached_flight == (uint8_t)(flight + 1U)) {
            if (!retransmit_cached(hs, attempt)) {
                return DMP_HS_REFUSED;
            }
        }
        return DMP_HS_OK;
    }
    if (attempt == NULL) {
        if (flight != 1U) {
            (void)charge(hs);
            return DMP_HS_DROPPED;
        }
        return admit_flight1(hs, ingress, completion);
    }
    if (flight != attempt->expect_flight || attempt->expect_flight == 0U) {
        (void)charge(hs);
        return DMP_HS_DROPPED;
    }
    return read_expected(hs, attempt, flight, ingress, completion);
}

dmp_hs_status dmp_hs_accept(dmp_hs *hs, const dmp_hs_completion *completion)
{
    struct hs_attempt *attempt;
    dmp_hs_status status;

    if (!live(hs) || !admission_live(hs->admission) || completion == NULL || completion->attempt_index >= DMP_HS_ATTEMPT_MAX) {
        return DMP_HS_INVALID;
    }
    attempt = &hs->attempts[completion->attempt_index];
    if (!attempt->used || !attempt->awaiting || attempt->generation != completion->generation ||
        attempt->read_flight != completion->flight) {
        return DMP_HS_STALE;
    }
    if (now_ms(hs) >= attempt->deadline_ms) {
        abort_attempt(hs, attempt, DMP_HS_VIEW_EXPIRED);
        return DMP_HS_EXPIRED;
    }
    attempt->seen_ok[attempt->read_flight - 1U] = 1U;
    attempt->awaiting = false;
    if (!attempt->initiator && attempt->read_flight == 1U) {
        if (!write_flight(hs, attempt, 2U)) {
            return fail_read(hs, attempt);
        }
        if (attempt->mode == 1U) {
            status = finish_candidate(hs, attempt);
            if (!release_scratch(hs, attempt)) {
                abort_attempt(hs, attempt, DMP_HS_VIEW_REJECTED);
                return DMP_HS_ABORTED;
            }
            return status;
        }
        attempt->expect_flight = 3U;
        if (!release_scratch(hs, attempt)) {
            abort_attempt(hs, attempt, DMP_HS_VIEW_REJECTED);
            return DMP_HS_ABORTED;
        }
        return DMP_HS_OK;
    }
    if (attempt->initiator && attempt->mode == 2U && attempt->read_flight == 2U) {
        if (!write_flight(hs, attempt, 3U)) {
            return fail_read(hs, attempt);
        }
        status = finish_candidate(hs, attempt);
        if (!release_scratch(hs, attempt)) {
            abort_attempt(hs, attempt, DMP_HS_VIEW_REJECTED);
            return DMP_HS_ABORTED;
        }
        return status;
    }
    if ((attempt->initiator && attempt->mode == 1U && attempt->read_flight == 2U) ||
        (!attempt->initiator && attempt->mode == 2U && attempt->read_flight == 3U)) {
        status = finish_candidate(hs, attempt);
        if (!release_scratch(hs, attempt)) {
            abort_attempt(hs, attempt, DMP_HS_VIEW_REJECTED);
            return DMP_HS_ABORTED;
        }
        return status;
    }
    status = DMP_HS_ABORTED;
    abort_attempt(hs, attempt, DMP_HS_VIEW_REJECTED);
    return status;
}

dmp_hs_status dmp_hs_cancel(dmp_hs *hs, uint32_t index)
{
    struct hs_attempt *attempt;

    if (!live(hs) || index >= DMP_HS_ATTEMPT_MAX) {
        return DMP_HS_INVALID;
    }
    attempt = &hs->attempts[index];
    if (!attempt->used) {
        return DMP_HS_INVALID;
    }
    if (attempt->terminal) {
        return DMP_HS_STALE;
    }
    abort_attempt(hs, attempt, DMP_HS_VIEW_REJECTED);
    return DMP_HS_OK;
}

static int lifetime_over(const dmp_hs *hs, const struct hs_attempt *attempt)
{
    if (attempt->split_ms == 0U || hs->lifetime_ms > UINT64_MAX - attempt->split_ms) {
        return 0;
    }
    return now_ms(hs) >= attempt->split_ms + hs->lifetime_ms;
}

static uint64_t add_ms(uint64_t now, uint32_t delta)
{
    if ((uint64_t)delta > UINT64_MAX - now) {
        return UINT64_MAX;
    }
    return now + (uint64_t)delta;
}

/* Ends traffic keys and replay state. A pin committed before this call stays committed. */
static void end_traffic(dmp_hs *hs, struct hs_attempt *attempt)
{
    bool enrolled = attempt->enrolled;

    if (!attempt->used || attempt->terminal) {
        return;
    }
    attempt->terminal = true;
    attempt->candidate = false;
    attempt->active = false;
    attempt->waiting_ready = false;
    attempt->ready_sent = false;
    attempt->expect_flight = 0U;
    attempt->cached_len = 0U;
    attempt->cached_flight = 0U;
    attempt->protected_len = 0U;
#if DMP_ENABLE_TEST_APIS
    attempt->accepted_len = 0U;
#endif
    attempt->generation = ++hs->generation_clock;
    attempt->view = enrolled ? DMP_HS_VIEW_ENROLLED : DMP_HS_VIEW_EXPIRED;
    attempt->enrolled = enrolled;
    close_crypto(hs, attempt);
    release_scratch(hs, attempt);
    if (attempt->pending_held) {
        attempt->pending_held = false;
        release_admission_checked(hs, attempt->pending_token);
    }
    dmp_replay_window_clear(&attempt->replay);
    wipe(attempt->protected_frame, sizeof(attempt->protected_frame));
#if DMP_ENABLE_TEST_APIS
    wipe(attempt->accepted, sizeof(attempt->accepted));
#endif
    wipe(attempt->handshake_hash, sizeof(attempt->handshake_hash));
    attempt->hash_valid = false;
    if (!enrolled) {
        wipe(attempt->remote_public, sizeof(attempt->remote_public));
        attempt->remote_public_valid = false;
    }
    release_attempt_keys(hs, attempt);
    if (attempt->cid_token.generation != 0U) {
        release_admission_checked(hs, attempt->cid_token);
        memset(&attempt->cid_token, 0, sizeof(attempt->cid_token));
    }
    if (attempt->initiator) {
        schedule_restart(hs);
    }
}

static void expire_attempt(dmp_hs *hs, struct hs_attempt *attempt)
{
    if (attempt->split_ms != 0U || attempt->enrolled || attempt->active || attempt->waiting_ready) {
        end_traffic(hs, attempt);
        return;
    }
    abort_attempt(hs, attempt, DMP_HS_VIEW_EXPIRED);
}

static int traffic_authorized(const dmp_hs *hs, const struct hs_attempt *attempt)
{
    if (!admission_live(hs->admission) || attempt->terminal || !attempt->recv_open || !attempt->send_open || !attempt->hash_valid) {
        return 0;
    }
    if (attempt->view == DMP_HS_VIEW_AWAITING_VERIFICATION) {
        return 0;
    }
    if (attempt->mode == 2U && !hs->config.has_pin && !attempt->enrolled) {
        return 0;
    }
    return attempt->candidate || attempt->enrolled || attempt->active;
}

static int become_active(dmp_hs *hs, struct hs_attempt *attempt)
{
    if (attempt->pending_held) {
        attempt->pending_held = false;
        if (!admission_release_one(hs->admission, attempt->pending_token)) {
            admission_fail_closed(hs);
            return 0;
        }
    }
    attempt->active = true;
    attempt->waiting_ready = false;
    attempt->candidate = false;
    attempt->view = DMP_HS_VIEW_ACTIVE;
    return 1;
}

static int context_matches(const dmp_hs *hs, const struct hs_attempt *attempt,
                           const dmp_hs_protected *incoming)
{
    uint64_t epoch;

    if (incoming->destination_id != hs->config.local_id ||
        incoming->namespace_id != attempt->namespace_id || incoming->origin_id == hs->config.local_id) {
        return 0;
    }
    if (incoming->origin_id == attempt->initiator_id) {
        epoch = attempt->epoch_i;
    } else if (incoming->origin_id == attempt->responder_id) {
        epoch = attempt->epoch_r;
    } else {
        return 0;
    }
    return incoming->context_epoch == epoch;
}

static int build_record_aad(const struct hs_attempt *attempt, dmp_bytes header,
                            const dmp_header_fields *fields, uint8_t aad[DMP_HS_AAD_MAX],
                            size_t *aad_len)
{
    const size_t prefix = DMP_HS_AAD_DOMAIN_SIZE + sizeof(attempt->handshake_hash);
    const int routed = (fields->options & DMP_OPT_ROUTE) != 0U;
    size_t offset = 3U;

    if (header.data == NULL || header.size < 2U || header.size > DMP_MAX_HEADER_BYTES) {
        return 0;
    }
    if (routed && (fields->options & DMP_OPT_SEQ) != 0U) {
        offset += dmp_uleb_width(fields->seq);
    }
    if (routed && offset >= header.size) {
        return 0;
    }
    memcpy(aad, DMP_HS_AAD_DOMAIN, DMP_HS_AAD_DOMAIN_SIZE);
    memcpy(aad + DMP_HS_AAD_DOMAIN_SIZE, attempt->handshake_hash, sizeof(attempt->handshake_hash));
    memcpy(aad + prefix, header.data, header.size);
    /* Normalize only the copy of ROUTE_CONTROL included in AAD. */
    if (routed) {
        aad[prefix + offset] &= 0x0FU;
    }
    *aad_len = prefix + header.size;
    return 1;
}

static const dmp_core_limits *protected_limits(void)
{
    static const dmp_core_limits limits = {512U, DMP_HS_APP_PLAIN_MAX, 2U};

    return &limits;
}

/* The wrappers own the output cap, counters and association state. */
static int seal_prepared_record(dmp_hs *hs, struct hs_attempt *attempt,
                                const dmp_frame_spec *spec, const dmp_core_limits *limits,
                                dmp_buffer out, size_t *written)
{
    uint8_t header[DMP_MAX_HEADER_BYTES];
    uint8_t body[DMP_HS_APP_PLAIN_MAX + 16U];
    uint8_t aad[DMP_HS_AAD_MAX];
    size_t header_len = 0U, aad_len = 0U, sealed = 0U;
    dmp_provider_status status;

    if (dmp_core_encode_header(spec, limits, (dmp_buffer){header, sizeof(header)},
                               &header_len) != DMP_OK ||
        header_len + spec->payload.size + 16U > out.capacity) {
        wipe(header, sizeof(header));
        return 0;
    }
    if (!build_record_aad(attempt, (dmp_bytes){header, header_len}, &spec->fields, aad, &aad_len)) {
        wipe(header, sizeof(header));
        wipe(aad, sizeof(aad));
        return 0;
    }
    if (spec->payload.size != 0U) {
        memcpy(body, spec->payload.data, spec->payload.size);
    }
    status = dmp_provider_cipher_encrypt(hs->provider, &attempt->send_cipher,
                                         spec->fields.security.pn, aad, aad_len, body,
                                         spec->payload.size, sizeof(body), &sealed);
    wipe(aad, sizeof(aad));
    if (status != DMP_PROVIDER_OK || sealed != spec->payload.size + 16U) {
        wipe(header, sizeof(header));
        wipe(body, sizeof(body));
        return 0;
    }
    memcpy(out.data, header, header_len);
    memcpy(out.data + header_len, body, sealed);
    wipe(header, sizeof(header));
    wipe(body, sizeof(body));
    *written = header_len + sealed;
    return 1;
}

/* The caller has checked admission, association policy and replay eligibility. */
static int open_record_body(dmp_hs *hs, struct hs_attempt *attempt,
                            const dmp_frame_view *view, dmp_buffer body, size_t *opened)
{
    uint8_t aad[DMP_HS_AAD_MAX];
    size_t aad_len = 0U;
    const size_t sealed = view->payload.size + view->trailer.size;
    const uint64_t pn = view->fields.security.pn;
    dmp_provider_status status;

    if (sealed > body.capacity ||
        !build_record_aad(attempt, view->header, &view->fields, aad, &aad_len)) {
        wipe(aad, sizeof(aad));
        return 0;
    }
    if (view->payload.size != 0U) {
        memcpy(body.data, view->payload.data, view->payload.size);
    }
    memcpy(body.data + view->payload.size, view->trailer.data, view->trailer.size);
    status = dmp_provider_cipher_decrypt(hs->provider, &attempt->recv_cipher, pn, aad,
                                         aad_len, body.data, sealed, body.capacity, opened);
    wipe(aad, sizeof(aad));
    if (status != DMP_PROVIDER_OK || *opened != view->payload.size) {
        wipe(body.data, body.capacity);
        attempt->failed_aead++;
        if (attempt->failed_aead >= hs->failed_limit) {
            end_traffic(hs, attempt);
        }
        return 0;
    }
    if (!dmp_replay_window_commit(&attempt->replay, pn)) {
        wipe(body.data, body.capacity);
        return 0;
    }
    attempt->recv_plain += *opened;
    return 1;
}

static int seal_record(dmp_hs *hs, struct hs_attempt *attempt, uint8_t type, uint32_t seq,
                       const uint8_t *plain, size_t plain_len)
{
    uint8_t extensions[15];
    dmp_frame_spec spec;
    size_t total;
    uint64_t pn;

    if (!admission_live(hs->admission) || !attempt->send_open || attempt->remote_rx_cid == 0U || plain_len > DMP_HS_APP_PLAIN_MAX ||
        (plain_len != 0U && plain == NULL) || lifetime_over(hs, attempt)) {
        return 0;
    }
    if (attempt->next_pn >= DMP_HS_PN_LIMIT || attempt->send_plain > DMP_HS_PLAIN_LIMIT - plain_len) {
        return 0;
    }
    pn = attempt->next_pn;
    memset(&spec, 0, sizeof(spec));
    spec.fields.type = type;
    spec.fields.options = (uint8_t)(DMP_OPT_SEQ | DMP_OPT_SECURITY);
    spec.fields.seq = seq;
    spec.fields.security.cipher = attempt->cipher;
    spec.fields.security.receive_cid = attempt->remote_rx_cid;
    spec.fields.security.pn = pn;
    if (hs->config.confirmation_route_ttl != 0U) {
        uint8_t *context = extensions + 2U;
        size_t namespace_len = 0U;
        uint64_t local_epoch = attempt->initiator ? attempt->epoch_i : attempt->epoch_r;
        spec.fields.options = (uint8_t)(spec.fields.options | DMP_OPT_ROUTE | DMP_OPT_EXT);
        spec.fields.route.mode = 1U;
        spec.fields.route.ttl = hs->config.confirmation_route_ttl;
        spec.fields.route.source = hs->config.local_id;
        spec.fields.route.destination = hs->config.peer_id;
        if (!store_uleb32(context, sizeof extensions - 2U, &namespace_len,
                          attempt->namespace_id)) {
            return 0;
        }
        dmp_store_le64(context + namespace_len, local_epoch);
        extensions[0] = DMP_HS_CONTEXT_TAG;
        extensions[1] = (uint8_t)(namespace_len + 8U);
        spec.extensions.data = extensions;
        spec.extensions.size = namespace_len + 10U;
    }
    spec.payload.data = plain;
    spec.payload.size = plain_len;
    spec.trailer.size = 16U;
    if (!seal_prepared_record(hs, attempt, &spec, protected_limits(),
                              (dmp_buffer){attempt->protected_frame, sizeof(attempt->protected_frame)},
                              &total)) {
        wipe(extensions, sizeof(extensions));
        return 0;
    }
    if (total < sizeof(attempt->protected_frame)) {
        memset(attempt->protected_frame + total, 0, sizeof(attempt->protected_frame) - total);
    }
    wipe(extensions, sizeof(extensions));
    attempt->protected_len = (uint16_t)total;
    attempt->next_pn = pn + 1U;
    attempt->send_frames++;
    attempt->send_plain += plain_len;
    return 1;
}

static dmp_hs_status retry_confirmation(dmp_hs *hs, struct hs_attempt *attempt)
{
    uint8_t opcode = 0x04U;
    uint64_t now = now_ms(hs);
    int flight3 = attempt->initiator && attempt->mode == 2U && attempt->cached_flight == 3U &&
                  attempt->cached_len != 0U;

    if (attempt->terminal || !attempt->waiting_ready) {
        return DMP_HS_REFUSED;
    }
    if (now >= attempt->deadline_ms || lifetime_over(hs, attempt)) {
        end_traffic(hs, attempt);
        return DMP_HS_EXPIRED;
    }
    if (flight3) {
        (void)retransmit_cached(hs, attempt);
    }
    if (now < attempt->confirm_deadline) {
        return flight3 ? DMP_HS_OK : DMP_HS_REFUSED;
    }
    if (attempt->confirm_sends >= hs->config.budget.confirmation_attempts) {
        end_traffic(hs, attempt);
        return DMP_HS_EXPIRED;
    }
    if (!seal_record(hs, attempt, DMP_TYPE_HELLO, 0U, &opcode, 1U)) {
        return DMP_HS_REFUSED;
    }
    attempt->confirm_sends++;
    attempt->confirm_deadline = add_ms(now, hs->config.budget.confirmation_timeout_ms);
    return DMP_HS_OK;
}

static struct hs_attempt *find_by_cid(dmp_hs *hs, uint32_t cid)
{
    uint32_t index;

    if (cid == 0U) {
        return NULL;
    }
    for (index = 0U; index < DMP_HS_ATTEMPT_MAX; ++index) {
        struct hs_attempt *attempt = &hs->attempts[index];

        if (attempt->used && !attempt->terminal && attempt->local_rx_cid == cid) {
            return attempt;
        }
    }
    return NULL;
}

static int confirmation_route_matches(const dmp_frame_view *view,
                                      const dmp_hs_protected *incoming)
{
    dmp_extension_view extension;
    size_t cursor = 0U;
    uint32_t namespace_id;
    uint64_t epoch;
    if (view->fields.options != (uint8_t)(DMP_OPT_SEQ | DMP_OPT_ROUTE | DMP_OPT_SECURITY |
                                          DMP_OPT_EXT) ||
        view->fields.route.mode != 1U || view->fields.route.source != incoming->origin_id ||
        view->fields.route.destination != incoming->destination_id ||
        dmp_extension_next(view->extensions, &cursor, &extension) != DMP_OK ||
        extension.tag != DMP_HS_CONTEXT_TAG ||
        cursor != view->extensions.size ||
        !dmp_decode_extension_context(extension.value, &namespace_id, &epoch, NULL)) {
        return 0;
    }
    return namespace_id == incoming->namespace_id && epoch == incoming->context_epoch;
}

static int confirmation_header_matches(const dmp_hs *hs,
                                       const dmp_hs_protected *incoming,
                                       const dmp_frame_view *view)
{
    if (view->fields.type != DMP_TYPE_HELLO || view->fields.seq != 0U) {
        return 0;
    }
    if (hs->config.confirmation_route_ttl != 0U) {
        return confirmation_route_matches(view, incoming);
    }
    return view->fields.options == (uint8_t)(DMP_OPT_SEQ | DMP_OPT_SECURITY) &&
           view->extensions.size == 0U;
}

static int confirmation_hello(const dmp_hs *hs, const struct hs_attempt *attempt,
                              const dmp_hs_protected *incoming, const dmp_frame_view *view,
                              const uint8_t *plain, size_t plain_len, uint8_t opcode)
{
    uint32_t expected_origin = attempt->initiator ? attempt->responder_id : attempt->initiator_id;
    uint32_t expected_destination = hs->config.local_id;
    if (view->fields.type != DMP_TYPE_HELLO || view->fields.seq != 0U || plain_len != 1U ||
        plain[0] != opcode || incoming->origin_id != expected_origin ||
        incoming->destination_id != expected_destination) {
        return 0;
    }
    return confirmation_header_matches(hs, incoming, view);
}

#if DMP_ENABLE_TEST_APIS
static void remember_plain(struct hs_attempt *attempt, const uint8_t *plain, size_t plain_len)
{
    if (plain_len > sizeof(attempt->accepted)) {
        plain_len = sizeof(attempt->accepted);
    }
    if (plain_len != 0U) {
        memcpy(attempt->accepted, plain, plain_len);
    }
    if (plain_len < sizeof(attempt->accepted)) {
        memset(attempt->accepted + plain_len, 0, sizeof(attempt->accepted) - plain_len);
    }
    attempt->accepted_len = (uint16_t)plain_len;
}
#endif

dmp_hs_status dmp_hs_poll(dmp_hs *hs, uint32_t *index_out)
{
    uint32_t index;
    int expired = 0;
    uint64_t now;

    if (!live(hs)) {
        return DMP_HS_INVALID;
    }
    now = now_ms(hs);
    for (index = 0U; index < DMP_HS_ATTEMPT_MAX; ++index) {
        struct hs_attempt *attempt = &hs->attempts[index];

        if (!attempt->used || attempt->terminal) {
            continue;
        }
        if (lifetime_over(hs, attempt) ||
            (attempt->waiting_ready && now >= attempt->confirm_deadline &&
             attempt->confirm_sends >= hs->config.budget.confirmation_attempts) ||
            now >= attempt->deadline_ms) {
            expire_attempt(hs, attempt);
            if (!expired && index_out != NULL) {
                *index_out = index;
            }
            expired = 1;
        }
    }
    return expired ? DMP_HS_EXPIRED : DMP_HS_OK;
}

dmp_hs_status dmp_hs_retransmit(dmp_hs *hs, uint32_t index)
{
    struct hs_attempt *attempt;

    if (!live(hs) || index >= DMP_HS_ATTEMPT_MAX) {
        return DMP_HS_INVALID;
    }
    attempt = &hs->attempts[index];
    if (!attempt->used || attempt->terminal) {
        return DMP_HS_REFUSED;
    }
    if (attempt->waiting_ready) {
        return retry_confirmation(hs, attempt);
    }
    if (attempt->cached_len == 0U) {
        return DMP_HS_REFUSED;
    }
    if (now_ms(hs) >= attempt->deadline_ms || lifetime_over(hs, attempt)) {
        expire_attempt(hs, attempt);
        return DMP_HS_EXPIRED;
    }
    if (!retransmit_cached(hs, attempt)) {
        return DMP_HS_REFUSED;
    }
    return DMP_HS_OK;
}

dmp_hs_status dmp_hs_cached_flight_tx_check(dmp_hs *hs, uint32_t index,
                                             uint32_t fragment_count,
                                             uint32_t fragment_index)
{
    struct hs_attempt *attempt;

    if (!live(hs) || index >= DMP_HS_ATTEMPT_MAX || fragment_count == 0U ||
        fragment_count > DMP_HS_CACHED_FRAGMENT_MAX || fragment_index >= fragment_count) {
        return DMP_HS_INVALID;
    }
    attempt = &hs->attempts[index];
    if (!attempt->used || attempt->terminal || attempt->cached_len == 0U) {
        return DMP_HS_REFUSED;
    }
    if (!attempt->cached_tx_permit_open) return DMP_HS_REFUSED;
    if (attempt->cached_tx_refunded &&
        (attempt->retransmits >= hs->config.budget.cached_responses ||
         !traffic_room(hs, attempt->cached_len))) {
        return DMP_HS_REFUSED;
    }
    if (attempt->cached_tx_fragment_count == 0U) {
        attempt->cached_tx_fragment_count = (uint16_t)fragment_count;
    } else if (attempt->cached_tx_fragment_count != fragment_count) {
        return DMP_HS_INVALID;
    }
    return cached_flight_tx_has_fragment(attempt, fragment_index) ?
           DMP_HS_REFUSED : DMP_HS_OK;
}

dmp_hs_status dmp_hs_cached_flight_tx_accept(dmp_hs *hs, uint32_t index,
                                              uint32_t fragment_count,
                                              uint32_t fragment_index)
{
    struct hs_attempt *attempt;
    dmp_hs_status status = dmp_hs_cached_flight_tx_check(hs, index, fragment_count,
                                                          fragment_index);

    if (status != DMP_HS_OK) return status;
    attempt = &hs->attempts[index];
    if (attempt->cached_tx_refunded) {
        /* check() reserves this retry budget while handshake calls are serialized. */
        if (attempt->retransmits >= hs->config.budget.cached_responses ||
            !traffic_room(hs, attempt->cached_len)) {
            return DMP_HS_REFUSED;
        }
        attempt->retransmits++;
        add_traffic(hs, attempt->cached_len);
        attempt->cached_tx_refunded = 0U;
    }
    attempt->cached_tx_fragments[fragment_index / 8U] |=
        (uint8_t)(1U << (fragment_index % 8U));
    if (cached_flight_tx_all_fragments(attempt)) {
        attempt->cached_tx_permit_open = 0U;
    }
    return DMP_HS_OK;
}

dmp_hs_status dmp_hs_cached_flight_tx_reject(dmp_hs *hs, uint32_t index)
{
    struct hs_attempt *attempt;

    if (!live(hs) || index >= DMP_HS_ATTEMPT_MAX) return DMP_HS_INVALID;
    attempt = &hs->attempts[index];
    if (!attempt->used || attempt->terminal || !attempt->cached_tx_permit_open) {
        return DMP_HS_STALE;
    }
    if (attempt->cached_tx_retransmit &&
        !cached_flight_tx_has_any_fragment(attempt) &&
        !attempt->cached_tx_refunded) {
        if (attempt->retransmits == 0U || hs->episode_traffic < attempt->cached_len) {
            return DMP_HS_INVALID;
        }
        attempt->retransmits--;
        hs->episode_traffic -= attempt->cached_len;
        attempt->cached_tx_refunded = 1U;
        attempt->cached_tx_fragment_count = 0U;
    }
    return DMP_HS_OK;
}

dmp_hs_status dmp_hs_approve(dmp_hs *hs, uint32_t index, const dmp_hs_approval *approval)
{
    struct hs_attempt *attempt;
    dmp_hs_pin_record record;

    if (!live(hs) || approval == NULL || index >= DMP_HS_ATTEMPT_MAX) {
        return DMP_HS_INVALID;
    }
    attempt = &hs->attempts[index];
    if (!attempt->used) {
        return DMP_HS_INVALID;
    }
    if (attempt->terminal || attempt->generation != approval->generation) {
        return DMP_HS_STALE;
    }
    if (now_ms(hs) >= attempt->deadline_ms) {
        abort_attempt(hs, attempt, DMP_HS_VIEW_EXPIRED);
        return DMP_HS_EXPIRED;
    }
    if (attempt->view != DMP_HS_VIEW_AWAITING_VERIFICATION || !attempt->hash_valid ||
        !attempt->remote_public_valid) {
        return DMP_HS_NO_TRUST;
    }
    if (memcmp(approval->attempt_id, attempt->attempt_id, 16U) != 0 ||
        approval->initiator_id != attempt->initiator_id ||
        approval->responder_id != attempt->responder_id ||
        memcmp(approval->hash, attempt->handshake_hash, 32U) != 0) {
        return DMP_HS_NO_TRUST;
    }
    if (!approval->accept) {
        abort_attempt(hs, attempt, DMP_HS_VIEW_REJECTED);
        return DMP_HS_ABORTED;
    }
    memset(&record, 0, sizeof(record));
    record.namespace_id = attempt->namespace_id;
    record.local_id = hs->config.local_id;
    record.peer_id = attempt->initiator ? attempt->responder_id : attempt->initiator_id;
    memcpy(record.profile_hash, attempt->profile_hash, 32U);
    memcpy(record.remote_public, attempt->remote_public, 32U);
    memcpy(record.handshake_hash, attempt->handshake_hash, 32U);
    record.permissions = hs->config.permissions;
    record.mode = attempt->mode;
    record.cipher = attempt->cipher;
    if (hs->ports.commit_pin == NULL || hs->ports.commit_pin(hs->ports.ctx, &record) != 0) {
        wipe(&record, sizeof(record));
        abort_attempt(hs, attempt, DMP_HS_VIEW_REJECTED);
        return DMP_HS_ABORTED;
    }
    wipe(&record, sizeof(record));
    attempt->enrolled = true;
    attempt->view = DMP_HS_VIEW_ENROLLED;
    return DMP_HS_COMMITTED;
}

dmp_hs_status dmp_hs_send_application(const dmp_hs *hs, uint32_t attempt_index_in)
{
    const struct hs_attempt *attempt = attempt_at(hs, attempt_index_in);

    if (!live(hs)) {
        return DMP_HS_INVALID;
    }
    if (attempt == NULL) {
        return DMP_HS_INVALID;
    }
    if (attempt->active && !attempt->terminal) {
        return DMP_HS_OK;
    }
    return DMP_HS_NOT_ACTIVE;
}

dmp_hs_status dmp_hs_confirm(dmp_hs *hs, uint32_t index)
{
    struct hs_attempt *attempt;
    uint8_t opcode = 0x04U;
    uint64_t now;

    if (!live(hs) || index >= DMP_HS_ATTEMPT_MAX) {
        return DMP_HS_INVALID;
    }
    attempt = &hs->attempts[index];
    if (!attempt->used) {
        return DMP_HS_INVALID;
    }
    if (attempt->terminal) {
        return DMP_HS_STALE;
    }
    now = now_ms(hs);
    if (now >= attempt->deadline_ms || lifetime_over(hs, attempt)) {
        expire_attempt(hs, attempt);
        return DMP_HS_EXPIRED;
    }
    if (!attempt->initiator || attempt->remote_rx_cid == 0U) {
        return DMP_HS_REFUSED;
    }
    if (attempt->active) {
        return DMP_HS_OK;
    }
    if (!traffic_authorized(hs, attempt)) {
        return DMP_HS_NO_TRUST;
    }
    if (hs->config.budget.confirmation_timeout_ms == 0U || hs->config.budget.confirmation_attempts == 0U) {
        return DMP_HS_INVALID;
    }
    if (attempt->waiting_ready) {
        return retry_confirmation(hs, attempt);
    }
    if (!seal_record(hs, attempt, DMP_TYPE_HELLO, 0U, &opcode, 1U)) {
        return DMP_HS_REFUSED;
    }
    attempt->waiting_ready = true;
    attempt->confirm_sends = 1U;
    attempt->confirm_deadline = add_ms(now, hs->config.budget.confirmation_timeout_ms);
    if (attempt->next_seq == 0U) {
        attempt->next_seq = 1U;
    }
    return DMP_HS_OK;
}

dmp_hs_status dmp_hs_offer_protected(dmp_hs *hs, const dmp_hs_protected *incoming)
{
    struct hs_attempt *attempt;
    dmp_frame_view view;
    dmp_parse_result parsed;
    uint8_t body[DMP_HS_APP_PLAIN_MAX + 16U];
    size_t plain_len = 0U;
    uint8_t opcode = 0x05U;

    if (!live(hs) || !admission_live(hs->admission) || incoming == NULL || incoming->frame == NULL || incoming->frame_len == 0U) {
        return DMP_HS_INVALID;
    }
    memset(&view, 0, sizeof(view));
    parsed = dmp_core_parse((dmp_bytes){incoming->frame, incoming->frame_len}, protected_limits(), &view);
    if (parsed.status != DMP_OK || (view.fields.options & DMP_OPT_SECURITY) == 0U) {
        return DMP_HS_DROPPED;
    }
    attempt = find_by_cid(hs, view.fields.security.receive_cid);
    if (attempt == NULL || !attempt->recv_open || !context_matches(hs, attempt, incoming)) {
        return DMP_HS_DROPPED;
    }
    if (view.fields.type == DMP_TYPE_HELLO &&
        !confirmation_header_matches(hs, incoming, &view)) {
        return DMP_HS_DROPPED;
    }
    if (view.fields.type != DMP_TYPE_HELLO &&
        (view.fields.seq == 0U || view.fields.type == DMP_TYPE_RESERVED_5 ||
         view.fields.type >= 9U || !attempt->active)) {
        return DMP_HS_DROPPED;
    }
    if (view.fields.security.cipher == 2U) {
        return DMP_HS_UNSUPPORTED;
    }
    if (view.fields.security.cipher != attempt->cipher || view.trailer.size != 16U) {
        return DMP_HS_DROPPED;
    }
    if (lifetime_over(hs, attempt) || attempt->recv_plain > DMP_HS_PLAIN_LIMIT - view.payload.size) {
        end_traffic(hs, attempt);
        return DMP_HS_EXPIRED;
    }
    if (view.fields.security.pn >= DMP_HS_PN_LIMIT ||
        !dmp_replay_window_admit(&attempt->replay, view.fields.security.pn)) {
        return DMP_HS_DROPPED;
    }
    if (!traffic_authorized(hs, attempt)) {
        return DMP_HS_DROPPED;
    }
    if (attempt->failed_aead >= hs->failed_limit) {
        end_traffic(hs, attempt);
        return DMP_HS_DROPPED;
    }
    if (!open_record_body(hs, attempt, &view, (dmp_buffer){body, sizeof(body)}, &plain_len)) {
        return DMP_HS_DROPPED;
    }
    if (!attempt->initiator &&
        confirmation_hello(hs, attempt, incoming, &view, body, plain_len, 0x04U)) {
        if (!seal_record(hs, attempt, DMP_TYPE_HELLO, 0U, &opcode, 1U)) {
            wipe(body, sizeof(body));
            return DMP_HS_REFUSED;
        }
        attempt->ready_sent = true;
        if (attempt->next_seq == 0U) {
            attempt->next_seq = 1U;
        }
        if (!become_active(hs, attempt)) {
            wipe(body, sizeof(body));
            return DMP_HS_REFUSED;
        }
        wipe(body, sizeof(body));
        return DMP_HS_OK;
    }
    if (attempt->initiator &&
        confirmation_hello(hs, attempt, incoming, &view, body, plain_len, 0x05U)) {
        if (!become_active(hs, attempt)) {
            wipe(body, sizeof(body));
            return DMP_HS_REFUSED;
        }
        wipe(body, sizeof(body));
        return DMP_HS_OK;
    }
    if (view.fields.type == DMP_TYPE_HELLO || (!attempt->initiator && !attempt->ready_sent) ||
        (attempt->initiator && !attempt->waiting_ready && !attempt->active)) {
        wipe(body, sizeof(body));
        return DMP_HS_DROPPED;
    }
#if DMP_ENABLE_TEST_APIS
    remember_plain(attempt, body, plain_len);
#endif
    wipe(body, sizeof(body));
    if (!attempt->active) {
        return DMP_HS_DROPPED;
    }
    return DMP_HS_OK;
}

dmp_hs_status dmp_hs_emit_application(dmp_hs *hs, uint32_t index, const uint8_t *plain, size_t plain_len)
{
    struct hs_attempt *attempt;

    if (!live(hs) || index >= DMP_HS_ATTEMPT_MAX) {
        return DMP_HS_INVALID;
    }
    attempt = &hs->attempts[index];
    if (!attempt->used) {
        return DMP_HS_INVALID;
    }
    if (!attempt->active || attempt->terminal) {
        return DMP_HS_NOT_ACTIVE;
    }
    if (plain_len > DMP_HS_APP_PLAIN_MAX || (plain_len != 0U && plain == NULL) ||
        attempt->next_seq == UINT32_MAX) {
        return DMP_HS_INVALID;
    }
    if (lifetime_over(hs, attempt)) {
        end_traffic(hs, attempt);
        return DMP_HS_EXPIRED;
    }
    if (!seal_record(hs, attempt, DMP_TYPE_DATA, attempt->next_seq, plain, plain_len)) {
        return DMP_HS_REFUSED;
    }
    attempt->next_seq++;
    return DMP_HS_OK;
}

dmp_hs_status dmp_hs_seal_logical(dmp_hs *hs, uint32_t index, const dmp_frame_spec *logical,
                                  uint8_t *out, size_t cap, size_t *written)
{
    struct hs_attempt *attempt;
    dmp_frame_spec spec;
    dmp_core_limits limits;
    uint64_t pn;

    if (written != NULL) {
        *written = 0U;
    }
    if (!live(hs) || logical == NULL || out == NULL || written == NULL || index >= DMP_HS_ATTEMPT_MAX) {
        return DMP_HS_INVALID;
    }
    attempt = &hs->attempts[index];
    if (!attempt->used) {
        return DMP_HS_INVALID;
    }
    if (!attempt->active || attempt->terminal) {
        return DMP_HS_NOT_ACTIVE;
    }
    if (attempt->cipher != 1U) {
        return DMP_HS_UNSUPPORTED;
    }
    if (logical->payload.size > DMP_HS_APP_PLAIN_MAX ||
        (logical->payload.size != 0U && logical->payload.data == NULL) ||
        (logical->fields.options & DMP_OPT_SEQ) == 0U ||
        (logical->fields.options & DMP_OPT_INTEGRITY) != 0U) {
        return DMP_HS_INVALID;
    }
    if (!attempt->send_open || attempt->remote_rx_cid == 0U) {
        return DMP_HS_REFUSED;
    }
    if (lifetime_over(hs, attempt)) {
        end_traffic(hs, attempt);
        return DMP_HS_EXPIRED;
    }
    if (attempt->next_pn >= DMP_HS_PN_LIMIT ||
        attempt->send_plain > DMP_HS_PLAIN_LIMIT - logical->payload.size) {
        return DMP_HS_REFUSED;
    }
    pn = attempt->next_pn;
    spec = *logical;
    spec.fields.options = (uint8_t)(spec.fields.options | DMP_OPT_SECURITY);
    spec.fields.security.cipher = attempt->cipher;
    spec.fields.security.receive_cid = attempt->remote_rx_cid;
    spec.fields.security.pn = pn;
    spec.trailer.data = NULL;
    spec.trailer.size = 16U;
    limits.max_frame_bytes = cap;
    /* The slice stays within the P14 plaintext bound. total_size may name a
     * larger reassembled message. */
    limits.max_message_bytes = 65535U;
    limits.max_fragments = 32U;
    if (!seal_prepared_record(hs, attempt, &spec, &limits, (dmp_buffer){out, cap}, written)) {
        return DMP_HS_REFUSED;
    }
    attempt->next_pn = pn + 1U;
    attempt->send_frames++;
    attempt->send_plain += logical->payload.size;
    return DMP_HS_OK;
}

static const dmp_core_limits logical_open_limits = {512U, 65535U, 32U};

static bool logical_view_fits(const dmp_frame_view *view, const dmp_hs_protected *incoming)
{
    if (view->frame.data != incoming->frame || view->frame.size != incoming->frame_len ||
        view->frame.size > logical_open_limits.max_frame_bytes ||
        view->payload.size > logical_open_limits.max_message_bytes) {
        return false;
    }
    if ((view->fields.options & DMP_OPT_FRAG) != 0U) {
        const dmp_fragment_fields *fragment = &view->fields.fragment;
        /* Core has checked geometry. chunk_size < total_size bounds the product. */
        if (fragment->total_size > logical_open_limits.max_message_bytes ||
            fragment->total_size > fragment->chunk_size * logical_open_limits.max_fragments) {
            return false;
        }
    }
    return true;
}

static dmp_hs_status open_logical(dmp_hs *hs, uint32_t index, const dmp_hs_protected *incoming,
                                  uint8_t *plain, size_t plain_cap, size_t *plain_len,
                                  dmp_frame_view *view, bool parsed)
{
    struct hs_attempt *attempt;
    uint8_t body[DMP_HS_APP_PLAIN_MAX + 16U];
    size_t opened = 0U;

    if (plain_len != NULL) {
        *plain_len = 0U;
    }
    if (!live(hs) || incoming == NULL || incoming->frame == NULL || incoming->frame_len == 0U ||
        plain == NULL || plain_len == NULL || view == NULL || index >= DMP_HS_ATTEMPT_MAX) {
        return DMP_HS_INVALID;
    }
    attempt = &hs->attempts[index];
    if (!attempt->used) {
        return DMP_HS_INVALID;
    }
    if (parsed) {
        if (!logical_view_fits(view, incoming)) {
            return DMP_HS_DROPPED;
        }
    } else if (dmp_core_parse((dmp_bytes){incoming->frame, incoming->frame_len},
                              &logical_open_limits, view).status != DMP_OK) {
        return DMP_HS_DROPPED;
    }
    if ((view->fields.options & DMP_OPT_SECURITY) == 0U) {
        return DMP_HS_DROPPED;
    }
    if (attempt->terminal || !attempt->recv_open || attempt->local_rx_cid != view->fields.security.receive_cid ||
        !context_matches(hs, attempt, incoming)) {
        return DMP_HS_DROPPED;
    }
    if (view->fields.security.cipher == 2U) {
        return DMP_HS_UNSUPPORTED;
    }
    if (view->fields.security.cipher != attempt->cipher || view->trailer.size != 16U) {
        return DMP_HS_DROPPED;
    }
    if ((!attempt->active && !dmp_hs_awaiting_ready(hs, index)) ||
        view->fields.type == DMP_TYPE_HELLO) {
        return attempt->active ? DMP_HS_DROPPED : DMP_HS_NOT_ACTIVE;
    }
    if (lifetime_over(hs, attempt) || attempt->recv_plain > DMP_HS_PLAIN_LIMIT - view->payload.size) {
        end_traffic(hs, attempt);
        return DMP_HS_EXPIRED;
    }
    if (view->fields.security.pn >= DMP_HS_PN_LIMIT ||
        !dmp_replay_window_admit(&attempt->replay, view->fields.security.pn)) {
        return DMP_HS_DROPPED;
    }
    if (!traffic_authorized(hs, attempt)) {
        return DMP_HS_DROPPED;
    }
    if (attempt->failed_aead >= hs->failed_limit) {
        end_traffic(hs, attempt);
        return DMP_HS_DROPPED;
    }
    if (view->payload.size > DMP_HS_APP_PLAIN_MAX || view->payload.size > plain_cap ||
        !open_record_body(hs, attempt, view, (dmp_buffer){body, sizeof(body)}, &opened)) {
        return DMP_HS_DROPPED;
    }
    if (opened != 0U) {
        memcpy(plain, body, opened);
    }
    wipe(body, sizeof(body));
    view->payload.data = plain;
    view->payload.size = opened;
    *plain_len = opened;
    return DMP_HS_OK;
}

dmp_hs_status dmp_hs_open_logical(dmp_hs *hs, uint32_t index, const dmp_hs_protected *incoming,
                                  uint8_t *plain, size_t plain_cap, size_t *plain_len,
                                  dmp_frame_view *view_out)
{
    dmp_frame_view view;
    dmp_hs_status status = open_logical(hs, index, incoming, plain, plain_cap, plain_len,
                                       view_out == NULL ? NULL : &view, false);
    if (status == DMP_HS_OK) {
        *view_out = view;
    }
    return status;
}

dmp_hs_status dmp_hs_open_logical_view(dmp_hs *hs, uint32_t index, const dmp_hs_protected *incoming,
                                       uint8_t *plain, size_t plain_cap, size_t *plain_len,
                                       dmp_frame_view *view)
{
    return open_logical(hs, index, incoming, plain, plain_cap, plain_len, view, true);
}

int dmp_hs_traffic_identity(const dmp_hs *hs, uint32_t index, uint32_t *namespace_id,
                            uint32_t *local_id, uint32_t *peer_id, uint64_t *local_epoch,
                            uint64_t *peer_epoch)
{
    const struct hs_attempt *attempt = attempt_at(hs, index);

    if (attempt == NULL || !attempt->hash_valid || namespace_id == NULL || local_id == NULL ||
        peer_id == NULL || local_epoch == NULL || peer_epoch == NULL) {
        return 0;
    }
    *namespace_id = attempt->namespace_id;
    *local_id = hs->config.local_id;
    if (attempt->initiator) {
        *peer_id = attempt->responder_id;
        *local_epoch = attempt->epoch_i;
        *peer_epoch = attempt->epoch_r;
    } else {
        *peer_id = attempt->initiator_id;
        *local_epoch = attempt->epoch_r;
        *peer_epoch = attempt->epoch_i;
    }
    return 1;
}

dmp_hs_status dmp_hs_retain_association(dmp_hs *hs, const dmp_hs_retained *retained)
{
    uint32_t index;
    dmp_hs_admission_token token = {0U, 0U};
    dmp_hs_admission_token epoch_token = {0U, 0U};
    uint32_t attempt_index;

    if (!live(hs) || retained == NULL || retained->rx_cid == 0U) {
        return DMP_HS_INVALID;
    }
    for (index = 0U; index < DMP_HS_ASSOCIATION_MAX; ++index) {
        if (hs->retained_used[index] && hs->retained[index].namespace_id == retained->namespace_id &&
            hs->retained[index].origin_id == retained->origin_id &&
            hs->retained[index].epoch == retained->epoch && hs->retained[index].rx_cid == retained->rx_cid) {
            if (dmp_hs_admission_retain(hs->admission, hs->retained_cid_tokens[index], &token) != DMP_HS_OK)
                return DMP_HS_STALE;
            if (dmp_hs_admission_retain(hs->admission, hs->retained_epoch_tokens[index], &epoch_token) != DMP_HS_OK) {
                if (!admission_release_one(hs->admission, token)) admission_fail_closed(hs);
                return DMP_HS_STALE;
            }
            break;
        }
    }
    if (token.generation != 0U && epoch_token.generation != 0U) {
        for (index = 0U; index < DMP_HS_ASSOCIATION_MAX; ++index) {
            if (!hs->retained_used[index]) {
                hs->retained[index] = *retained;
                hs->retained_cid_tokens[index] = token;
                hs->retained_epoch_tokens[index] = epoch_token;
                hs->retained_used[index] = 1;
                return DMP_HS_OK;
            }
        }
        if (!admission_release_one(hs->admission, token)) admission_fail_closed(hs);
        if (!admission_release_one(hs->admission, epoch_token)) admission_fail_closed(hs);
        return DMP_HS_REFUSED;
    }
    for (index = 0U; index < DMP_HS_ASSOCIATION_MAX; ++index) {
        const dmp_hs_retained *existing = &hs->retained[index];
        if (!hs->retained_used[index]) continue;
        if (token.generation == 0U && existing->rx_cid == retained->rx_cid) {
            if (dmp_hs_admission_retain(hs->admission, hs->retained_cid_tokens[index], &token) != DMP_HS_OK)
                return DMP_HS_STALE;
        }
        if (epoch_token.generation == 0U && existing->namespace_id == retained->namespace_id &&
            existing->origin_id == retained->origin_id && existing->epoch == retained->epoch &&
            existing->rx_cid == retained->rx_cid) {
            if (dmp_hs_admission_retain(hs->admission, hs->retained_epoch_tokens[index], &epoch_token) != DMP_HS_OK) {
                if (token.generation != 0U && !admission_release_one(hs->admission, token)) admission_fail_closed(hs);
                return DMP_HS_STALE;
            }
        }
    }
    for (attempt_index = 0U; attempt_index < DMP_HS_ATTEMPT_MAX; ++attempt_index) {
        const struct hs_attempt *attempt = &hs->attempts[attempt_index];
        if (attempt->used && attempt->local_rx_cid == retained->rx_cid && attempt->cid_token.generation != 0U) {
            if (dmp_hs_admission_retain(hs->admission, attempt->cid_token, &token) != DMP_HS_OK) return DMP_HS_STALE;
        }
        if (attempt->used && attempt->namespace_id == retained->namespace_id &&
            ((attempt->initiator_id == retained->origin_id && attempt->epoch_i == retained->epoch && attempt->key_i_held) ||
             (attempt->responder_id == retained->origin_id && attempt->epoch_r == retained->epoch && attempt->key_r_held))) {
            dmp_hs_admission_token source = attempt->initiator_id == retained->origin_id
                                                ? attempt->key_i_token : attempt->key_r_token;
            if (dmp_hs_admission_retain(hs->admission, source, &epoch_token) != DMP_HS_OK) {
                if (token.generation != 0U && !admission_release_one(hs->admission, token)) admission_fail_closed(hs);
                return DMP_HS_STALE;
            }
        }
    }
    if (token.generation == 0U &&
        !admission_reserve_cid(hs->admission, retained->rx_cid, &token)) return DMP_HS_REFUSED;
    if (epoch_token.generation == 0U &&
        !admission_reserve_key(hs->admission, retained->namespace_id, retained->origin_id,
                               retained->epoch, &epoch_token)) {
        if (!admission_release_one(hs->admission, token)) admission_fail_closed(hs);
        return DMP_HS_REFUSED;
    }
    for (index = 0U; index < DMP_HS_ASSOCIATION_MAX; ++index) {
        if (!hs->retained_used[index]) {
            hs->retained[index] = *retained;
            hs->retained_cid_tokens[index] = token;
            hs->retained_epoch_tokens[index] = epoch_token;
            hs->retained_used[index] = 1;
            return DMP_HS_OK;
        }
    }
    if (!admission_release_one(hs->admission, token)) admission_fail_closed(hs);
    if (!admission_release_one(hs->admission, epoch_token)) admission_fail_closed(hs);
    return DMP_HS_REFUSED;
}

dmp_hs_status dmp_hs_association_tokens(const dmp_hs *hs, uint32_t attempt_index_in,
                                         dmp_hs_admission_token *cid,
                                         dmp_hs_admission_token *initiator_key,
                                         dmp_hs_admission_token *responder_key)
{
    const struct hs_attempt *attempt = attempt_at(hs, attempt_index_in);
    if (attempt == NULL || cid == NULL || initiator_key == NULL || responder_key == NULL ||
        attempt->cid_token.generation == 0U || !attempt->key_i_held || !attempt->key_r_held)
        return DMP_HS_INVALID;
    *cid = attempt->cid_token;
    *initiator_key = attempt->key_i_token;
    *responder_key = attempt->key_r_token;
    return DMP_HS_OK;
}

int dmp_hs_association_active(const dmp_hs *hs)
{
    uint32_t index;

    if (!live(hs)) {
        return 0;
    }
    for (index = 0U; index < DMP_HS_ATTEMPT_MAX; ++index) {
        const struct hs_attempt *attempt = &hs->attempts[index];

        if (attempt->used && attempt->active && !attempt->terminal) {
            return 1;
        }
    }
    return 0;
}

dmp_hs_view dmp_hs_view_of(const dmp_hs *hs, uint32_t index)
{
    const struct hs_attempt *attempt = attempt_at(hs, index);

    if (attempt == NULL) {
        return live(hs) && hs->config.pairing_allowed ? DMP_HS_VIEW_PAIRING_ALLOWED : DMP_HS_VIEW_IDLE;
    }
    return attempt->view;
}

uint64_t dmp_hs_generation(const dmp_hs *hs, uint32_t index)
{
    const struct hs_attempt *attempt = attempt_at(hs, index);

    return attempt == NULL ? 0U : attempt->generation;
}

uint64_t dmp_hs_deadline(const dmp_hs *hs, uint32_t index)
{
    const struct hs_attempt *attempt = attempt_at(hs, index);

    return attempt == NULL ? 0U : attempt->deadline_ms;
}

uint32_t dmp_hs_noise_writes(const dmp_hs *hs, uint32_t index)
{
    const struct hs_attempt *attempt = attempt_at(hs, index);

    return attempt == NULL ? 0U : attempt->noise_writes;
}

uint32_t dmp_hs_noise_reads(const dmp_hs *hs, uint32_t index)
{
    const struct hs_attempt *attempt = attempt_at(hs, index);

    return attempt == NULL ? 0U : attempt->noise_reads;
}

uint32_t dmp_hs_total_reads(const dmp_hs *hs)
{
    return live(hs) ? hs->total_reads : 0U;
}

uint32_t dmp_hs_global_work(const dmp_hs *hs)
{
    return live(hs) ? hs->global_work : 0U;
}

uint32_t dmp_hs_episode_attempts_used(const dmp_hs *hs)
{
    return live(hs) ? hs->episode_attempts_used : 0U;
}

uint32_t dmp_hs_episode_work(const dmp_hs *hs)
{
    return live(hs) ? hs->episode_work : 0U;
}

uint32_t dmp_hs_rx_cid(const dmp_hs *hs, uint32_t index)
{
    const struct hs_attempt *attempt = attempt_at(hs, index);

    return attempt == NULL ? 0U : attempt->local_rx_cid;
}

uint32_t dmp_hs_remote_rx_cid(const dmp_hs *hs, uint32_t index)
{
    const struct hs_attempt *attempt = attempt_at(hs, index);

    return attempt == NULL ? 0U : attempt->remote_rx_cid;
}

uint32_t dmp_hs_retransmits(const dmp_hs *hs, uint32_t index)
{
    const struct hs_attempt *attempt = attempt_at(hs, index);

    return attempt == NULL ? 0U : attempt->retransmits;
}

int dmp_hs_enrolled(const dmp_hs *hs, uint32_t index)
{
    const struct hs_attempt *attempt = attempt_at(hs, index);

    return attempt != NULL && attempt->enrolled;
}

int dmp_hs_candidate(const dmp_hs *hs, uint32_t index)
{
    const struct hs_attempt *attempt = attempt_at(hs, index);

    return attempt != NULL && attempt->candidate && !attempt->terminal;
}

int dmp_hs_terminal(const dmp_hs *hs, uint32_t index)
{
    const struct hs_attempt *attempt = attempt_at(hs, index);

    return attempt != NULL && attempt->terminal;
}

int dmp_hs_secrets_wiped(const dmp_hs *hs, uint32_t index)
{
    const struct hs_attempt *attempt = attempt_at(hs, index);
    uint8_t zeros[32];

    if (attempt == NULL || !attempt->terminal || attempt->handshake_open || attempt->send_open ||
        attempt->recv_open) {
        return 0;
    }
    memset(zeros, 0, sizeof(zeros));
    return memcmp(attempt->ephemeral, zeros, 32U) == 0 && memcmp(attempt->psk, zeros, 32U) == 0;
}

int dmp_hs_retained_alive(const dmp_hs *hs, uint32_t index)
{
    if (!live(hs) || index >= DMP_HS_ASSOCIATION_MAX) {
        return 0;
    }
    return hs->retained_used[index];
}

const uint8_t *dmp_hs_cached_flight(const dmp_hs *hs, uint32_t index, size_t *length)
{
    const struct hs_attempt *attempt = attempt_at(hs, index);

    if (attempt == NULL || attempt->cached_len == 0U) {
        if (length != NULL) {
            *length = 0U;
        }
        return NULL;
    }
    if (length != NULL) {
        *length = attempt->cached_len;
    }
    return attempt->cached;
}

const uint8_t *dmp_hs_protected_frame(const dmp_hs *hs, uint32_t index, size_t *length)
{
    const struct hs_attempt *attempt = attempt_at(hs, index);

    if (attempt == NULL || attempt->protected_len == 0U) {
        if (length != NULL) {
            *length = 0U;
        }
        return NULL;
    }
    if (length != NULL) {
        *length = attempt->protected_len;
    }
    return attempt->protected_frame;
}

#if DMP_ENABLE_TEST_APIS
int dmp_hs_copy_accepted(const dmp_hs *hs, uint32_t index, uint8_t *out, size_t cap, size_t *length)
{
    const struct hs_attempt *attempt = attempt_at(hs, index);

    if (attempt == NULL || out == NULL || attempt->accepted_len > cap) {
        return 0;
    }
    if (attempt->accepted_len != 0U) {
        memcpy(out, attempt->accepted, attempt->accepted_len);
    }
    if (length != NULL) {
        *length = attempt->accepted_len;
    }
    return 1;
}
#endif

uint32_t dmp_hs_failed_aead(const dmp_hs *hs, uint32_t index)
{
    const struct hs_attempt *attempt = attempt_at(hs, index);

    return attempt == NULL ? 0U : attempt->failed_aead;
}

uint64_t dmp_hs_next_pn(const dmp_hs *hs, uint32_t index)
{
    const struct hs_attempt *attempt = attempt_at(hs, index);

    return attempt == NULL ? 0U : attempt->next_pn;
}

int dmp_hs_copy_attempt_id(const dmp_hs *hs, uint32_t index, uint8_t id[16])
{
    const struct hs_attempt *attempt = attempt_at(hs, index);

    if (attempt == NULL || id == NULL) {
        return 0;
    }
    memcpy(id, attempt->attempt_id, 16U);
    return 1;
}

bool dmp_hs_profile_matches(const dmp_hs *hs, uint32_t index, const uint8_t digest[32])
{
    const struct hs_attempt *attempt = attempt_at(hs, index);
    return attempt != NULL && digest != NULL && memcmp(attempt->profile_hash, digest, 32U) == 0;
}

bool dmp_hs_awaiting_ready(const dmp_hs *hs, uint32_t index)
{
    const struct hs_attempt *attempt = attempt_at(hs, index);
    return attempt != NULL && attempt->initiator && attempt->waiting_ready &&
           !attempt->active && !attempt->terminal;
}

dmp_hs_status dmp_hs_accept_implicit_ready(dmp_hs *hs, uint32_t index)
{
    if (!dmp_hs_awaiting_ready(hs, index)) {
        return DMP_HS_INVALID;
    }
    return become_active(hs, &hs->attempts[index]) ? DMP_HS_OK : DMP_HS_REFUSED;
}

int dmp_hs_copy_hash(const dmp_hs *hs, uint32_t index, uint8_t hash[32])
{
    const struct hs_attempt *attempt = attempt_at(hs, index);

    if (attempt == NULL || hash == NULL || !attempt->hash_valid) {
        return 0;
    }
    memcpy(hash, attempt->handshake_hash, 32U);
    return 1;
}

int dmp_hs_epochs(const dmp_hs *hs, uint32_t index, uint64_t *initiator_epoch, uint64_t *responder_epoch)
{
    const struct hs_attempt *attempt = attempt_at(hs, index);

    if (attempt == NULL || !attempt->hash_valid || initiator_epoch == NULL || responder_epoch == NULL) {
        return 0;
    }
    *initiator_epoch = attempt->epoch_i;
    *responder_epoch = attempt->epoch_r;
    return 1;
}

uint64_t dmp_hs_boot_epoch(const dmp_hs *hs, uint32_t index)
{
    const struct hs_attempt *attempt = attempt_at(hs, index);

    return attempt == NULL ? 0U : attempt->boot_epoch;
}

int dmp_hs_bootstrap_context_of(const dmp_hs *hs, uint32_t index,
                               dmp_hs_bootstrap_context *context)
{
    const struct hs_attempt *attempt = attempt_at(hs, index);

    if (attempt == NULL || context == NULL || attempt->terminal) {
        return 0;
    }
    context->namespace_id = attempt->namespace_id;
    context->origin_id = attempt->initiator ? attempt->initiator_id : attempt->responder_id;
    context->destination_id = attempt->initiator ? attempt->responder_id : attempt->initiator_id;
    context->provisional_epoch = attempt->boot_epoch;
    context->route_ttl = hs->config.confirmation_route_ttl;
    return 1;
}

dmp_hs_status dmp_hs_retain_tx_reservation(const dmp_hs *hs, uint32_t index,
                                           dmp_hs_tx_reservation *reservation)
{
    const struct hs_attempt *attempt = attempt_at(hs, index);
    dmp_hs_tx_reservation retained;
    dmp_hs_admission_token source[ DMP_HS_TX_RESERVATION_MAX ];
    size_t count = 0U;
    size_t i;

    if (attempt == NULL || reservation == NULL || !admission_live(hs->admission)) {
        return DMP_HS_INVALID;
    }
    memset(&retained, 0, sizeof(retained));
    if (attempt->pending_held) source[count++] = attempt->pending_token;
    if (attempt->cid_token.generation != 0U) source[count++] = attempt->cid_token;
    if (attempt->key_i_held) source[count++] = attempt->key_i_token;
    if (attempt->key_r_held) source[count++] = attempt->key_r_token;
    if (count == 0U) return DMP_HS_STALE;
    for (i = 0U; i < count; ++i) {
        if (dmp_hs_admission_retain(hs->admission, source[i],
                                    &retained.tokens[retained.count]) != DMP_HS_OK) {
            size_t rollback;
            for (rollback = 0U; rollback < retained.count; ++rollback) {
                if (!admission_release_one(hs->admission, retained.tokens[rollback])) {
                    admission_fail_closed((dmp_hs *)hs);
                }
            }
            return DMP_HS_REFUSED;
        }
        retained.count++;
    }
    *reservation = retained;
    return DMP_HS_OK;
}

dmp_hs_status dmp_hs_release_tx_reservation(dmp_hs *hs,
                                            dmp_hs_tx_reservation *reservation)
{
    uint32_t i;

    if (!live(hs) || reservation == NULL || reservation->count > DMP_HS_TX_RESERVATION_MAX ||
        !admission_live(hs->admission)) {
        return DMP_HS_INVALID;
    }
    for (i = 0U; i < reservation->count; ++i) {
        if (dmp_hs_admission_release(hs->admission, reservation->tokens[i]) != DMP_HS_OK) {
            admission_fail_closed(hs);
            return DMP_HS_STALE;
        }
        memset(&reservation->tokens[i], 0, sizeof(reservation->tokens[i]));
    }
    reservation->count = 0U;
    return DMP_HS_OK;
}

dmp_hs_status dmp_hs_retain_association_reservation(
    const dmp_hs *hs, uint32_t index, dmp_hs_tx_reservation *reservation)
{
    const struct hs_attempt *attempt = attempt_at(hs, index);
    dmp_hs_status status;

    if (attempt == NULL || attempt->terminal || !attempt->active ||
        attempt->pending_held || !attempt->key_i_held || !attempt->key_r_held ||
        attempt->cid_token.generation == 0U || reservation == NULL) {
        return DMP_HS_INVALID;
    }
    status = dmp_hs_retain_tx_reservation(hs, index, reservation);
    if (status != DMP_HS_OK) {
        return status;
    }
    if (reservation->count != 3U) {
        if (dmp_hs_release_tx_reservation((dmp_hs *)hs, reservation) != DMP_HS_OK) {
            return DMP_HS_STALE;
        }
        return DMP_HS_STALE;
    }
    return DMP_HS_OK;
}

uint8_t dmp_hs_expect_flight(const dmp_hs *hs, uint32_t index)
{
    const struct hs_attempt *attempt = attempt_at(hs, index);

    return attempt == NULL ? 0U : attempt->expect_flight;
}

int dmp_hs_copy_partial(const dmp_hs *hs, uint8_t *out, size_t capacity, size_t *length)
{
    if (!live(hs) || !hs->partial_used || out == NULL || length == NULL || capacity < hs->partial_len) {
        return 0;
    }
    memcpy(out, hs->partial, hs->partial_len);
    *length = hs->partial_len;
    return 1;
}

uint32_t dmp_hs_pending(const dmp_hs *hs)
{
    return live(hs) ? pending_count(hs) : 0U;
}
