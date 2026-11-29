#include "dmp/endpoint.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(condition)                                                     \
    do {                                                                     \
        if (!(condition)) {                                                  \
            fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__,  \
                    #condition);                                             \
            return 1;                                                        \
        }                                                                    \
    } while (0)

enum { PEERS = 2, MTU = 256, ADAPTERS = 2 };

static dmp_status reject_submit(void *user, const dmp_tx_submission *submission)
{
    (void)user;
    (void)submission;
    return DMP_BUSY;
}

static dmp_status reject_cancel(void *user, dmp_tx_token token)
{
    (void)user;
    (void)token;
    return DMP_STALE_HANDLE;
}

static void discard_notice(void *user, const dmp_endpoint_notice *notice)
{
    (void)user;
    (void)notice;
}

static int check_endpoint(unsigned char *arena, size_t size, size_t alignment)
{
    dmp_endpoint endpoint;
    dmp_endpoint_peer_state peers[PEERS];
    dmp_identity_slot identities[2 * PEERS];
    dmp_reliability_adapter_slot adapters[ADAPTERS];
    dmp_reassembly_slot assemblies[PEERS];
    dmp_reassembly_tombstone tombstones[PEERS];
    uint8_t frames[ADAPTERS * MTU];
    dmp_config profile = {
        .namespace_id = 1U, .node_id = {10U, 20U},
        .default_service = 1U, .service_id = {1U, 2U},
        .security_mode = DMP_PROFILE_SECURITY_SEC1,
        .peers = PEERS, .operations_per_service = 1U,
        .assemblies_per_peer = 1U, .assembly_tombstones_per_peer = 1U,
        .assembly_slots = PEERS, .assembly_tombstone_slots = PEERS,
        .adapter_slots = ADAPTERS, .control_slots = 1U,
        .message_bytes = 64U, .fragments = 1U, .chunk_bytes = 32U,
        .encoded_mtu = MTU, .forward_mtu = MTU, .return_mtu = MTU
    };
    dmp_transport transport = {
        .caps = {.max_frame_bytes = MTU, .ownership = DMP_TX_COPY},
        .submit = reject_submit, .cancel = reject_cancel
    };
    dmp_endpoint_storage storage = {
        .profile = &profile, .framing_mode = DMP_ENDPOINT_FRAMING_PACKET,
        .peer_states = peers, .peer_state_capacity = PEERS,
        .identity_slots = identities, .identity_capacity = 2U * PEERS,
        .context = {
            .local = {.namespace_id = 1U, .origin_id = 10U},
            .peer = {.namespace_id = 1U, .origin_id = 20U},
            .security = 1U
        },
        .transport = &transport, .notice = discard_notice,
        .handshake_admission = arena, .handshake_admission_capacity = size,
        .handshake_max_pending = PEERS, .handshake_max_scratch = 1U,
        .handshake_global_work = 1U, .handshake_ingress_work = 1U,
        .adapters = adapters, .adapter_capacity = ADAPTERS,
        .frames = frames, .frame_capacity = sizeof frames,
        .assemblies = assemblies, .assembly_capacity = PEERS,
        .tombstones = tombstones, .tombstone_capacity = PEERS
    };

    memset(&endpoint, 0, sizeof endpoint);
    if (alignment > 1U) {
        unsigned char endpoint_before[sizeof endpoint];

        memcpy(endpoint_before, &endpoint, sizeof endpoint);
        memset(arena, 0xA5, size + 1U);
        storage.handshake_admission = arena + 1U;
        CHECK(dmp_endpoint_init(&endpoint, &storage, 0U) == DMP_UNSUPPORTED);
        profile.peers = 1U;
        CHECK(dmp_endpoint_init(&endpoint, &storage, 0U) == DMP_INVALID_ARGUMENT);
        CHECK(memcmp(endpoint_before, &endpoint, sizeof endpoint) == 0);
        for (size_t i = 0U; i < size + 1U; ++i) {
            CHECK(arena[i] == 0xA5U);
        }
        profile.peers = PEERS;
        storage.handshake_admission = arena;
    }
    CHECK(dmp_endpoint_init(&endpoint, &storage, 0U) == DMP_OK);
    CHECK(dmp_endpoint_handshake_admission(&endpoint) == storage.handshake_admission);
    return 0;
}

int main(void)
{
    const size_t size = dmp_endpoint_handshake_admission_size();
    const size_t alignment = dmp_endpoint_handshake_admission_alignment();
    CHECK(size != 0U && alignment != 0U && size <= SIZE_MAX - alignment);

    /* Portable for C11 consumers whose allocator does not offer aligned_alloc. */
    unsigned char *backing = malloc(size + alignment);
    CHECK(backing != NULL);
    const size_t remainder = (uintptr_t)backing % alignment;
    unsigned char *arena = backing + (remainder == 0U ? 0U : alignment - remainder);
    const int result = check_endpoint(arena, size, alignment);
    free(backing);
    return result;
}
