#ifndef DMP_REASSEMBLY_H
#define DMP_REASSEMBLY_H

#include "dmp/identity.h"

#ifdef __cplusplus
extern "C" {
#endif

enum { DMP_REASSEMBLY_METADATA_BYTES = DMP_MAX_HEADER_BYTES };

typedef struct {
    uint32_t slot;
    uint64_t generation;
} dmp_reassembly_handle;

typedef enum {
    DMP_REASSEMBLY_TOMBSTONE_UNUSED = 0,
    DMP_REASSEMBLY_TOMBSTONE_RESERVED,
    DMP_REASSEMBLY_TOMBSTONE_EXPIRED,
    DMP_REASSEMBLY_TOMBSTONE_REJECTED,
    DMP_REASSEMBLY_TOMBSTONE_COMPLETED_DATA
} dmp_reassembly_tombstone_state;

/* Caller-owned bounded state. Do not edit while the engine is initialized. */
typedef struct {
    uint64_t generation;
    dmp_message_key source;
    dmp_identity_handle context;
    dmp_header_fields fields;
    dmp_time_ms deadline;
    uint32_t service_id;
    uint32_t chunk_size;
    uint32_t total_size;
    uint32_t received_bitmap;
    uint32_t tombstone_slot;
    uint16_t metadata_len;
    uint8_t live;
    uint8_t complete;
    /* R4.2 collection timer. The interval is burst_span+forward_delay+
     * feedback_guard from the first slice that armed it, not collect_ms.
     * status_count is the FRAG_STATUS budget. status_expected is the single
     * pending snapshot; status_mask is that snapshot. */
    dmp_time_ms collection_due;
    uint32_t status_count;
    uint32_t status_mask;
    uint8_t collection_armed;
    uint8_t status_expected;
    uint8_t pending_acceptance;
} dmp_reassembly_slot;

/* Tombstones never retain payload or pin an identity-table slot. EXPIRED and
 * REJECTED fence reopening until context retirement. An active or successfully
 * completed best-effort DATA transfer also owns its separate completion row.
 * 48 bytes are reserved by the profile contract. */
typedef struct {
    dmp_message_key source;
    dmp_identity_handle context;
    uint32_t completion_slot; /* One-based index; zero means no completion row. */
    uint8_t state; /* dmp_reassembly_tombstone_state */
    uint8_t reserved[3];
} dmp_reassembly_tombstone;

/* Caller-owned optional storage for best-effort fragmented DATA only. A first
 * slice reserves this row. Completion fills it with the original geometry and
 * immutable metadata and releases the assembly and its payload. */
typedef struct {
    dmp_header_fields fields; /* Normalized fields with original chunk/total size. */
    dmp_time_ms deadline;
    uint32_t tombstone_slot;
    uint32_t service_id;
    uint16_t metadata_len;
    uint8_t live;
    uint8_t metadata[DMP_REASSEMBLY_METADATA_BYTES];
} dmp_reassembly_completion;

typedef struct {
    const dmp_frame_view *frame;
    dmp_identity_handle context;
    uint32_t service_id;
    dmp_bytes plaintext;
    /* Canonical immutable TLVs in wire order, with the per-frame SECURITY TLV
     * omitted. Preserve identity, REPLY_TO, service and unknown safe TLVs. */
    dmp_bytes immutable_metadata;
} dmp_reassembly_input;

typedef struct {
    dmp_message_key source;
    dmp_identity_handle context;
    uint32_t service_id;
    /* FRAG is cleared; fragment fields, route TTL and per-frame PN are zero. */
    dmp_header_fields fields;
    dmp_bytes payload;
    dmp_bytes immutable_metadata;
} dmp_reassembly_message;

typedef struct {
    const dmp_admitted_profile *profile;
    dmp_identity_table *identity;
    dmp_reassembly_slot *assemblies;
    size_t assembly_capacity;
    dmp_reassembly_tombstone *tombstones;
    size_t tombstone_capacity;
    uint8_t *payloads;
    size_t payload_capacity;
    uint8_t *metadata;
    size_t metadata_capacity;
    dmp_reassembly_completion *data_completions;
    size_t data_completion_capacity;
} dmp_reassembly_storage;

typedef struct {
    dmp_reassembly_storage storage;
    dmp_admitted_profile profile;
    uint64_t generation;
    uint8_t initialized;
    uint8_t reserved[7];
} dmp_reassembly;

/* Storage remains caller-owned for the engine lifetime. Init requires at least
 * the admitted active/tombstone counts, assembly_slots*message_bytes payload
 * bytes, assembly_slots*DMP_REASSEMBLY_METADATA_BYTES metadata bytes and
 * peers*data_completions_per_peer optional completion rows. Any extra storage
 * does not raise admitted quotas. */
dmp_status dmp_reassembly_init(dmp_reassembly *engine,
                               const dmp_reassembly_storage *storage,
                               const dmp_admitted_profile *profile,
                               dmp_identity_table *identity);

/* Read-only check of any verified frame with a resolved own key and context.
 * OK means untracked, INCOMPLETE means matching active assembly, DUPLICATE
 * means matching best-effort DATA completion, CANCELLED means fenced terminal
 * rejection and DEADLINE_EXPIRED means fenced expiry. MALFORMED means conflicting
 * immutable metadata. Checks include the original FRAG presence and geometry. */
dmp_status dmp_reassembly_preflight(const dmp_reassembly *engine,
                                    dmp_message_key key,
                                    const dmp_reassembly_input *input,
                                    dmp_time_ms now);

/* Read-only fragment admission before any caller-owned state is bound. OK
 * means the fragment can enter a matching assembly or reserve a new assembly
 * and all associated credits. It does not reserve those resources or copy bytes. */
dmp_status dmp_reassembly_can_accept_fragment(const dmp_reassembly *engine,
                                             const dmp_reassembly_input *input,
                                             dmp_time_ms now);

/* Accept one already parsed and per-frame verified fragment. New/partial
 * acceptance returns INCOMPLETE; identical repeats return DUPLICATE; the
 * completing slice returns OK and publishes a generation-safe handle. Output
 * is unchanged for all other statuses. Calls are serialized by one owner. */
dmp_status dmp_reassembly_on_fragment(dmp_reassembly *engine,
                                      const dmp_reassembly_input *input,
                                      dmp_time_ms now,
                                      dmp_reassembly_handle *completed);

/* Expires due incomplete or deferred transfers, turning each reserved tombstone into
 * a no-reopen identity fence counted in expired_count. Also reclaims expired
 * best-effort DATA completions. expired_count is published on success. */
dmp_status dmp_reassembly_poll(dmp_reassembly *engine, dmp_time_ms now,
                               size_t *expired_count);

/* The returned spans borrow engine storage until release. Only complete
 * handles can be read or released. Best-effort DATA requires finish_data to
 * retain its completion fence. */
dmp_status dmp_reassembly_get(const dmp_reassembly *engine,
                              dmp_reassembly_handle handle,
                              dmp_reassembly_message *out);
dmp_status dmp_reassembly_release(dmp_reassembly *engine,
                                  dmp_reassembly_handle handle);

/* Finalize successful DATA at the now used for final admission. The caller
 * first commits the external reliable acceptance record, if required, and
 * completes application delivery. Releases payload, active metadata and the
 * context retain. Best-effort DATA keeps its pre-reserved completion fence. */
dmp_status dmp_reassembly_finish_data(dmp_reassembly *engine,
                                     dmp_reassembly_handle handle,
                                     dmp_time_ms now);

/* Discard a complete message after terminal rejection. Releases payload,
 * metadata and the identity retain, while preserving a bounded no-reopen
 * tombstone until the identity context is retired. */
dmp_status dmp_reassembly_reject(dmp_reassembly *engine,
                                 dmp_reassembly_handle handle);

/* Call only after dmp_identity_context_retire succeeded for this exact
 * generation. It releases that context's terminal fences and completions. */
dmp_status dmp_reassembly_context_retired(dmp_reassembly *engine,
                                          dmp_identity_handle context);

#ifdef __cplusplus
}
#endif
#endif
