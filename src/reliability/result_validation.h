#ifndef DMP_RELIABILITY_RESULT_VALIDATION_H
#define DMP_RELIABILITY_RESULT_VALIDATION_H

#include "dmp/reliability.h"

typedef int (*dmp_reliability_result_validate_fn)(void *user, const dmp_frame_view *frame,
                                                  uint32_t service_id, dmp_bytes plaintext);

typedef struct {
    dmp_reliability_result_validate_fn validate;
    void *user;
    const dmp_frame_view *logical_frame;
    bool retained_fragment;
    bool accepted;
    bool rejected;
} dmp_reliability_result_validation;

static inline bool fragmented_exchange(const dmp_frame_view *frame)
{
    return (frame->fields.options & DMP_OPT_FRAG) != 0U &&
           (frame->fields.type == DMP_TYPE_REQ || frame->fields.type == DMP_TYPE_RSP ||
            frame->fields.type == DMP_TYPE_ERR);
}

/* Run policy for a first correlated application result. A non-NULL validation
 * reports new acceptance or a correlated protocol rejection separately from
 * receipt send status.
 * retained_fragment restricts processing to a duplicate with matching retained
 * identity and metadata. Its plaintext may be a single verified slice. */
dmp_status dmp_reliability_on_rx_validate_result(dmp_reliability *engine,
                                                 const dmp_reliability_input *input,
                                                 dmp_time_ms now,
                                                 dmp_reliability_result_validation *validation);

#endif
