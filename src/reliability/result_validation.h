#ifndef DMP_RELIABILITY_RESULT_VALIDATION_H
#define DMP_RELIABILITY_RESULT_VALIDATION_H

#include "dmp/reliability.h"

typedef int (*dmp_reliability_result_validate_fn)(void *user, const dmp_frame_view *frame,
                                                  uint32_t service_id, dmp_bytes plaintext);

typedef struct {
    dmp_reliability_result_validate_fn validate;
    void *user;
    const dmp_frame_view *logical_frame;
    bool discarded_result;
} dmp_reliability_result_validation;

/* Run policy for a first correlated application result before changing its
 * request state. The policy is optional; a non-NULL validation reports an
 * unaccepted result separately from the RX status. */
dmp_status dmp_reliability_on_rx_validate_result(dmp_reliability *engine,
                                                 const dmp_reliability_input *input,
                                                 dmp_time_ms now,
                                                 dmp_reliability_result_validation *validation);

#endif
