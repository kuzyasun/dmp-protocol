#ifndef DMP_PRIVATE_FRAGMENT_PLAN_H
#define DMP_PRIVATE_FRAGMENT_PLAN_H

#include "dmp/reliability.h"

/* Probe a logical frame and, when allowed, its first full slice. A count of
 * zero means one frame. The probe may turn logical into the slice view. */
dmp_status dmp_reliability_measure_fragments(const dmp_reliability *engine,
                                             dmp_reliability_logical *logical,
                                             bool allow_fragments, uint32_t *count);

/* The endpoint has already measured this exact DATA on the selected route. */
dmp_status dmp_reliability_submit_measured_data(dmp_reliability *engine, uint32_t service_id,
                                               dmp_bytes payload, dmp_bytes token,
                                               uint32_t fragment_count, dmp_time_ms now,
                                               dmp_reliability_handle *out);

#endif
