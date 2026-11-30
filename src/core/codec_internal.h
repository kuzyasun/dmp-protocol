#ifndef DMP_PRIVATE_CODEC_INTERNAL_H
#define DMP_PRIVATE_CODEC_INTERNAL_H

#include "dmp/core.h"

/* Measure the header after whole-frame validation, using the same size-only
 * payload and trailer placeholders as dmp_core_encode_header. */
dmp_status dmp_core_measure_header(const dmp_frame_spec *frame,
                                   const dmp_core_limits *limits, size_t *written);

#endif
