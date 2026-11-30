#ifndef DMP_PENDING_ACCEPTANCE_H
#define DMP_PENDING_ACCEPTANCE_H

#include "dmp/reassembly.h"

/* Keep a fully received exchange retryable up to its original assembly
 * deadline. Match duplicate slice bytes while admission is still pending. */
dmp_status dmp_reassembly_defer_acceptance(dmp_reassembly *engine,
                                         dmp_reassembly_handle handle);

#endif
