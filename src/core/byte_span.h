#ifndef DMP_PRIVATE_BYTE_SPAN_H
#define DMP_PRIVATE_BYTE_SPAN_H

#include "dmp/base.h"

static inline bool dmp_bytes_valid(dmp_bytes bytes)
{
    return bytes.data != NULL || bytes.size == 0U;
}

static inline bool dmp_buffer_valid(dmp_buffer buffer)
{
    return buffer.data != NULL || buffer.capacity == 0U;
}

size_t dmp_uleb_width(uint64_t value);

static inline dmp_bytes dmp_logical_slice(dmp_bytes full, uint32_t chunk, uint32_t index)
{
    uint64_t offset = (uint64_t)chunk * index;
    size_t remaining;
    if (chunk == 0U) {
        return index == 0U ? full : (dmp_bytes){0};
    }
    if (full.data == NULL || offset >= full.size) {
        return (dmp_bytes){0};
    }
    remaining = full.size - (size_t)offset;
    return (dmp_bytes){full.data + (size_t)offset, remaining < chunk ? remaining : chunk};
}

/* Treat an unrepresentable range end as overlap before adding the length. */
static inline bool dmp_ranges_overlap(const void *left, size_t left_size,
                                      const void *right, size_t right_size)
{
    uintptr_t a, b;

    if (left_size == 0U || right_size == 0U || left == NULL || right == NULL) {
        return false;
    }
    a = (uintptr_t)left;
    b = (uintptr_t)right;
    if (left_size > UINTPTR_MAX - a || right_size > UINTPTR_MAX - b) {
        return true;
    }
    return a < b + right_size && b < a + left_size;
}

#endif
