#include "replay_window.h"

#include <string.h>

static int bit_at(const uint8_t *bits, uint32_t index)
{
    return (bits[index / 8U] >> (index % 8U)) & 1;
}

static void bit_put(uint8_t *bits, uint32_t index, int value)
{
    uint8_t mask = (uint8_t)(1U << (index % 8U));

    if (value) {
        bits[index / 8U] |= mask;
    } else {
        bits[index / 8U] &= (uint8_t)~mask;
    }
}

static size_t byte_count(uint32_t width)
{
    return (size_t)((width + 7U) / 8U);
}

void dmp_replay_window_init(dmp_replay_window *window, uint32_t width)
{
    if (window == NULL) {
        return;
    }
    memset(window, 0, sizeof(*window));
    /* Width 0 keeps admit closed. Handshake init rejects W above the ceiling;
     * this guard stops a larger width from writing past the bitmap. */
    if (width < DMP_REPLAY_WINDOW_MIN || width > DMP_REPLAY_WINDOW_MAX ||
        (width & (width - 1U)) != 0U) {
        return;
    }
    window->width = width;
}

void dmp_replay_window_clear(dmp_replay_window *window)
{
    uint32_t width;

    if (window == NULL) {
        return;
    }
    width = window->width;
    dmp_replay_window_init(window, width);
}

int dmp_replay_window_admit(const dmp_replay_window *window, uint64_t pn)
{
    uint32_t width;

    if (window == NULL || window->width < DMP_REPLAY_WINDOW_MIN) {
        return 0;
    }
    if (!window->open) {
        return 1;
    }
    width = window->width;
    if (pn > window->highest) {
        return 1;
    }
    if (window->highest - pn >= width) {
        return 0;
    }
    return !bit_at(window->bits, (uint32_t)pn & (width - 1U));
}

int dmp_replay_window_commit(dmp_replay_window *window, uint64_t pn)
{
    uint32_t width;
    uint32_t mask;

    if (!dmp_replay_window_admit(window, pn)) {
        return 0;
    }
    width = window->width;
    mask = width - 1U;
    if (!window->open) {
        window->open = 1;
        window->highest = pn;
    } else if (pn > window->highest) {
        const uint64_t advance = pn - window->highest;

        if (advance >= width) {
            memset(window->bits, 0, byte_count(width));
        } else {
            const uint32_t first = (uint32_t)window->highest & mask;

            /* Slots for newly skipped PNs can still hold bits from the
             * previous turn around the ring. The incoming PN is set below. */
            for (uint32_t skipped = 1U; skipped < (uint32_t)advance; ++skipped) {
                bit_put(window->bits, (first + skipped) & mask, 0);
            }
        }
        window->highest = pn;
    }
    bit_put(window->bits, (uint32_t)pn & mask, 1);
    return 1;
}
