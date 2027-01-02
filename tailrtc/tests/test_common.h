#ifndef TAILRTC_TEST_COMMON_H
#define TAILRTC_TEST_COMMON_H

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>

#define CHECK(cond)                                                               \
    do {                                                                          \
        if (!(cond)) {                                                            \
            fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__,    \
                    #cond);                                                       \
            abort();                                                              \
        }                                                                         \
    } while (0)

/*
 * The Android emulator runner can opt in to bounded timing allowances for checks
 * that depend on guest scheduling. Host tests, and any emulator run without the
 * opt-in, keep the strict limits.
 */
static inline uint64_t test_emulator_timing_scale(void)
{
    const char *enabled = getenv("TAILRTC_TEST_EMULATOR");
    return (enabled != NULL && enabled[0] != '\0') ? 4u : 1u;
}

static inline uint64_t test_timing_allowance_us(uint64_t strict_us)
{
    return strict_us * test_emulator_timing_scale();
}

#endif /* TAILRTC_TEST_COMMON_H */
