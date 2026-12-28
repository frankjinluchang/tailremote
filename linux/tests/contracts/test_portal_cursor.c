#include "capture/tr_portal_session.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            exit(1);                                                             \
        }                                                                        \
    } while (0)

static void expect_plan(uint32_t available_modes, bool show_cursor, bool prefer_embedded,
                        const uint32_t *want, size_t want_count) {
    tr_portal_cursor_plan_t plan =
        tr_portal_cursor_mode_plan(available_modes, show_cursor, prefer_embedded);
    CHECK(plan.count == want_count);
    for (size_t i = 0; i < want_count; ++i) {
        CHECK(plan.modes[i] == want[i]);
    }
}

void test_portal_cursor(void) {
    const uint32_t all = TR_PORTAL_CURSOR_HIDDEN | TR_PORTAL_CURSOR_EMBEDDED |
                         TR_PORTAL_CURSOR_METADATA;

    /* Preferred embedded mode wins over metadata when advertised. */
    {
        const uint32_t want[] = {TR_PORTAL_CURSOR_EMBEDDED, TR_PORTAL_CURSOR_METADATA,
                                 TR_PORTAL_CURSOR_HIDDEN};
        expect_plan(all, false, true, want, 3);
    }

    /* Upstream behavior when the preference is off: metadata first. */
    {
        const uint32_t want[] = {TR_PORTAL_CURSOR_METADATA, TR_PORTAL_CURSOR_HIDDEN};
        expect_plan(all, false, false, want, 2);
    }

    /* Embedded not advertised: preference does not invent it before metadata. */
    {
        const uint32_t want[] = {TR_PORTAL_CURSOR_METADATA, TR_PORTAL_CURSOR_HIDDEN};
        expect_plan(TR_PORTAL_CURSOR_METADATA | TR_PORTAL_CURSOR_HIDDEN, false, true, want, 2);
    }

    /* Metadata not advertised, embedded is: preference picks embedded, then hidden. */
    {
        const uint32_t want[] = {TR_PORTAL_CURSOR_EMBEDDED, TR_PORTAL_CURSOR_HIDDEN};
        expect_plan(TR_PORTAL_CURSOR_EMBEDDED | TR_PORTAL_CURSOR_HIDDEN, false, true, want, 2);
    }

    /* Metadata not advertised and preference off: embedded is not chosen unless
     * show_cursor asks for the fallback. */
    {
        const uint32_t want[] = {TR_PORTAL_CURSOR_HIDDEN};
        expect_plan(TR_PORTAL_CURSOR_EMBEDDED | TR_PORTAL_CURSOR_HIDDEN, false, false, want, 1);
    }
    {
        const uint32_t want[] = {TR_PORTAL_CURSOR_EMBEDDED};
        expect_plan(TR_PORTAL_CURSOR_EMBEDDED | TR_PORTAL_CURSOR_HIDDEN, true, false, want, 1);
    }

    /* show_cursor fallback is preserved independently of the embedded preference. */
    {
        const uint32_t want[] = {TR_PORTAL_CURSOR_METADATA, TR_PORTAL_CURSOR_EMBEDDED};
        expect_plan(TR_PORTAL_CURSOR_METADATA | TR_PORTAL_CURSOR_HIDDEN, true, false, want, 2);
    }
    {
        const uint32_t want[] = {TR_PORTAL_CURSOR_EMBEDDED, TR_PORTAL_CURSOR_METADATA,
                                 TR_PORTAL_CURSOR_EMBEDDED};
        expect_plan(all, true, true, want, 3);
    }

    /* Hidden-only portal: preference cannot select embedded when it is not
     * advertised; show_cursor's embedded fallback still applies. */
    {
        const uint32_t want[] = {TR_PORTAL_CURSOR_HIDDEN};
        expect_plan(TR_PORTAL_CURSOR_HIDDEN, false, true, want, 1);
    }
    {
        const uint32_t want[] = {TR_PORTAL_CURSOR_EMBEDDED};
        expect_plan(TR_PORTAL_CURSOR_HIDDEN, true, true, want, 1);
    }

    /* AvailableCursorModes property unavailable (modes treated as zero). */
    {
        const uint32_t want[] = {TR_PORTAL_CURSOR_HIDDEN};
        expect_plan(0u, false, true, want, 1);
    }
    {
        const uint32_t want[] = {TR_PORTAL_CURSOR_EMBEDDED};
        expect_plan(0u, true, true, want, 1);
    }

    printf("test_portal_cursor: OK\n");
}
