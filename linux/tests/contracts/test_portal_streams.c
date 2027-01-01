#include "capture/tr_portal_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define CHECK(expr) do { if (!(expr)) { fprintf(stderr, "Stream contract failed at %d\n", __LINE__); exit(1); } } while (0)

static void test_virtual_output_matcher(void) {
    const char *uuid = "7c1e0b9a-4f1d-4f67-9b8c-0a5c9d2e6f10";
    const char *gnome_desc = "MetaVendor";
    const char *gnome_make = "MetaVendor";
    const char *gnome_model = "Virtual remote monitor";

    /* GNOME/Mutter virtual output: mapping id is a UUID, identity is Meta-N. */
    CHECK(tr_portal_virtual_match_output(uuid, true, "Meta-0", gnome_desc,
                                         gnome_make, gnome_model));
    CHECK(tr_portal_virtual_match_output(NULL, true, "Meta-1", "",
                                         gnome_make, gnome_model));
    CHECK(tr_portal_virtual_match_output(uuid, true, "Meta-0", NULL,
                                         gnome_make, gnome_model));

    /* Inactive session: never match, even when the mapping id equals the id. */
    CHECK(!tr_portal_virtual_match_output(uuid, false, "Meta-0", gnome_desc,
                                          gnome_make, gnome_model));
    CHECK(!tr_portal_virtual_match_output("Meta-0", false, "Meta-0", gnome_desc,
                                          gnome_make, gnome_model));

    /* Existing mapping-id match still works for KDE/wlroots. */
    CHECK(tr_portal_virtual_match_output("Virtual-1", true, "Virtual-1",
                                         "Virtual Output", "KDE",
                                         "Virtual Output"));
    CHECK(!tr_portal_virtual_match_output("monitor-a", true, "Virtual-1",
                                          "Virtual Output", "KDE",
                                          "Virtual Output"));

    /* Physical and unrelated virtual outputs stay visible. */
    CHECK(!tr_portal_virtual_match_output(uuid, true, "HDMI-A-1",
                                          "Dell Inc. U2410", "Dell Inc.",
                                          "U2410"));
    CHECK(!tr_portal_virtual_match_output(uuid, true, "Virtual-2",
                                          "Virtual Output", "KDE",
                                          "Virtual Output"));
    CHECK(!tr_portal_virtual_match_output(uuid, true, "MetaVendor", gnome_desc,
                                          gnome_make, gnome_model));
    CHECK(!tr_portal_virtual_match_output(uuid, true, "Meta-0", gnome_desc,
                                          "Dell Inc.", "U2410"));
    CHECK(!tr_portal_virtual_match_output(uuid, true, "Meta-0", gnome_desc,
                                          gnome_make, "Other monitor"));
    CHECK(!tr_portal_virtual_match_output(uuid, true, "Meta-0",
                                          "MetaVendor Virtual remote monitor",
                                          gnome_make, gnome_model));
    CHECK(!tr_portal_virtual_match_output(uuid, true, "Meta-", gnome_desc,
                                          gnome_make, gnome_model));
    CHECK(!tr_portal_virtual_match_output(uuid, true, NULL, gnome_desc,
                                          gnome_make, gnome_model));
}

void test_portal_streams(void) {
    test_virtual_output_matcher();
#ifdef TAILREMOTE_HAS_SDBUS
    int fds[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, fds) == 0);
    sd_bus *bus = NULL;
    sd_bus_message *m = NULL;
    CHECK(sd_bus_new(&bus) >= 0);
    CHECK(sd_bus_set_fd(bus, fds[0], fds[0]) >= 0);
    CHECK(sd_bus_start(bus) >= 0);
    CHECK(sd_bus_message_new_signal(bus, &m, "/test", "org.tailremote.Test", "Streams") >= 0);
    CHECK(sd_bus_message_open_container(m, 'a', "(ua{sv})") >= 0);
    CHECK(sd_bus_message_append(m, "(ua{sv})", 41u, 5,
        "size", "(ii)", 1600, 900, "position", "(ii)", -1600, 0,
        "mapping_id", "s", "monitor-a", "id", "s", "0", "source_type", "u", 1u) >= 0);
    CHECK(sd_bus_message_append(m, "(ua{sv})", 72u, 4,
        "size", "(ii)", 1536, 864, "position", "(ii)", 0, 0,
        "mapping_id", "s", "monitor-b", "future_property", "t", UINT64_MAX) >= 0);
    CHECK(sd_bus_message_append(m, "(ua{sv})", 93u, 0) >= 0);
    CHECK(sd_bus_message_close_container(m) >= 0);
    CHECK(sd_bus_message_seal(m, 1, 0) >= 0);
    CHECK(sd_bus_message_rewind(m, true) >= 0);
    tr_portal_stream_t *streams = NULL;
    size_t count = 0;
    tr_portal_parse_streams(m, &streams, &count);
    CHECK(count == 3);
    CHECK(streams[0].node_id == 41 && streams[0].pos_x == -1600);
    CHECK(streams[0].width == 1600 && streams[0].height == 900);
    CHECK(streams[0].source_type == 1 && strcmp(streams[0].id, "0") == 0);
    CHECK(streams[1].node_id == 72 && streams[1].width == 1536 && streams[1].height == 864);
    CHECK(streams[1].has_pos && strcmp(streams[1].mapping_id, "monitor-b") == 0);
    CHECK(streams[2].node_id == 93 && !streams[2].has_pos && streams[2].width == 0);
    CHECK(sd_bus_message_at_end(m, true) > 0);
    free(streams);
    sd_bus_message_unref(m);
    sd_bus_close(bus);
    sd_bus_unref(bus);
    close(fds[1]);
#endif
}
