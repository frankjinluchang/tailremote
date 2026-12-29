#include "tr_settings.h"
#include "tr_json.h"

#undef NDEBUG
#include <assert.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void set_temp_settings(char *settings_path, size_t cap, char *dir, size_t dir_cap) {
    char tmpl[] = "/tmp/tr-scroll-direction-XXXXXX";
    char *tmp = mkdtemp(tmpl);
    assert(tmp != NULL);
    snprintf(dir, dir_cap, "%s", tmp);
    snprintf(settings_path, cap, "%s/settings.json", tmp);
    assert(setenv("TAILREMOTE_SETTINGS_PATH", settings_path, 1) == 0);
}

static void cleanup_temp_settings(const char *dir, const char *settings_path) {
    char lock_path[PATH_MAX];
    snprintf(lock_path, sizeof(lock_path), "%s.lock", settings_path);
    (void)unlink(lock_path);
    (void)unlink(settings_path);
    (void)rmdir(dir);
    unsetenv("TAILREMOTE_SETTINGS_PATH");
}

static char *read_file(const char *path, size_t *len_out) {
    int fd = open(path, O_RDONLY);
    assert(fd >= 0);
    struct stat st;
    assert(fstat(fd, &st) == 0);
    size_t cap = (size_t)st.st_size + 1;
    char *buf = (char *)malloc(cap);
    assert(buf != NULL);
    ssize_t n = read(fd, buf, cap - 1);
    close(fd);
    assert(n >= 0);
    buf[n] = '\0';
    if (len_out) *len_out = (size_t)n;
    return buf;
}

static void test_names_and_parsing(void) {
    assert(strcmp(tr_settings_scroll_direction_name(TR_SCROLL_DIRECTION_NATURAL), "natural") == 0);
    assert(strcmp(tr_settings_scroll_direction_name(TR_SCROLL_DIRECTION_TRADITIONAL), "traditional") == 0);

    tr_scroll_direction_t dir = TR_SCROLL_DIRECTION_TRADITIONAL;
    assert(tr_settings_scroll_direction_parse("natural", &dir));
    assert(dir == TR_SCROLL_DIRECTION_NATURAL);
    dir = TR_SCROLL_DIRECTION_NATURAL;
    assert(tr_settings_scroll_direction_parse("traditional", &dir));
    assert(dir == TR_SCROLL_DIRECTION_TRADITIONAL);

    assert(!tr_settings_scroll_direction_parse(NULL, &dir));
    assert(!tr_settings_scroll_direction_parse("", &dir));
    assert(!tr_settings_scroll_direction_parse("Natural", &dir));
    assert(!tr_settings_scroll_direction_parse("TRADITIONAL", &dir));
    assert(!tr_settings_scroll_direction_parse("sideways", &dir));
}

static void test_default_natural_when_absent_or_invalid(void) {
    char dir[PATH_MAX];
    char settings_path[PATH_MAX];
    set_temp_settings(settings_path, sizeof(settings_path), dir, sizeof(dir));

    assert(tr_settings_load_scroll_direction() == TR_SCROLL_DIRECTION_NATURAL);

    const char *bad_values[] = {
        "{\"scrollDirection\":\"sideways\"}",
        "{\"scrollDirection\":\"Natural\"}",
        "{\"scrollDirection\":true}",
        "{\"scrollDirection\":1}",
        "{\"scrollDirection\":null}",
        "{\"scrollDirection\":{}}",
        "[natural]",
        "not json",
    };
    for (size_t i = 0; i < sizeof(bad_values) / sizeof(bad_values[0]); ++i) {
        assert(tr_settings_write_atomic_0600(settings_path, bad_values[i], strlen(bad_values[i])));
        assert(tr_settings_load_scroll_direction() == TR_SCROLL_DIRECTION_NATURAL);
    }

    cleanup_temp_settings(dir, settings_path);
}

static void test_persistence_and_other_settings_preserved(void) {
    char dir[PATH_MAX];
    char settings_path[PATH_MAX];
    set_temp_settings(settings_path, sizeof(settings_path), dir, sizeof(dir));

    const char *seed = "{\"embeddedCursor\":false,\"shareTab\":\"direct\","
                       "\"directNetwork\":{\"enabled\":true,\"port\":7455,\"token\":\"ABC234\"},"
                       "\"deviceId\":\"abcdefghijklmnop0123\","
                       "\"futureFeature\":{\"nested\":[1,2,3],\"flag\":true}}";
    assert(tr_settings_write_atomic_0600(settings_path, seed, strlen(seed)));
    assert(tr_settings_load_scroll_direction() == TR_SCROLL_DIRECTION_NATURAL);
    assert(!tr_settings_load_embedded_cursor());

    assert(tr_settings_save_scroll_direction(TR_SCROLL_DIRECTION_TRADITIONAL));
    assert(tr_settings_load_scroll_direction() == TR_SCROLL_DIRECTION_TRADITIONAL);

    struct stat st;
    assert(lstat(settings_path, &st) == 0);
    assert(S_ISREG(st.st_mode));
    assert((st.st_mode & 0777) == 0600);

    size_t len = 0;
    char *raw = read_file(settings_path, &len);
    tr_jv_t *root = tr_json_parse(raw, len);
    free(raw);
    assert(root && tr_jv_is_obj(root));

    assert(strcmp(tr_jv_str(tr_jv_get(root, "scrollDirection"), ""), "traditional") == 0);
    const tr_jv_t *cursor = tr_jv_get(root, "embeddedCursor");
    assert(cursor && tr_jv_is_bool(cursor) && !tr_jv_bool(cursor, true));
    assert(strcmp(tr_jv_str(tr_jv_get(root, "shareTab"), ""), "direct") == 0);
    assert(strcmp(tr_jv_str(tr_jv_get(root, "deviceId"), ""), "abcdefghijklmnop0123") == 0);
    const tr_jv_t *dn = tr_jv_get(root, "directNetwork");
    assert(dn && tr_jv_is_obj(dn));
    assert(tr_jv_bool(tr_jv_get(dn, "enabled"), false));
    assert(tr_jv_i64(tr_jv_get(dn, "port"), 0) == 7455);
    /* Saving unrelated preferences also retires a legacy Direct token. */
    assert(tr_jv_get(dn, "token") == NULL);
    const tr_jv_t *future = tr_jv_get(root, "futureFeature");
    assert(future && tr_jv_is_obj(future));
    assert(tr_jv_bool(tr_jv_get(future, "flag"), false));
    const tr_jv_t *nested = tr_jv_get(future, "nested");
    assert(nested && tr_jv_is_arr(nested) && tr_jv_len(nested) == 3);
    tr_json_free(root);

    /* Saving the reverse direction round-trips and still preserves the rest. */
    assert(tr_settings_save_scroll_direction(TR_SCROLL_DIRECTION_NATURAL));
    assert(tr_settings_load_scroll_direction() == TR_SCROLL_DIRECTION_NATURAL);
    raw = read_file(settings_path, &len);
    root = tr_json_parse(raw, len);
    free(raw);
    assert(root && tr_jv_is_obj(root));
    assert(strcmp(tr_jv_str(tr_jv_get(root, "scrollDirection"), ""), "natural") == 0);
    assert(!tr_jv_bool(tr_jv_get(root, "embeddedCursor"), true));
    const tr_jv_t *future2 = tr_jv_get(root, "futureFeature");
    assert(future2 && tr_jv_is_obj(future2));
    tr_json_free(root);

    cleanup_temp_settings(dir, settings_path);
}

int main(void) {
    test_names_and_parsing();
    test_default_natural_when_absent_or_invalid();
    test_persistence_and_other_settings_preserved();
    printf("test_scroll_direction_settings: PASS\n");
    return 0;
}
