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
    char tmpl[] = "/tmp/tr-embedded-cursor-XXXXXX";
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

static void test_default_true_when_absent_or_malformed(void) {
    char dir[PATH_MAX];
    char settings_path[PATH_MAX];
    set_temp_settings(settings_path, sizeof(settings_path), dir, sizeof(dir));

    /* No settings.json yet: default is enabled. */
    assert(tr_settings_load_embedded_cursor());

    /* Wrong JSON types and non-boolean values behave like an absent key. */
    const char *bad_values[] = {
        "{\"embeddedCursor\":\"false\"}",
        "{\"embeddedCursor\":0}",
        "{\"embeddedCursor\":null}",
        "{\"embeddedCursor\":{}}",
        "[true]",
        "not json",
    };
    for (size_t i = 0; i < sizeof(bad_values) / sizeof(bad_values[0]); ++i) {
        assert(tr_settings_write_atomic_0600(settings_path, bad_values[i], strlen(bad_values[i])));
        assert(tr_settings_load_embedded_cursor());
    }

    cleanup_temp_settings(dir, settings_path);
}

static void test_default_true_with_other_keys(void) {
    char dir[PATH_MAX];
    char settings_path[PATH_MAX];
    set_temp_settings(settings_path, sizeof(settings_path), dir, sizeof(dir));

    const char *seed = "{\"shareTab\":\"direct\",\"directNetwork\":{\"enabled\":true,"
                       "\"port\":7455},\"deviceId\":\"abcdefghijklmnop0123\"}";
    assert(tr_settings_write_atomic_0600(settings_path, seed, strlen(seed)));
    assert(tr_settings_load_embedded_cursor());

    cleanup_temp_settings(dir, settings_path);
}

static void test_explicit_false_true_and_unknown_key_preservation(void) {
    char dir[PATH_MAX];
    char settings_path[PATH_MAX];
    set_temp_settings(settings_path, sizeof(settings_path), dir, sizeof(dir));

    const char *seed = "{\"futureFeature\":{\"nested\":[1,2,3],\"flag\":true},"
                       "\"embedCursor\":\"unknown-old-name\","
                       "\"embeddedCursor\":false,"
                       "\"shareTab\":\"direct\","
                       "\"directNetwork\":{\"enabled\":true,\"port\":7455,\"token\":\"ABC234\"}}";
    assert(tr_settings_write_atomic_0600(settings_path, seed, strlen(seed)));
    assert(!tr_settings_load_embedded_cursor());

    /* Saving true preserves every unrelated key and replaces the cursor key. */
    assert(tr_settings_save_embedded_cursor(true));
    assert(tr_settings_load_embedded_cursor());

    struct stat st;
    assert(lstat(settings_path, &st) == 0);
    assert(S_ISREG(st.st_mode));
    assert((st.st_mode & 0777) == 0600);

    size_t len = 0;
    char *raw = read_file(settings_path, &len);
    tr_jv_t *root = tr_json_parse(raw, len);
    free(raw);
    assert(root && tr_jv_is_obj(root));

    const tr_jv_t *cursor = tr_jv_get(root, "embeddedCursor");
    assert(cursor && tr_jv_is_bool(cursor) && tr_jv_bool(cursor, false) == true);
    assert(strcmp(tr_jv_str(tr_jv_get(root, "embedCursor"), ""), "unknown-old-name") == 0);
    assert(strcmp(tr_jv_str(tr_jv_get(root, "shareTab"), ""), "direct") == 0);
    const tr_jv_t *future = tr_jv_get(root, "futureFeature");
    assert(future && tr_jv_is_obj(future));
    assert(tr_jv_bool(tr_jv_get(future, "flag"), false));
    const tr_jv_t *nested = tr_jv_get(future, "nested");
    assert(nested && tr_jv_is_arr(nested) && tr_jv_len(nested) == 3);
    const tr_jv_t *dn = tr_jv_get(root, "directNetwork");
    assert(dn && tr_jv_is_obj(dn));
    assert(tr_jv_bool(tr_jv_get(dn, "enabled"), false));
    assert(tr_jv_i64(tr_jv_get(dn, "port"), 0) == 7455);
    /* Saving unrelated preferences also retires a legacy Direct token. */
    assert(tr_jv_get(dn, "token") == NULL);
    tr_json_free(root);

    /* Saving false persists and round-trips. */
    assert(tr_settings_save_embedded_cursor(false));
    assert(!tr_settings_load_embedded_cursor());
    raw = read_file(settings_path, &len);
    root = tr_json_parse(raw, len);
    free(raw);
    assert(root && tr_jv_is_obj(root));
    const tr_jv_t *off = tr_jv_get(root, "embeddedCursor");
    assert(off && tr_jv_is_bool(off) && !tr_jv_bool(off, true));
    tr_json_free(root);

    cleanup_temp_settings(dir, settings_path);
}

int main(void) {
    test_default_true_when_absent_or_malformed();
    test_default_true_with_other_keys();
    test_explicit_false_true_and_unknown_key_preservation();
    printf("test_embedded_cursor_settings: PASS\n");
    return 0;
}
