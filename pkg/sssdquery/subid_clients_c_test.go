//go:build linux

package sssdquery

// The caller uses the released shadow header and loads only hash-pinned stock
// libraries. All candidate interaction goes through the genuine SSSD plugin.
const stockSubIDClient = `
#define _GNU_SOURCE
#include <shadow/subid.h>
#include <dlfcn.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef enum subid_status (*list_fn)(const char *, enum subid_type, struct subid_range **, int *);
typedef enum subid_status (*has_fn)(const char *, unsigned long, unsigned long, enum subid_type, bool *);
typedef enum subid_status (*owners_fn)(unsigned long, enum subid_type, uid_t **, int *);
static list_fn list;
static has_fn has;
static owners_fn owners;
static int (*uid_ranges)(const char *, struct subid_range **);
static int (*gid_ranges)(const char *, struct subid_range **);
static void (*release)(void *);

static void require(int ok, const char *what)
{
    if (!ok) {
        fprintf(stderr, "stock subid oracle: %s errno=%d\n", what, errno);
        exit(1);
    }
}

static void *symbol(void *h, const char *name)
{
    void *s = dlsym(h, name);
    require(s != NULL, name);
    return s;
}

static void positive(const char *name)
{
    for (int type = ID_TYPE_UID; type <= ID_TYPE_GID; ++type) {
        unsigned long start = type == ID_TYPE_UID ? 2147487744UL : 3221233664UL;
        unsigned long size = type == ID_TYPE_UID ? 65536UL : 32768UL;
        struct subid_range *ranges = NULL;
        int count = -77;
        enum subid_status status = list(name, type, &ranges, &count);
        printf("plugin owner=%s type=%d status=%d count=%d\n", name, type, status, count);
        require(status == SUBID_STATUS_SUCCESS && count == 1 && ranges != NULL,
                "positive plugin count/status");
        require(ranges[0].start == start && ranges[0].count == size,
                "exact independent high-bit plugin range");
        release(ranges);
        ranges = NULL;
        count = (type == ID_TYPE_UID ? uid_ranges : gid_ranges)(name, &ranges);
        require(count == 1 && ranges != NULL && ranges[0].start == start && ranges[0].count == size,
                "selected public API exact high-bit range");
        release(ranges);
        bool result = false;
        status = has(name, start + 7, size - 7, type, &result);
        require(status == SUBID_STATUS_SUCCESS && result, "contained forward has_range");
        status = has(name, start - 1, 2, type, &result);
        require(status == SUBID_STATUS_SUCCESS && !result, "uncontained forward has_range");
    }
}

static void negative(const char *name, int expected)
{
    for (int type = ID_TYPE_UID; type <= ID_TYPE_GID; ++type) {
        struct subid_range *ranges = NULL;
        int count = -77;
        enum subid_status status = list(name, type, &ranges, &count);
        printf("plugin type=%d status=%d expected=%d\n", type, status, expected);
        require((int)status == expected && ranges == NULL, "exact negative plugin status");
        count = (type == ID_TYPE_UID ? uid_ranges : gid_ranges)(name, &ranges);
        printf("public type=%d result=%d\n", type, count);
        require(count == -1 && ranges == NULL, "public error must not become absence/success/files fallback");
        bool result = true;
        status = has(name, 2147487744UL, 1, type, &result);
        require((int)status == expected, "forward has_range preserves lookup error");
    }
}

int main(int argc, char **argv)
{
    require(argc == 5, "plugin library mode expected-status arguments");
    void *plugin = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    require(plugin != NULL, "genuine plugin dlopen");
    void *library = dlopen(argv[2], RTLD_NOW | RTLD_LOCAL);
    require(library != NULL, "genuine public library dlopen");
    list = symbol(plugin, "shadow_subid_list_owner_ranges");
    has = symbol(plugin, "shadow_subid_has_range");
    owners = symbol(plugin, "shadow_subid_find_subid_owners");
#ifdef STOCK_SUBID_OLD_API
    uid_ranges = symbol(library, "get_subuid_ranges");
    gid_ranges = symbol(library, "get_subgid_ranges");
    int (*uid_owners)(uid_t, uid_t **) = symbol(library, "get_subuid_owners");
    int (*gid_owners)(gid_t, uid_t **) = symbol(library, "get_subgid_owners");
#else
    uid_ranges = symbol(library, "subid_get_uid_ranges");
    gid_ranges = symbol(library, "subid_get_gid_ranges");
    int (*uid_owners)(uid_t, uid_t **) = symbol(library, "subid_get_uid_owners");
    int (*gid_owners)(gid_t, uid_t **) = symbol(library, "subid_get_gid_owners");
#endif
    release = dlsym(library, "subid_free");
    if (!release) release = free;
    struct subid_range *ranges = NULL;
    int count = -77;
    require(list("alice", 99, &ranges, &count) == SUBID_STATUS_ERROR, "invalid type");
    bool result = false;
    require(has(NULL, 1, 0, ID_TYPE_UID, &result) == SUBID_STATUS_SUCCESS && result,
            "zero-size forward check is local");
    uid_t *uids = NULL;
    require(owners(2147487744UL, ID_TYPE_UID, &uids, &count) == SUBID_STATUS_ERROR,
            "reverse owner lookup is explicitly unsupported");
    require(uid_owners(2147487744UL, &uids) == -1 && uids == NULL,
            "public UID reverse lookup is unsupported, not an empty success");
    require(gid_owners(3221233664UL, &uids) == -1 && uids == NULL,
            "public GID reverse lookup is unsupported, not an empty success");
    if (!strcmp(argv[3], "positive")) {
        positive("alice");
        positive("alice@example.test");
        positive("EXAMPLE\\alice");
        negative("bob", SUBID_STATUS_UNKNOWN_USER);
        negative("missing", SUBID_STATUS_UNKNOWN_USER);
        negative("", SUBID_STATUS_ERROR_CONN);
        negative("\xff", SUBID_STATUS_ERROR_CONN);
        char overlong[258];
        memset(overlong, 'x', sizeof(overlong) - 1);
        overlong[sizeof(overlong) - 1] = '\0';
        negative(overlong, SUBID_STATUS_UNKNOWN_USER);
    } else {
        negative("alice", atoi(argv[4]));
    }
    printf("stock subid oracle passed mode=%s long=%zu range=%zu\n",
           argv[3], sizeof(unsigned long), sizeof(struct subid_range));
    dlclose(library);
    dlclose(plugin);
    return 0;
}
`
