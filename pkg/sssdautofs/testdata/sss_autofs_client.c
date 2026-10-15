#define _POSIX_C_SOURCE 200809L
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

static int (*begin_map)(const char *, void **);
static int (*next_entry)(char **, char **, void *);
static int (*lookup)(const char *, char **, void *);
static int (*end_map)(void **);
static unsigned int (*protocol_version)(unsigned int);

static void require(int condition, const char *operation, int got)
{
    if (!condition) {
        fprintf(stderr, "%s: unexpected result %d (%s)\n",
                operation, got, strerror(got));
        exit(1);
    }
}

static void *open_map(const char *name)
{
    void *context = NULL;
    int result = begin_map(name, &context);
    require(result == 0 && context != NULL, name, result);
    return context;
}

static void close_map(void **context)
{
    int result = end_map(context);
    require(result == 0, "end map", result);
    /* Stock end frees the context but does not clear the caller's pointer. */
    *context = NULL;
}

static void expect_lookup(void *context, const char *key, const char *expected)
{
    char *value = NULL;
    int result = lookup(key, &value, context);
    require(expected ? result == 0 && value && strcmp(value, expected) == 0
                     : result == ENOENT && value == NULL,
            key, result);
    free(value);
}

static void bulk_entry(void *context, unsigned char *seen)
{
    char *key = NULL, *value = NULL;
    char expected[96], expected_key[32];
    unsigned int index = 1030;
    int result = next_entry(&key, &value, context);
    require(result == 0 && key && value, "bulk next", result);
    require(sscanf(key, "k%u", &index) == 1 && index < 1030,
            "bulk key", EIO);
    snprintf(expected_key, sizeof(expected_key), "k%04u", index);
    snprintf(expected, sizeof(expected), "-fstype=nfs server:/export/%04u", index);
    require(strcmp(key, expected_key) == 0 && strcmp(value, expected) == 0 &&
            !seen[index], "bulk value/duplicate", EIO);
    seen[index] = 1;
    free(key);
    free(value);
}

static void disconnect_autofs(void)
{
    DIR *directory = opendir("/proc/self/fd");
    require(directory != NULL, "open descriptors", errno);
    struct dirent *entry;
    unsigned int closed = 0;
    while ((entry = readdir(directory)) != NULL) {
        char *end = NULL;
        long descriptor = strtol(entry->d_name, &end, 10);
        if (!*entry->d_name || *end || descriptor < 0) continue;
        struct sockaddr_un peer = {0};
        socklen_t length = sizeof(peer);
        if (getpeername((int)descriptor, (struct sockaddr *)&peer, &length) == 0 &&
            peer.sun_family == AF_UNIX &&
            strcmp(peer.sun_path, "/var/lib/sss/pipes/autofs") == 0) {
            require(close((int)descriptor) == 0, "disconnect autofs", errno);
            closed++;
        }
    }
    closedir(directory);
    require(closed == 1, "exactly one stock autofs transport", EIO);
}

static void lost_continuation(int reconnect)
{
    void *context = open_map("auto.bulk");
    unsigned char seen[1030] = {0};
    for (unsigned int i = 0; i < 512; i++) bulk_entry(context, seen);
    if (reconnect) {
        disconnect_autofs();
    } else {
        void *other = open_map("auto.Case");
        /* END has no map identifier and invalidates the bulk lease too. */
        close_map(&other);
    }
    char *key = NULL, *value = NULL;
    int result = next_entry(&key, &value, context);
    require(result == EAGAIN && !key && !value,
            reconnect ? "reconnect lost indexed lease" : "END lost indexed lease",
            result);
    close_map(&context);
    context = open_map("auto.bulk");
    memset(seen, 0, sizeof(seen));
    bulk_entry(context, seen);
    require(seen[0], "SET recovery restarts at first entry", EIO);
    close_map(&context);
}

static void full(void)
{
    void *context = NULL;
    int result = begin_map("missing", &context);
    require(result == ENOENT && context == NULL, "missing map", result);
    result = begin_map("AUTO.Case", &context);
    require(result == ENOENT && context == NULL, "case-sensitive map", result);
    context = open_map("auto.Case");
    expect_lookup(context, "MiXeD", "-fstype=nfs server:/mixed");
    expect_lookup(context, "mixed", NULL);
    expect_lookup(context, "absent", NULL);
    expect_lookup(context, "*", "-fstype=nfs server:/wild/&");
    expect_lookup(context, "not-a-wildcard-match", NULL);
    expect_lookup(context, "+auto.extra", "-fstype=nfs server:/include");
    close_map(&context);

    context = open_map("EXAMPLE\\auto.Case");
    expect_lookup(context, "MiXeD", "-fstype=nfs server:/mixed");
    close_map(&context);
    context = open_map("auto.Case@example.test");
    expect_lookup(context, "MiXeD", "-fstype=nfs server:/mixed");
    close_map(&context);
    context = open_map("auto.master");
    expect_lookup(context, "/home", "auto.bulk");
    close_map(&context);
    context = open_map("auto.empty");
    char *key = NULL, *value = NULL;
    result = next_entry(&key, &value, context);
    require(result == ENOENT && !key && !value, "empty map", result);
    expect_lookup(context, "absent", NULL);
    close_map(&context);

    context = open_map("auto.bulk");
    unsigned char seen[1030] = {0};
    for (unsigned int i = 0; i < 1030; i++) bulk_entry(context, seen);
    key = value = NULL;
    result = next_entry(&key, &value, context);
    require(result == ENOENT && !key && !value, "enumeration end", result);
    expect_lookup(context, "k1029", "-fstype=nfs server:/export/1029");
    close_map(&context);

    context = open_map("auto.bulk");
    memset(seen, 0, sizeof(seen));
    bulk_entry(context, seen);
    void *other = open_map("auto.Case");
    char *other_key = NULL, *other_value = NULL;
    result = next_entry(&other_key, &other_value, other);
    require(result == 0 && other_key && other_value, "interleaved other", result);
    free(other_key);
    free(other_value);
    bulk_entry(context, seen);
    expect_lookup(other, "MiXeD", "-fstype=nfs server:/mixed");
    close_map(&other);
    close_map(&context);
}

int main(int argc, char **argv)
{
    require(argc >= 3, "arguments", EINVAL);
    void *library = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!library) {
        fprintf(stderr, "dlopen: %s\n", dlerror());
        return 1;
    }
    *(void **)(&begin_map) = dlsym(library, "_sss_setautomntent");
    *(void **)(&next_entry) = dlsym(library, "_sss_getautomntent_r");
    *(void **)(&lookup) = dlsym(library, "_sss_getautomntbyname_r");
    *(void **)(&end_map) = dlsym(library, "_sss_endautomntent");
    *(void **)(&protocol_version) = dlsym(library, "_sss_auto_protocol_version");
    require(begin_map && next_entry && lookup && end_map && protocol_version,
            "exported private autofs ABI", ENOSYS);
    unsigned int version = strcmp(argv[2], "legacy-failure") == 0 ? 0 : 1;
    require(protocol_version(version) == version, "client protocol mode", EIO);
    if (strcmp(argv[2], "full") == 0) {
        full();
    } else if (strcmp(argv[2], "lost-reconnect") == 0) {
        lost_continuation(1);
    } else if (strcmp(argv[2], "lost-end") == 0) {
        lost_continuation(0);
    } else if (strcmp(argv[2], "hold") == 0 ||
               strcmp(argv[2], "hold-outage") == 0) {
        void *context = open_map("auto.bulk");
        unsigned char seen[1030] = {0};
        for (unsigned int i = 0; i < 512; i++) bulk_entry(context, seen);
        puts("ready");
        fflush(stdout);
        require(getchar() == '\n', "resume", EIO);
        char *key = NULL, *value = NULL;
        int result;
        if (strcmp(argv[2], "hold-outage") == 0) {
            result = lookup("k0000", &value, context);
            require(result == atoi(argv[3]) && result != ENOENT && !value,
                    "outage exact lookup", result);
        } else {
            result = next_entry(&key, &value, context);
            require(result == atoi(argv[3]) && result != ENOENT && !key && !value,
                    "stale enumeration", result);
        }
        free(key);
        free(value);
        /* A failed lease need not accept END, and stock frees before sending. */
        (void)end_map(&context);
    } else {
        require(argc == 4, "failure errno argument", EINVAL);
        void *context = NULL;
        int result = begin_map("auto.bulk", &context);
        int wanted = atoi(argv[3]);
        require(result == wanted && !context, "failure must preserve errno", result);
        printf("errno=%d protocol=%u\n", result, version);
    }
    puts("ok");
    dlclose(library);
    return 0;
}
