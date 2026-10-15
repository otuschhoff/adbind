#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <nss.h>

/* glibc's private NSS netgroup ABI, independently pinned in the source receipt.
 * Never substitute the public getnetgrent API: it hides NSS status and retries. */
struct caller_netgroup {
    int type;
    union {
        struct { const char *host, *user, *domain; } triple;
        const char *group;
    } value;
    char *data;
    size_t data_size;
    union { char *cursor; unsigned long position; } index;
    int first;
    void *known_groups, *needed_groups, *service;
};

_Static_assert(sizeof(struct caller_netgroup) == (sizeof(void *) == 8 ? 88 : 44), "netgroup ABI size");
_Static_assert(offsetof(struct caller_netgroup, data) == (sizeof(void *) == 8 ? 32 : 16), "netgroup data offset");
_Static_assert(offsetof(struct caller_netgroup, index) == (sizeof(void *) == 8 ? 48 : 24), "netgroup index offset");

typedef enum nss_status (*set_fn)(const char *, struct caller_netgroup *);
typedef enum nss_status (*get_fn)(struct caller_netgroup *, char *, size_t, int *);
typedef enum nss_status (*end_fn)(struct caller_netgroup *);
static set_fn begin;
static get_fn next;
static end_fn finish;

static void require(int ok, const char *stage)
{
    if (!ok) { fprintf(stderr, "netgroup: %s errno=%d\n", stage, errno); exit(1); }
}

static void *symbol(void *library, const char *name)
{
    void *value = dlsym(library, name);
    require(value != NULL, name);
    return value;
}

static int text_matches(const char *actual, const char *expected)
{
    return expected[0] == '\0' ? actual == NULL :
           actual != NULL && strcmp(actual, expected) == 0;
}

static const char *triples[][3] = {
    {"host1", "alice", "example.test"},
    {"", "", ""},
    {"-", "*", "-"},
    {"host2", "", "*"},
    {"nested-host", "bob", "nested.test"}
};

static unsigned triple(struct caller_netgroup *value, unsigned count, unsigned *seen)
{
    char buffer[4096];
    unsigned long position = value->index.position;
    for (unsigned retry = 0; retry < 2; retry++) {
        int error = 0;
        require(next(value, buffer, 1, &error) == NSS_STATUS_TRYAGAIN && error == ERANGE,
                "tiny-buffer ERANGE");
        require(value->index.position == position, "ERANGE consumed entry");
    }
    int error = 0;
    require(next(value, buffer, sizeof(buffer), &error) == NSS_STATUS_SUCCESS, "next triple");
    require(value->type == 0, "flattened triple discriminant");
    for (unsigned i = 0; i < count; i++) {
        if (text_matches(value->value.triple.host, triples[i][0]) &&
            text_matches(value->value.triple.user, triples[i][1]) &&
            text_matches(value->value.triple.domain, triples[i][2])) {
            require((*seen & (1U << i)) == 0, "duplicate triple");
            *seen |= 1U << i;
            return i;
        }
    }
    fprintf(stderr, "unexpected triple: host=%s user=%s domain=%s\n",
            value->value.triple.host == NULL ? "<NULL>" : value->value.triple.host,
            value->value.triple.user == NULL ? "<NULL>" : value->value.triple.user,
            value->value.triple.domain == NULL ? "<NULL>" : value->value.triple.domain);
    require(0, "triple set/text/NULL/literal mismatch");
    return 0;
}

static void exhausted(struct caller_netgroup *value)
{
    char buffer[4096];
    int error = 0;
    require(next(value, buffer, sizeof(buffer), &error) == NSS_STATUS_RETURN, "snapshot EOF");
    require(next(value, buffer, sizeof(buffer), &error) == NSS_STATUS_RETURN, "stable EOF");
}

static void end(struct caller_netgroup *value)
{
    require(finish(value) == NSS_STATUS_SUCCESS, "endnetgrent");
    require(value->data == NULL && value->data_size == 0 && value->index.position == 0,
            "end frees local snapshot");
    exhausted(value);
}

int main(int argc, char **argv)
{
    require(argc == 2, "mode argument");
    void *library = dlopen("libnss_sss.so.2", RTLD_NOW | RTLD_LOCAL);
    require(library != NULL, "load stock NSS module");
    begin = (set_fn)symbol(library, "_nss_sss_setnetgrent");
    next = (get_fn)symbol(library, "_nss_sss_getnetgrent_r");
    finish = (end_fn)symbol(library, "_nss_sss_endnetgrent");
    struct caller_netgroup a = {0}, b = {0};
    if (strcmp(argv[1], "failure") == 0) {
        errno = 0;
        enum nss_status status = begin("normal", &a);
        int error = errno;
        require(status == NSS_STATUS_UNAVAIL || status == NSS_STATUS_TRYAGAIN,
                "failure became NOTFOUND/success/normal EOF");
        end(&a);
        printf("{\"failure_status\":%d,\"errno\":%d,\"pointer_bytes\":%zu}\n",
               status, error, sizeof(void *));
    } else {
        require(strcmp(argv[1], "full") == 0, "known mode");
        unsigned first_triple = 0;
        for (unsigned pass = 0; pass < 2; pass++) {
            unsigned discarded = 0, normal_seen = 0, nested_seen = 0;
            require(begin("normal", &a) == NSS_STATUS_SUCCESS, "initial set");
            first_triple = triple(&a, 4, &discarded);
            require(begin("normal", &a) == NSS_STATUS_SUCCESS, "reset discards prior snapshot");
            require(begin("nested@EXAMPLE", &b) == NSS_STATUS_SUCCESS, "qualified nested set");
            for (unsigned i = 0; i < 5; i++) {
                if (i < 4) triple(&a, 4, &normal_seen);
                triple(&b, 5, &nested_seen);
            }
            require(normal_seen == 0x0f && nested_seen == 0x1f, "missing triple");
            exhausted(&a);
            exhausted(&b);
            end(&a);
            end(&b);
            require(begin("empty", &a) == NSS_STATUS_SUCCESS, "existing empty group");
            exhausted(&a);
            end(&a);
            require(begin("absent", &a) == NSS_STATUS_NOTFOUND, "missing group");
            end(&a);
        }
        printf("{\"triples\":4,\"nested_triples\":5,\"passes\":2,\"first_expected_index\":%u,\"pointer_bytes\":%zu}\n",
               first_triple, sizeof(void *));
    }
    dlclose(library);
    return 0;
}
