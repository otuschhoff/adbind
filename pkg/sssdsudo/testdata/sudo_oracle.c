#include <dlfcn.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include "sss_sudo.h"

_Static_assert(sizeof(uid_t) == 4, "frozen Linux sudo uid_t must be uint32");

static void text(const char *s)
{
    putchar('"');
    if (s != NULL) {
        for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
            if (*p == '"' || *p == '\\') printf("\\%c", *p);
            else if (*p < 32) printf("\\u%04x", *p);
            else putchar(*p);
        }
    }
    putchar('"');
}

int main(int argc, char **argv)
{
    if (argc != 6) return 90;
    void *library = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (library == NULL) {
        fprintf(stderr, "%s\n", dlerror());
        return 91;
    }
    int (*rules)(uid_t, const char *, const char *, uint32_t *,
                 struct sss_sudo_result **) = dlsym(library, "sss_sudo_send_recv");
    int (*defaults)(uid_t, const char *, uint32_t *, char **,
                    struct sss_sudo_result **) = dlsym(library, "sss_sudo_send_recv_defaults");
    void (*free_result)(struct sss_sudo_result *) = dlsym(library, "sss_sudo_free_result");
    int (*get_values)(struct sss_sudo_rule *, const char *, char ***) =
        dlsym(library, "sss_sudo_get_values");
    void (*free_values)(char **) = dlsym(library, "sss_sudo_free_values");
    if (!rules || !defaults || !free_result || !get_values || !free_values) return 92;
    struct sss_sudo_result *result = NULL;
    uint32_t error = UINT32_MAX;
    char *domain = NULL;
    uid_t uid = (uid_t)strtoul(argv[3], NULL, 10);
    const char *name = strcmp(argv[4], "<NULL>") == 0 ? NULL : argv[4];
    int ret = strcmp(argv[2], "defaults") == 0
        ? defaults(uid, name, &error, &domain, &result)
        : rules(uid, name, argv[5], &error, &result);
    printf("{\"ret\":%d,\"error\":%u,\"domain_null\":%s,\"result_null\":%s,"
           "\"uid_size\":%zu,\"pointer_size\":%zu,\"rules\":[",
           ret, error, domain == NULL ? "true" : "false",
           result == NULL ? "true" : "false", sizeof(uid_t), sizeof(void *));
    if (result != NULL) {
        for (unsigned int r = 0; r < result->num_rules; r++) {
            if (r) putchar(',');
            printf("{\"attributes\":[");
            struct sss_sudo_rule *rule = &result->rules[r];
            for (unsigned int a = 0; a < rule->num_attrs; a++) {
                if (a) putchar(',');
                printf("{\"name\":");
                text(rule->attrs[a].name);
                printf(",\"values\":[");
                for (unsigned int v = 0; v < rule->attrs[a].num_values; v++) {
                    if (v) putchar(',');
                    text(rule->attrs[a].values[v]);
                }
                printf("]}");
            }
            char **values = NULL;
            int missing = get_values(rule, "adbindMissingAttribute", &values);
            free_values(values);
            values = NULL;
            int cn = get_values(rule, "CN", &values);
            printf("],\"missing_getter\":%d,\"cn_getter\":%d,\"cn\":[", missing, cn);
            if (values != NULL) {
                for (unsigned int v = 0; values[v] != NULL; v++) {
                    if (v) putchar(',');
                    text(values[v]);
                }
            }
            free_values(values);
            printf("]}");
        }
    }
    printf("]}\n");
    free(domain);
    free_result(result);
    dlclose(library);
    return 0;
}
