//go:build linux

package sssdquery

const stockCertificateClient = `
#define _GNU_SOURCE
#define IPA_389DS_PLUGIN_HELPER_CALLS
#include <stddef.h>
#include <sss_nss_idmap.h>
#include <dlfcn.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void require(int ok, const char *what) {
    if (!ok) { fprintf(stderr, "original certificate client: %s\n", what); exit(1); }
}

int main(int argc, char **argv) {
    require(argc >= 7, "library certificate single-status list-status single-name names...");
    void *lib = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!lib) { fprintf(stderr, "%s\n", dlerror()); return 1; }
    int (*name)(const char *, char **, enum sss_id_type *) =
        dlvsym(lib, "sss_nss_getnamebycert", "SSS_NSS_IDMAP_0.2.0");
    int (*list)(const char *, char ***, enum sss_id_type **) =
        dlvsym(lib, "sss_nss_getlistbycert", "SSS_NSS_IDMAP_0.3.0");
    int (*nt)(const char *, unsigned int, char **, enum sss_id_type *) =
        dlvsym(lib, "sss_nss_getnamebycert_timeout", "SSS_NSS_IDMAP_0.4.0");
    int (*lt)(const char *, unsigned int, char ***, enum sss_id_type **) =
        dlvsym(lib, "sss_nss_getlistbycert_timeout", "SSS_NSS_IDMAP_0.4.0");
    _Static_assert(__builtin_types_compatible_p(__typeof__(&sss_nss_getnamebycert), __typeof__(name)), "original single ABI");
    _Static_assert(__builtin_types_compatible_p(__typeof__(&sss_nss_getlistbycert), __typeof__(list)), "original list ABI");
    _Static_assert(__builtin_types_compatible_p(__typeof__(&sss_nss_getnamebycert_timeout), __typeof__(nt)), "original timed single ABI");
    _Static_assert(__builtin_types_compatible_p(__typeof__(&sss_nss_getlistbycert_timeout), __typeof__(lt)), "original timed list ABI");
    require(name && list && nt && lt, "four original versioned APIs");
    char *one = NULL;
    char **many = NULL;
    enum sss_id_type type = SSS_ID_TYPE_NOT_SPECIFIED, *types = NULL;
    require(name(NULL, &one, &type) == EINVAL && list("", &many, &types) == EINVAL &&
            nt("", 1000, &one, &type) == EINVAL && lt(NULL, 1000, &many, &types) == EINVAL,
            "local invalid controls for all four APIs");
    char too_long[10242];
    memset(too_long, 'A', sizeof(too_long)-1);
    too_long[sizeof(too_long)-1] = '\0';
    require(name(too_long, &one, &type) == EINVAL && list(too_long, &many, &types) == EINVAL &&
            nt(too_long, 1000, &one, &type) == EINVAL && lt(too_long, 1000, &many, &types) == EINVAL,
            "inclusive base64 limit rejects 10241 locally");
    int expected_single = atoi(argv[3]), expected_list = atoi(argv[4]);
    int count = atoi(argv[6]);
    require(argc == 7 + count, "exact expected list count");
    for (int timed = 0; timed != 2; ++timed) {
        one = NULL; type = SSS_ID_TYPE_NOT_SPECIFIED;
        int status = timed ? nt(argv[2], 1000, &one, &type) : name(argv[2], &one, &type);
        printf("single timed=%d status=%d expected=%d\n", timed,status,expected_single);
        require(status == expected_single, "single exact original public status");
        if (!status) {
            require(one && !strcmp(one,argv[5]) && type == SSS_ID_TYPE_UID, "single exact selected user/type");
            free(one);
        } else require(one == NULL && type == SSS_ID_TYPE_NOT_SPECIFIED, "failed single leaves initialized outputs unchanged");
        many = NULL; types = NULL;
        status = timed ? lt(argv[2], 1000, &many, &types) : list(argv[2], &many, &types);
        printf("list timed=%d status=%d expected=%d count=%d\n", timed,status,expected_list,count);
        require(status == expected_list, "list exact original public status");
        if (!status) {
            require(many && types, "successful list owns both arrays");
            for (int i=0; i<count; ++i) {
                require(many[i] && !strcmp(many[i],argv[7+i]) && types[i] == SSS_ID_TYPE_UID,
                        "complete exact user-only list record");
                free(many[i]);
            }
            require(many[count] == NULL, "original list NULL terminator");
            free(many); free(types);
        } else require(many == NULL && types == NULL, "failed list leaves outputs unchanged");
    }
    printf("original certificate APIs passed pointer=%zu enum=%zu base64=%zu\n",
           sizeof(void *),sizeof(type),strlen(argv[2]));
    dlclose(lib);
    return 0;
}
`
