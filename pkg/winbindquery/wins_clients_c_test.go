//go:build linux

package winbindquery

const stockWINSClient = `
#define _GNU_SOURCE
#include <stdbool.h>
#include <stdint.h>
#include <wbclient.h>
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void require(int ok, const char *what) {
    if (!ok) { fprintf(stderr, "original WINS client: %s\n", what); exit(1); }
}

int main(int argc, char **argv) {
    require(argc == 9, "library name address name-status ip-status name-text ip-text recover");
    void *lib = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!lib) { fprintf(stderr, "%s\n", dlerror()); return 1; }
    wbcErr (*byname)(const char *, char **) = dlsym(lib, "wbcResolveWinsByName");
    wbcErr (*byip)(const char *, char **) = dlsym(lib, "wbcResolveWinsByIP");
    wbcErr (*ctxname)(struct wbcContext *, const char *, char **) = dlsym(lib, "wbcCtxResolveWinsByName");
    wbcErr (*ctxip)(struct wbcContext *, const char *, char **) = dlsym(lib, "wbcCtxResolveWinsByIP");
    struct wbcContext *(*create)(void) = dlsym(lib, "wbcCtxCreate");
    void (*destroy)(struct wbcContext *) = dlsym(lib, "wbcCtxFree");
    void (*release)(void *) = dlsym(lib, "wbcFreeMemory");
    _Static_assert(__builtin_types_compatible_p(__typeof__(&wbcResolveWinsByName), __typeof__(byname)), "original ByName ABI");
    _Static_assert(__builtin_types_compatible_p(__typeof__(&wbcResolveWinsByIP), __typeof__(byip)), "original ByIP ABI");
    _Static_assert(__builtin_types_compatible_p(__typeof__(&wbcCtxResolveWinsByName), __typeof__(ctxname)), "original context ByName ABI");
    _Static_assert(__builtin_types_compatible_p(__typeof__(&wbcCtxResolveWinsByIP), __typeof__(ctxip)), "original context ByIP ABI");
    _Static_assert(WBC_ERR_DOMAIN_NOT_FOUND == 7, "original daemon-error normalization");
    _Static_assert(WBC_ERR_WINBIND_NOT_AVAILABLE == 6, "original local transport normalization");
    require(byname && byip && ctxname && ctxip && create && destroy && release, "all original exports");
    struct wbcContext *ctx = create();
    require(ctx != NULL, "original context allocation");
    int expected_name = atoi(argv[4]), expected_ip = atoi(argv[5]);
    for (int iteration=0; iteration<3; ++iteration) {
        for (int contextual=0; contextual<2; ++contextual) {
            char marker[] = "untouched";
            char *name = marker, *ip = marker;
            wbcErr n = contextual ? ctxname(ctx, argv[2], &name) : byname(argv[2], &name);
            require((int)n == expected_name, "exact public ByName status");
            if (n == WBC_ERR_SUCCESS) require(name != marker && !strcmp(name, argv[6]), "exact complete ByName response");
            else require(name == marker, "failed ByName leaves output unchanged");
            wbcErr a = contextual ? ctxip(ctx, argv[3], &ip) : byip(argv[3], &ip);
            require((int)a == expected_ip, "exact public ByIP status");
            if (a == WBC_ERR_SUCCESS) require(ip != marker && !strcmp(ip, argv[7]), "exact complete ByIP response");
            else require(ip == marker, "failed ByIP leaves output unchanged");
            if (n == WBC_ERR_SUCCESS) {
                require(!strcmp(name, argv[6]), "ByName allocation survives subsequent ByIP call");
                if (a == WBC_ERR_SUCCESS) require(name != ip, "independent original output allocations");
                name[0] = '!';
                release(name);
            }
            if (a == WBC_ERR_SUCCESS) {
                ip[0] = '!';
                release(ip);
            }
            if (atoi(argv[8])) {
                char *recovered = NULL;
                require(ctxname(ctx, "MiXeD", &recovered) == WBC_ERR_SUCCESS &&
                        recovered && !strcmp(recovered, "192.0.2.7 192.0.2.8\tMiXeD\n"), "context recovers after prior result");
                release(recovered);
                recovered = NULL;
                require(byip("192.0.2.1", &recovered) == WBC_ERR_SUCCESS &&
                        recovered && !strcmp(recovered, "192.0.2.1\tServer Alias Server\n"), "global API recovers after prior result");
                release(recovered);
            }
        }
    }
    destroy(ctx);
    release(NULL);
    printf("ORIGINAL_WINS_API_OK pointer=%zu name-status=%d ip-status=%d\n",
           sizeof(void *), expected_name, expected_ip);
    dlclose(lib);
    return 0;
}
`
