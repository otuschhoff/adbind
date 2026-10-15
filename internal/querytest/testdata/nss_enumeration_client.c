#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <grp.h>
#include <nss.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void *library;
static const char *module;

static void *symbol(const char *name)
{
    char full[128];
    snprintf(full, sizeof(full), "_nss_%s_%s", module, name);
    void *result = dlsym(library, full);
    if (!result) { fprintf(stderr, "%s\n", dlerror()); exit(2); }
    return result;
}

static void require(int valid, const char *stage)
{
    if (!valid) { fprintf(stderr, "enumeration: %s\n", stage); exit(1); }
}

static enum nss_status reset(const char *name)
{
    if (strcmp(module, "sss") == 0) {
        typedef enum nss_status (*fn)(void);
        return ((fn)symbol(name))();
    }
    typedef enum nss_status (*fn)(int);
    return ((fn)symbol(name))(0);
}

static void check_name(const char *actual, const char *account)
{
    char expected[256];
    if (strcmp(module, "sss") == 0) {
        snprintf(expected, sizeof(expected), "%s@example.test", account);
    } else {
        snprintf(expected, sizeof(expected), "EXAMPLE\\%s", account);
    }
    require(strcmp(actual, expected) == 0, "name/order/duplicate");
}

int main(int argc, char **argv)
{
    require(argc == 2 || argc == 3, "module argument");
    module = argv[1];
    char path[128];
    snprintf(path, sizeof(path), "libnss_%s.so.2", module);
    library = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    require(library != NULL, "dlopen");
    typedef enum nss_status (*end_fn)(void);
    typedef enum nss_status (*pw_fn)(struct passwd *, char *, size_t, int *);
    typedef enum nss_status (*gr_fn)(struct group *, char *, size_t, int *);
    end_fn endpw = (end_fn)symbol("endpwent"), endgr = (end_fn)symbol("endgrent");
    pw_fn getpw = (pw_fn)symbol("getpwent_r");
    gr_fn getgr = (gr_fn)symbol("getgrent_r");
    if (argc == 3) {
        require(strcmp(argv[2], "failure") == 0, "failure mode");
        char buffer[65536];
        struct passwd pw = {0};
        struct group gr = {0};
        int error = 0;
        enum nss_status p = reset("setpwent");
        if (p == NSS_STATUS_SUCCESS) { p = getpw(&pw, buffer, sizeof(buffer), &error); }
        require(p != NSS_STATUS_SUCCESS && p != NSS_STATUS_NOTFOUND, "passwd failure became success/EOF");
        enum nss_status g = reset("setgrent");
        if (g == NSS_STATUS_SUCCESS) { g = getgr(&gr, buffer, sizeof(buffer), &error); }
        require(g != NSS_STATUS_SUCCESS && g != NSS_STATUS_NOTFOUND, "group failure became success/EOF");
        printf("{\"passwd_failure\":%d,\"group_failure\":%d}\n", p, g);
        dlclose(library);
        return 0;
    }
    for (int pass = 0; pass < 2; pass++) {
        require(reset("setpwent") == NSS_STATUS_SUCCESS, "setpwent");
        require(reset("setgrent") == NSS_STATUS_SUCCESS, "setgrent");
        for (unsigned i = 0; i < 262; i++) {
            char buffer[65536], account[64];
            struct passwd pw = {0};
            struct group gr = {0};
            int error = 0;
            require(getpw(&pw, buffer, 1, &error) == NSS_STATUS_TRYAGAIN && error == ERANGE, "passwd tiny retry");
            error = 0;
            require(getpw(&pw, buffer, sizeof(buffer), &error) == NSS_STATUS_SUCCESS, "passwd get");
            if (i < 2) { snprintf(account, sizeof(account), "%s", i == 0 ? "alice" : "bob"); }
            else { snprintf(account, sizeof(account), "user%03u", i-2); }
            check_name(pw.pw_name, account);
            require(pw.pw_uid == (i < 2 ? 20001+i : 30000+i-2) && pw.pw_gid == 21001, "passwd IDs");
            error = 0;
            require(getgr(&gr, buffer, 1, &error) == NSS_STATUS_TRYAGAIN && error == ERANGE, "group tiny retry");
            error = 0;
            require(getgr(&gr, buffer, sizeof(buffer), &error) == NSS_STATUS_SUCCESS, "group get");
            if (i < 2) { snprintf(account, sizeof(account), "%s", i == 0 ? "primary" : "extra"); }
            else { snprintf(account, sizeof(account), "group%03u", i-2); }
            check_name(gr.gr_name, account);
            require(gr.gr_gid == (i < 2 ? 21001+i : 31000+i-2), "group ID");
            unsigned members = 0;
            for (; gr.gr_mem[members] != NULL; members++) {
                require(members < 2, "extra group member");
                check_name(gr.gr_mem[members], members == 0 ? "alice" : "bob");
            }
            require(members == (i == 0 ? 1 : i == 1 ? 2 : 0), "group members/offset");
        }
        char buffer[65536];
        struct passwd pw = {0};
        struct group gr = {0};
        int error = 0;
        require(getpw(&pw, buffer, sizeof(buffer), &error) == NSS_STATUS_NOTFOUND, "passwd EOF");
        require(getgr(&gr, buffer, sizeof(buffer), &error) == NSS_STATUS_NOTFOUND, "group EOF");
        require(endpw() == NSS_STATUS_SUCCESS, "endpwent");
        require(endgr() == NSS_STATUS_SUCCESS, "endgrent");
    }
    dlclose(library);
    puts("{\"records_per_family\":262,\"passes\":2,\"tiny_retries\":1048}");
    return 0;
}
