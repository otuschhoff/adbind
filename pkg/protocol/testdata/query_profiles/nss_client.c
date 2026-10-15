#include <dlfcn.h>
#include <errno.h>
#include <grp.h>
#include <nss.h>
#include <pwd.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void string(const char *value)
{
    putchar('"');
    for (const unsigned char *p = (const unsigned char *)value; *p; p++) {
        if (*p == '"' || *p == '\\') {
            putchar('\\');
        }
        if (*p < 32 || *p > 126) {
            fprintf(stderr, "non-synthetic string in fixture\n");
            exit(2);
        }
        putchar(*p);
    }
    putchar('"');
}

static void *symbol(void *library, const char *module, const char *operation)
{
    char name[128];
    int length = snprintf(name, sizeof(name), "_nss_%s_%s", module, operation);
    if (length < 0 || (size_t)length >= sizeof(name)) {
        exit(2);
    }
    void *address = dlsym(library, name);
    if (address == NULL) {
        fprintf(stderr, "%s\n", dlerror());
        exit(2);
    }
    return address;
}

int main(int argc, char **argv)
{
    if (argc != 5 || (strcmp(argv[1], "sss") != 0 && strcmp(argv[1], "winbind") != 0)) {
        fprintf(stderr, "usage: nss_client sss|winbind pwnam|pwuid|grnam|grgid|pwent|grent|initgroups key buffer\n");
        return 2;
    }
    char path[128];
    snprintf(path, sizeof(path), "libnss_%s.so.2", argv[1]);
    void *library = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (library == NULL) {
        fprintf(stderr, "%s\n", dlerror());
        return 2;
    }
    char *end;
    unsigned long requested = strtoul(argv[4], &end, 10);
    if (*end || requested < 1 || requested > 65536) {
        return 2;
    }
    char buffer[65536] = {0};
    struct passwd pw = {0};
    struct group gr = {0};
    int error = 0, first_error = 0;
    enum nss_status status = NSS_STATUS_UNAVAIL, first = NSS_STATUS_UNAVAIL;
    int is_pw = strncmp(argv[2], "pw", 2) == 0;
    int is_gr = strncmp(argv[2], "gr", 2) == 0;
    long start = 0, size = 0;
    gid_t *groups = NULL;
    if (strcmp(argv[2], "initgroups") == 0) {
        typedef enum nss_status (*initgroups_fn)(const char *, gid_t, long *,
                                                long *, gid_t **, long, int *);
        initgroups_fn fn = (initgroups_fn)symbol(library, argv[1], "initgroups_dyn");
        status = fn(argv[3], 20001, &start, &size, &groups, -1, &error);
        first = status;
        first_error = error;
    } else {
        int enumeration = strcmp(argv[2], "pwent") == 0 || strcmp(argv[2], "grent") == 0;
        enum nss_status (*setent)(int) = NULL;
        if (enumeration) {
            setent = (enum nss_status (*)(int))symbol(library, argv[1],
                                                    is_pw ? "setpwent" : "setgrent");
            status = setent(0);
            if (status != NSS_STATUS_SUCCESS) {
                fprintf(stderr, "setent returned %d\n", status);
                return 2;
            }
        }
        for (int attempt = 0; attempt < 2; attempt++) {
            size_t length = attempt == 0 ? requested : sizeof(buffer);
            if (strcmp(argv[2], "pwnam") == 0) {
                typedef enum nss_status (*fn_t)(const char *, struct passwd *, char *, size_t, int *);
                fn_t fn = (fn_t)symbol(library, argv[1], "getpwnam_r");
                status = fn(argv[3], &pw, buffer, length, &error);
            } else if (strcmp(argv[2], "pwuid") == 0) {
                typedef enum nss_status (*fn_t)(uid_t, struct passwd *, char *, size_t, int *);
                fn_t fn = (fn_t)symbol(library, argv[1], "getpwuid_r");
                status = fn((uid_t)strtoul(argv[3], NULL, 10), &pw, buffer, length, &error);
            } else if (strcmp(argv[2], "grnam") == 0) {
                typedef enum nss_status (*fn_t)(const char *, struct group *, char *, size_t, int *);
                fn_t fn = (fn_t)symbol(library, argv[1], "getgrnam_r");
                status = fn(argv[3], &gr, buffer, length, &error);
            } else if (strcmp(argv[2], "grgid") == 0) {
                typedef enum nss_status (*fn_t)(gid_t, struct group *, char *, size_t, int *);
                fn_t fn = (fn_t)symbol(library, argv[1], "getgrgid_r");
                status = fn((gid_t)strtoul(argv[3], NULL, 10), &gr, buffer, length, &error);
            } else if (enumeration && is_pw) {
                typedef enum nss_status (*fn_t)(struct passwd *, char *, size_t, int *);
                fn_t fn = (fn_t)symbol(library, argv[1], "getpwent_r");
                status = fn(&pw, buffer, length, &error);
            } else if (enumeration && is_gr) {
                typedef enum nss_status (*fn_t)(struct group *, char *, size_t, int *);
                fn_t fn = (fn_t)symbol(library, argv[1], "getgrent_r");
                status = fn(&gr, buffer, length, &error);
            } else {
                return 2;
            }
            if (attempt == 0) {
                first = status;
                first_error = error;
            }
            if (status != NSS_STATUS_TRYAGAIN || error != ERANGE) {
                break;
            }
            error = 0;
        }
        if (enumeration) {
            enum nss_status (*endent)(void) =
                (enum nss_status (*)(void))symbol(library, argv[1], is_pw ? "endpwent" : "endgrent");
            if (endent() != NSS_STATUS_SUCCESS) {
                fprintf(stderr, "endent failed\n");
                return 2;
            }
        }
    }
    printf("{\"status\":%d,\"errno\":%d,\"first_status\":%d,\"first_errno\":%d",
           status, error, first, first_error);
    if (status == NSS_STATUS_SUCCESS && is_pw) {
        printf(",\"name\":"); string(pw.pw_name);
        printf(",\"uid\":%u,\"gid\":%u,\"gecos\":", (unsigned)pw.pw_uid, (unsigned)pw.pw_gid);
        string(pw.pw_gecos);
        printf(",\"home\":"); string(pw.pw_dir);
        printf(",\"shell\":"); string(pw.pw_shell);
    } else if (status == NSS_STATUS_SUCCESS && is_gr) {
        printf(",\"name\":"); string(gr.gr_name);
        printf(",\"gid\":%u,\"members\":[", (unsigned)gr.gr_gid);
        for (size_t i = 0; gr.gr_mem != NULL && gr.gr_mem[i] != NULL; i++) {
            if (i) putchar(',');
            string(gr.gr_mem[i]);
        }
        putchar(']');
    } else if (status == NSS_STATUS_SUCCESS && groups != NULL) {
        printf(",\"groups\":[");
        for (long i = 0; i < start; i++) {
            if (i) putchar(',');
            printf("%u", (unsigned)groups[i]);
        }
        putchar(']');
    }
    printf("}\n");
    free(groups);
    dlclose(library);
    return 0;
}
