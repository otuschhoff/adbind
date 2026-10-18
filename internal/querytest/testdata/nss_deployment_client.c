#define _GNU_SOURCE
#include <errno.h>
#include <grp.h>
#include <inttypes.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void quoted(const char *text) {
    putchar('"');
    for (const unsigned char *p = (const unsigned char *)text; *p; p++) {
        if (*p == '"' || *p == '\\') printf("\\%c", *p);
        else if (*p < 32) printf("\\u%04x", *p);
        else putchar(*p);
    }
    putchar('"');
}

static int lookup(const char *kind, const char *name) {
    char buffer[65536];
    if (!strcmp(kind, "passwd")) {
        struct passwd record, *result = NULL;
        int error = getpwnam_r(name, &record, buffer, sizeof(buffer), &result);
        printf("{\"error\":%d,\"found\":%s", error, result ? "true" : "false");
        if (result) {
            printf(",\"name\":"); quoted(result->pw_name);
            printf(",\"uid\":%" PRIu32 ",\"gid\":%" PRIu32 ",\"gecos\":",
                   (uint32_t)result->pw_uid, (uint32_t)result->pw_gid);
            quoted(result->pw_gecos);
        }
    } else if (!strcmp(kind, "group")) {
        struct group record, *result = NULL;
        int error = getgrnam_r(name, &record, buffer, sizeof(buffer), &result);
        printf("{\"error\":%d,\"found\":%s", error, result ? "true" : "false");
        if (result) {
            printf(",\"name\":"); quoted(result->gr_name);
            printf(",\"gid\":%" PRIu32 ",\"members\":[", (uint32_t)result->gr_gid);
            unsigned count = 0;
            for (char **member = result->gr_mem; *member; member++) {
                if (count >= 16) return 2;
                if (count++) putchar(',');
                quoted(*member);
            }
            putchar(']');
        }
    } else return 2;
    puts("}");
    return fflush(stdout) ? 2 : 0;
}

int main(int argc, char **argv) {
    if (argc != 3 && argc != 4) return 2;
    if (argc == 3) return lookup(argv[1], argv[2]);
    if (strcmp(argv[3], "stream")) return 2;
    char command[32];
    while (fgets(command, sizeof(command), stdin)) {
        if (!strcmp(command, "bypass\n")) {
            if (setenv("SSS_NSS_USE_MEMCACHE", "NO", 1)) return 2;
        } else if (strcmp(command, "lookup\n")) return 2;
        if (lookup(argv[1], argv[2])) return 2;
    }
    return ferror(stdin) ? 2 : 0;
}
