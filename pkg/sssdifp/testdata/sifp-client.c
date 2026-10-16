/* Independent consumer: declarations come from the pinned original public header. */
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include "sss_sifp.h"

#define LOAD(name) __typeof__(&name) p_##name = (__typeof__(&name))dlsym(module, #name); \
    if (p_##name == NULL) { fprintf(stderr, "missing symbol %s\n", #name); return 90; }

int main(int argc, char **argv)
{
    if (argc < 3) return 90;
    void *module = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (module == NULL) { fprintf(stderr, "%s\n", dlerror()); return 90; }
    LOAD(sss_sifp_init)
    LOAD(sss_sifp_free)
    LOAD(sss_sifp_fetch_user_by_name)
    LOAD(sss_sifp_fetch_user_by_uid)
    LOAD(sss_sifp_fetch_domain_by_name)
    LOAD(sss_sifp_list_domains)
    LOAD(sss_sifp_fetch_attr)
    LOAD(sss_sifp_fetch_all_attrs)
    LOAD(sss_sifp_find_attr_as_string)
    LOAD(sss_sifp_find_attr_as_uint32)
    LOAD(sss_sifp_find_attr_as_string_array)
    LOAD(sss_sifp_free_attrs)
    LOAD(sss_sifp_free_object)
    LOAD(sss_sifp_free_string_array)
    LOAD(sss_sifp_get_last_io_error_name)
    sss_sifp_ctx *ctx = NULL;
    sss_sifp_object *object = NULL;
    sss_sifp_attr **attrs = NULL;
    char **domains = NULL;
    sss_sifp_error ret = p_sss_sifp_init(&ctx);
    if (ret != SSS_SIFP_OK) { fprintf(stderr, "init=%d\n", ret); return 91; }
    if (strcmp(argv[2], "user-name") == 0 && argc == 4) {
        ret = p_sss_sifp_fetch_user_by_name(ctx, argv[3], &object);
    } else if (strcmp(argv[2], "user-id") == 0 && argc == 4) {
        ret = p_sss_sifp_fetch_user_by_uid(ctx, (uid_t)strtoul(argv[3], NULL, 10), &object);
    } else if (strcmp(argv[2], "domain") == 0 && argc == 4) {
        ret = p_sss_sifp_fetch_domain_by_name(ctx, argv[3], &object);
    } else if (strcmp(argv[2], "domains") == 0 && argc == 3) {
        ret = p_sss_sifp_list_domains(ctx, &domains);
    } else if (strcmp(argv[2], "get") == 0 && argc == 6) {
        ret = p_sss_sifp_fetch_attr(ctx, argv[3], argv[4], argv[5], &attrs);
    } else if (strcmp(argv[2], "all") == 0 && argc == 5) {
        ret = p_sss_sifp_fetch_all_attrs(ctx, argv[3], argv[4], &attrs);
    } else {
        return 90;
    }
    if (ret != SSS_SIFP_OK) {
        const char *error = p_sss_sifp_get_last_io_error_name(ctx);
        printf("error=%d dbus=%s\n", ret, error == NULL ? "" : error);
        p_sss_sifp_free(&ctx);
        dlclose(module);
        return 1;
    }
    if (object != NULL) {
        printf("object=%s interface=%s\n", object->object_path, object->interface);
        attrs = object->attrs;
    }
    if (domains != NULL) {
        for (size_t i = 0; domains[i] != NULL; i++) printf("domain=%s\n", domains[i]);
    }
    if (attrs != NULL) {
        const char *strings[] = {"name", "gecos", "homeDirectory", "loginShell",
                                 "uniqueID", "domain", "domainname", "provider", NULL};
        const char *numbers[] = {"uidNumber", "gidNumber", NULL};
        const char *arrays[] = {"users", "groups", NULL};
        for (size_t i = 0; strings[i] != NULL; i++) {
            const char *value = NULL;
            sss_sifp_error got = p_sss_sifp_find_attr_as_string(attrs, strings[i], &value);
            if (got == SSS_SIFP_OK) printf("%s:s=%s\n", strings[i], value == NULL ? "" : value);
            else if (got != SSS_SIFP_ATTR_MISSING && got != SSS_SIFP_ATTR_NULL) return 92;
        }
        for (size_t i = 0; numbers[i] != NULL; i++) {
            uint32_t value = 0;
            sss_sifp_error got = p_sss_sifp_find_attr_as_uint32(attrs, numbers[i], &value);
            if (got == SSS_SIFP_OK) printf("%s:u=%u\n", numbers[i], value);
            else if (got != SSS_SIFP_ATTR_MISSING && got != SSS_SIFP_ATTR_NULL) return 92;
        }
        for (size_t i = 0; arrays[i] != NULL; i++) {
            unsigned int count = 0;
            const char * const *values = NULL;
            sss_sifp_error got = p_sss_sifp_find_attr_as_string_array(attrs, arrays[i], &count, &values);
            if (got == SSS_SIFP_OK) {
                printf("%s:ao=%u", arrays[i], count);
                for (unsigned int j = 0; j < count; j++) printf(" %s", values[j]);
                putchar('\n');
            } else if (got == SSS_SIFP_ATTR_NULL) {
                printf("%s:ao=0\n", arrays[i]);
            } else if (got != SSS_SIFP_ATTR_MISSING) return 92;
        }
    }
    if (object != NULL) p_sss_sifp_free_object(ctx, &object);
    else p_sss_sifp_free_attrs(ctx, &attrs);
    p_sss_sifp_free_string_array(ctx, &domains);
    p_sss_sifp_free(&ctx);
    dlclose(module);
    return 0;
}
