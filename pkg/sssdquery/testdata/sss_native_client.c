#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <sss_nss_idmap.h>

#define SID "S-1-5-21-749-139-949"
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "line %d: %s\n", __LINE__, #x); return 1; } } while (0)

static int check_text(int rc, char *value, enum sss_id_type type,
                      const char *expected, enum sss_id_type expected_type)
{
    int ok = rc == 0 && value != NULL && strcmp(value, expected) == 0
             && type == expected_type;
    free(value);
    return ok;
}

static int check_original(int rc, struct sss_nss_kv *values,
                          enum sss_id_type type, const char *dn,
                          const char *sid, enum sss_id_type expected_type)
{
    int count = 0, have_dn = 0, have_sid = 0, ok = rc == 0 && values != NULL;
    if (ok) {
        while (values[count].key != NULL && count < 3) {
            if (strcmp(values[count].key, "originalDN") == 0 &&
                strcmp(values[count].value, dn) == 0) have_dn++;
            if (strcmp(values[count].key, "objectSIDString") == 0 &&
                strcmp(values[count].value, sid) == 0) have_sid++;
            count++;
        }
    }
    sss_nss_free_kv(values);
    return ok && count == 2 && have_dn == 1 && have_sid == 1 && type == expected_type;
}

static int full(void)
{
    char *value = NULL;
    enum sss_id_type type = 0;
    uint32_t id = 0;
    struct sss_nss_kv *kv = NULL;
    int rc;
    rc = sss_nss_getsidbyname("alice@example.test", &value, &type);
    CHECK(check_text(rc, value, type, SID "-1000", SSS_ID_TYPE_UID));
    value = NULL;
    rc = sss_nss_getsidbyname_timeout("alice", 1000, &value, &type);
    CHECK(check_text(rc, value, type, SID "-1000", SSS_ID_TYPE_UID));
    value = NULL;
    rc = sss_nss_getsidbyid(21002, &value, &type);
    CHECK(check_text(rc, value, type, SID "-2001", SSS_ID_TYPE_GID));
    value = NULL;
    rc = sss_nss_getsidbyid_timeout(20001, 1000, &value, &type);
    CHECK(check_text(rc, value, type, SID "-1000", SSS_ID_TYPE_UID));
    value = NULL;
    rc = sss_nss_getsidbyuid(20001, &value, &type);
    CHECK(check_text(rc, value, type, SID "-1000", SSS_ID_TYPE_UID));
    value = NULL;
    rc = sss_nss_getsidbyuid_timeout(20001, 1000, &value, &type);
    CHECK(check_text(rc, value, type, SID "-1000", SSS_ID_TYPE_UID));
    value = NULL;
    rc = sss_nss_getsidbygid(21002, &value, &type);
    CHECK(check_text(rc, value, type, SID "-2001", SSS_ID_TYPE_GID));
    value = NULL;
    rc = sss_nss_getsidbygid_timeout(21002, 1000, &value, &type);
    CHECK(check_text(rc, value, type, SID "-2001", SSS_ID_TYPE_GID));
    value = NULL;
    rc = sss_nss_getnamebysid(SID "-1000", &value, &type);
    CHECK(check_text(rc, value, type, "alice@example.test", SSS_ID_TYPE_UID));
    value = NULL;
    rc = sss_nss_getnamebysid_timeout(SID "-2001", 1000, &value, &type);
    CHECK(check_text(rc, value, type, "extra@example.test", SSS_ID_TYPE_GID));
    CHECK(sss_nss_getidbysid(SID "-1000", &id, &type) == 0 && id == 20001 && type == SSS_ID_TYPE_UID);
    CHECK(sss_nss_getidbysid_timeout(SID "-2001", 1000, &id, &type) == 0 && id == 21002 && type == SSS_ID_TYPE_GID);
    rc = sss_nss_getorigbyname("alice", &kv, &type);
    CHECK(check_original(rc, kv, type, "CN=alice,DC=example,DC=test", SID "-1000", SSS_ID_TYPE_UID));
    kv = NULL;
    rc = sss_nss_getorigbyname_timeout("extra", 1000, &kv, &type);
    CHECK(check_original(rc, kv, type, "CN=extra,DC=example,DC=test", SID "-2001", SSS_ID_TYPE_GID));
#ifdef HAVE_TYPED_ORIGINAL
    kv = NULL;
    rc = sss_nss_getorigbyusername("alice", &kv, &type);
    CHECK(check_original(rc, kv, type, "CN=alice,DC=example,DC=test", SID "-1000", SSS_ID_TYPE_UID));
    kv = NULL;
    rc = sss_nss_getorigbygroupname("extra", &kv, &type);
    CHECK(check_original(rc, kv, type, "CN=extra,DC=example,DC=test", SID "-2001", SSS_ID_TYPE_GID));
    kv = NULL;
    rc = sss_nss_getorigbyusername_timeout("alice", 1000, &kv, &type);
    CHECK(check_original(rc, kv, type, "CN=alice,DC=example,DC=test", SID "-1000", SSS_ID_TYPE_UID));
    kv = NULL;
    rc = sss_nss_getorigbygroupname_timeout("extra", 1000, &kv, &type);
    CHECK(check_original(rc, kv, type, "CN=extra,DC=example,DC=test", SID "-2001", SSS_ID_TYPE_GID));
#endif
#ifdef HAVE_TYPED_SID_NAME
    value = NULL;
    rc = sss_nss_getsidbyusername("alice", &value, &type);
    CHECK(check_text(rc, value, type, SID "-1000", SSS_ID_TYPE_UID));
    value = NULL;
    rc = sss_nss_getsidbygroupname("extra", &value, &type);
    CHECK(check_text(rc, value, type, SID "-2001", SSS_ID_TYPE_GID));
    value = NULL;
    rc = sss_nss_getsidbyusername_timeout("alice", 1000, &value, &type);
    CHECK(check_text(rc, value, type, SID "-1000", SSS_ID_TYPE_UID));
    value = NULL;
    rc = sss_nss_getsidbygroupname_timeout("extra", 1000, &value, &type);
    CHECK(check_text(rc, value, type, SID "-2001", SSS_ID_TYPE_GID));
#endif
    value = NULL;
    CHECK(sss_nss_getsidbyname("absent", &value, &type) == ENOENT && value == NULL);
    CHECK(sss_nss_getsidbyid(29999, &value, &type) == ENOENT && value == NULL);
    CHECK(sss_nss_getnamebysid(SID "-9999", &value, &type) == ENOENT && value == NULL);
    kv = NULL;
    CHECK(sss_nss_getorigbyname("absent", &kv, &type) == ENOENT && kv == NULL);
    {
        char buffer[65536];
        struct passwd pwd, *pw = NULL;
        struct group grp, *gr = NULL;
        gid_t gids[4];
        int ngids = 4;
        CHECK(sss_nss_getpwnam_timeout("alice", &pwd, buffer, 1, &pw, 0, 1000) == ERANGE);
        CHECK(sss_nss_getpwnam_timeout("alice", &pwd, buffer, sizeof(buffer), &pw, 0, 1000) == 0);
        CHECK(pw == &pwd && pwd.pw_uid == 20001 && strcmp(pwd.pw_name, "alice@example.test") == 0);
        CHECK(sss_nss_getpwuid_timeout(20001, &pwd, buffer, sizeof(buffer), &pw, 0, 1000) == 0 && pw == &pwd);
        CHECK(sss_nss_getgrnam_timeout("extra", &grp, buffer, 1, &gr, 0, 1000) == ERANGE);
        CHECK(sss_nss_getgrnam_timeout("extra", &grp, buffer, sizeof(buffer), &gr, 0, 1000) == 0);
        CHECK(gr == &grp && grp.gr_gid == 21002 && strcmp(grp.gr_mem[0], "alice@example.test") == 0 &&
              strcmp(grp.gr_mem[1], "bob@example.test") == 0 && grp.gr_mem[2] == NULL);
        CHECK(sss_nss_getgrgid_timeout(21002, &grp, buffer, sizeof(buffer), &gr, 0, 1000) == 0 && gr == &grp);
        CHECK(sss_nss_getgrouplist_timeout("alice", 21001, gids, &ngids, 0, 1000) == 0);
        /* The frozen extended helper prepends its caller GID without deduping
         * the server's complete membership, unlike initgroups_dyn. */
        CHECK(ngids == 3 && gids[0] == 21001 && gids[1] == 21001 && gids[2] == 21002);
    }
    puts("all public idmap/original and zero-flag NSS APIs passed");
    return 0;
}

static int flags(void)
{
    char buffer[65536];
    struct passwd pwd, *pw = NULL;
    struct group grp, *gr = NULL;
    gid_t gids[4];
    const uint32_t values[] = {1, 2, 3, 4};
    for (size_t i = 0; i < sizeof(values)/sizeof(values[0]); i++) {
        int ngids = 4;
        int expected = values[i] == 3 ? EINVAL : EOPNOTSUPP;
#ifdef SSSD_NORMALIZES_UNAVAIL
        if (values[i] != 3) expected = EIO;
#endif
        CHECK(sss_nss_getpwnam_timeout("alice", &pwd, buffer, sizeof(buffer), &pw, values[i], 1000) == expected);
        CHECK(sss_nss_getpwuid_timeout(20001, &pwd, buffer, sizeof(buffer), &pw, values[i], 1000) == expected);
        CHECK(sss_nss_getgrnam_timeout("extra", &grp, buffer, sizeof(buffer), &gr, values[i], 1000) == expected);
        CHECK(sss_nss_getgrgid_timeout(21002, &grp, buffer, sizeof(buffer), &gr, values[i], 1000) == expected);
        CHECK(sss_nss_getgrouplist_timeout("alice", 21001, gids, &ngids, values[i], 1000) == expected);
    }
    puts("cache-control flags refused");
    return 0;
}

int main(int argc, char **argv)
{
    if (argc != 2) return 2;
    if (strcmp(argv[1], "full") == 0) return full();
    if (strcmp(argv[1], "flags") == 0) return flags();
    if (strcmp(argv[1], "errors") == 0) {
        char buffer[4096], *sid = NULL;
        struct passwd pwd, *pw = NULL;
        enum sss_id_type type = 0;
        int posix = sss_nss_getpwnam_timeout("alice", &pwd, buffer, sizeof(buffer), &pw, 0, 1000);
        int idmap = sss_nss_getsidbyname_timeout("alice", 1000, &sid, &type);
        printf("{\"posix\":%d,\"idmap\":%d}\n", posix, idmap);
        free(sid);
        return posix == 0 || idmap == 0;
    }
    return 2;
}
