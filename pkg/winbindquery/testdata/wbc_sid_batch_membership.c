#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <wbclient.h>

#define DOMAIN_SID "S-1-5-21-749-139-949"

static void require(int condition, const char *operation)
{
    if (!condition) {
        fprintf(stderr, "official SID/membership mismatch: %s\n", operation);
        exit(1);
    }
}

static struct wbcDomainSid parse_sid(const char *text)
{
    struct wbcDomainSid sid = {0};
    require(wbcStringToSid(text, &sid) == WBC_ERR_SUCCESS, "SID input");
    return sid;
}

static void expect_sid(const struct wbcDomainSid *sid, const char *expected)
{
    char *text = NULL;
    require(wbcSidToString(sid, &text) == WBC_ERR_SUCCESS, "SID formatting");
    require(strcmp(text, expected) == 0, "SID value/order");
    wbcFreeMemory(text);
}

int main(void)
{
    struct wbcUnixId ids[] = {
        {.type = WBC_ID_TYPE_UID, .id.uid = 29999},
        {.type = WBC_ID_TYPE_GID, .id.gid = 21002},
        {.type = WBC_ID_TYPE_UID, .id.uid = 20001},
        {.type = WBC_ID_TYPE_UID, .id.uid = 20001},
        {.type = WBC_ID_TYPE_GID, .id.gid = 29999}
    };
    struct wbcDomainSid mapped[5] = {{0}};
    require(wbcUnixIdsToSids(ids, 5, mapped) == WBC_ERR_SUCCESS,
            "mixed ID batch including first/last unmapped and duplicate");
    require(mapped[0].sid_rev_num == 0 && mapped[0].num_auths == 0 &&
            mapped[4].sid_rev_num == 0 && mapped[4].num_auths == 0,
            "unmapped ID positions must not shift");
    expect_sid(&mapped[1], DOMAIN_SID "-2001");
    expect_sid(&mapped[2], DOMAIN_SID "-1000");
    expect_sid(&mapped[3], DOMAIN_SID "-1000");
    struct wbcDomainSid sids[] = {
        parse_sid(DOMAIN_SID "-9999"), mapped[1], mapped[2], mapped[3],
        parse_sid("S-1-5-21-710-131-606-1234")
    };
    struct wbcUnixId translated[5] = {{0}};
    require(wbcSidsToUnixIds(sids, 5, translated) == WBC_ERR_SUCCESS,
            "mixed SID batch including foreign absence");
    require(translated[0].type == WBC_ID_TYPE_NOT_SPECIFIED &&
            translated[4].type == WBC_ID_TYPE_NOT_SPECIFIED &&
            translated[1].type == WBC_ID_TYPE_GID && translated[1].id.gid == 21002 &&
            translated[2].type == WBC_ID_TYPE_UID && translated[2].id.uid == 20001 &&
            translated[3].type == WBC_ID_TYPE_UID && translated[3].id.uid == 20001,
            "SID batch types, duplicate and negative positions");
    struct wbcDomainSid domain = parse_sid(DOMAIN_SID);
    uint32_t rids[] = {9999, 1000, 1000, 2001, 9998};
    const char *domain_name = NULL;
    const char **names = NULL;
    enum wbcSidType *types = NULL;
    require(wbcLookupRids(&domain, 5, rids, &domain_name, &names, &types) ==
            WBC_ERR_SUCCESS, "RID batch including duplicate and edge negatives");
    require(strcmp(domain_name, "EXAMPLE") == 0 &&
            types[0] == WBC_SID_NAME_UNKNOWN && strcmp(names[0], "") == 0 &&
            types[1] == WBC_SID_NAME_USER && strcmp(names[1], "alice") == 0 &&
            types[2] == WBC_SID_NAME_USER && strcmp(names[2], "alice") == 0 &&
            types[3] == WBC_SID_NAME_DOM_GRP && strcmp(names[3], "extra") == 0 &&
            types[4] == WBC_SID_NAME_UNKNOWN && strcmp(names[4], "") == 0,
            "RID batch row count, order and types");
    wbcFreeMemory((void *)domain_name);
    wbcFreeMemory((void *)names);
    wbcFreeMemory(types);
    for (int domain_only = 0; domain_only <= 1; domain_only++) {
        uint32_t count = 0;
        struct wbcDomainSid *memberships = NULL;
        require(wbcLookupUserSids(&mapped[2], domain_only, &count, &memberships) ==
                WBC_ERR_SUCCESS, "native user token operation");
        require(count == 3 && memberships != NULL,
                "domain_groups_only is not a same-prefix/no-user projection");
        expect_sid(&memberships[0], DOMAIN_SID "-1000");
        expect_sid(&memberships[1], DOMAIN_SID "-2000");
        expect_sid(&memberships[2], DOMAIN_SID "-2001");
        wbcFreeMemory(memberships);
    }
    uint32_t alias_count = 0;
    uint32_t *aliases = NULL;
    require(wbcGetSidAliases(&domain, &mapped[2], 1, &aliases, &alias_count) ==
            WBC_ERR_SUCCESS && alias_count == 1 && aliases != NULL && aliases[0] == 2001,
            "direct arbitrary SID-set alias membership");
    wbcFreeMemory(aliases);
    aliases = NULL;
    alias_count = 0;
    struct wbcDomainSid primary = parse_sid(DOMAIN_SID "-2000");
    require(wbcGetSidAliases(&domain, &primary, 1, &aliases, &alias_count) ==
            WBC_ERR_SUCCESS && alias_count == 0,
            "group SID alias set must not become a user-token approximation");
    wbcFreeMemory(aliases);
    printf("official SID batch/membership ABI: pointer=%zu uid=%zu gid=%zu\n",
           sizeof(void *), sizeof(uid_t), sizeof(gid_t));
    return 0;
}
