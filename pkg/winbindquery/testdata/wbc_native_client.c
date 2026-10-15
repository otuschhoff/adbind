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
        fprintf(stderr, "official libwbclient mismatch: %s\n", operation);
        exit(1);
    }
}

static void expect_sid(const struct wbcDomainSid *sid, const char *expected)
{
    char *text = NULL;
    require(wbcSidToString(sid, &text) == WBC_ERR_SUCCESS, "SID formatting");
    require(strcmp(text, expected) == 0, "SID value");
    wbcFreeMemory(text);
}

int main(void)
{
    struct wbcDomainSid user = {0}, group = {0}, missing = {0}, domain = {0};
    require(wbcStringToSid(DOMAIN_SID "-1000", &user) == WBC_ERR_SUCCESS, "parse user SID");
    require(wbcStringToSid(DOMAIN_SID "-2001", &group) == WBC_ERR_SUCCESS, "parse group SID");
    require(wbcStringToSid(DOMAIN_SID "-9999", &missing) == WBC_ERR_SUCCESS, "parse absent SID");
    require(wbcStringToSid(DOMAIN_SID, &domain) == WBC_ERR_SUCCESS, "parse domain SID");
    struct wbcDomainSid result = {0};
    enum wbcSidType type = WBC_SID_NAME_USE_NONE;
    require(wbcLookupName("EXAMPLE", "alice", &result, &type) == WBC_ERR_SUCCESS, "name lookup");
    require(type == WBC_SID_NAME_USER, "name account type");
    expect_sid(&result, DOMAIN_SID "-1000");
    char *domain_name = NULL, *account = NULL;
    require(wbcLookupSid(&user, &domain_name, &account, &type) == WBC_ERR_SUCCESS, "SID lookup");
    require(strcmp(domain_name, "EXAMPLE") == 0 && strcmp(account, "alice") == 0 &&
            type == WBC_SID_NAME_USER, "SID domain/name/type");
    wbcFreeMemory(domain_name);
    wbcFreeMemory(account);
    struct wbcUnixId ids[4] = {
        {.type = WBC_ID_TYPE_UID, .id.uid = 20001},
        {.type = WBC_ID_TYPE_GID, .id.gid = 21002},
        {.type = WBC_ID_TYPE_UID, .id.uid = 29999},
        {.type = WBC_ID_TYPE_UID, .id.uid = 20001}
    };
    struct wbcDomainSid mapped[4] = {{0}};
    require(wbcUnixIdsToSids(ids, 4, mapped) == WBC_ERR_SUCCESS, "ordered typed ID batch");
    expect_sid(&mapped[0], DOMAIN_SID "-1000");
    expect_sid(&mapped[1], DOMAIN_SID "-2001");
    require(mapped[2].sid_rev_num == 0 && mapped[2].num_auths == 0, "unmapped ID position");
    expect_sid(&mapped[3], DOMAIN_SID "-1000");
    struct wbcDomainSid inputs[3] = {user, missing, group};
    struct wbcUnixId translated[3] = {{0}};
    require(wbcSidsToUnixIds(inputs, 3, translated) == WBC_ERR_SUCCESS, "ordered SID batch");
    require(translated[0].type == WBC_ID_TYPE_UID && translated[0].id.uid == 20001 &&
            translated[1].type == WBC_ID_TYPE_NOT_SPECIFIED &&
            translated[2].type == WBC_ID_TYPE_GID && translated[2].id.gid == 21002,
            "SID batch types/values/unmapped position");
    uint32_t rids[3] = {1000, 9999, 2001};
    const char *rid_domain = NULL;
    const char **rid_names = NULL;
    enum wbcSidType *rid_types = NULL;
    require(wbcLookupRids(&domain, 3, rids, &rid_domain, &rid_names, &rid_types) ==
            WBC_ERR_SUCCESS, "RID batch");
    require(strcmp(rid_domain, "EXAMPLE") == 0 &&
            strcmp(rid_names[0], "alice") == 0 && rid_types[0] == WBC_SID_NAME_USER &&
            strcmp(rid_names[1], "") == 0 && rid_types[1] == WBC_SID_NAME_UNKNOWN &&
            strcmp(rid_names[2], "extra") == 0 && rid_types[2] == WBC_SID_NAME_DOM_GRP,
            "RID batch domain/names/types/order");
    wbcFreeMemory((void *)rid_domain);
    wbcFreeMemory((void *)rid_names);
    wbcFreeMemory(rid_types);
    struct wbcDomainInfo *domains = NULL;
    struct wbcTranslatedName *names = NULL;
    int num_domains = -1;
    require(wbcLookupSids(inputs, 3, &domains, &num_domains, &names) == WBC_ERR_SUCCESS,
            "translated SID/name batch");
    /* All frozen libraries omit the count output; wbinfo consequently cannot qualify this API. */
    require(num_domains == -1, "frozen libwbclient leaves domain count output untouched");
    require(domains != NULL &&
            domains[0].short_name != NULL && strcmp(domains[0].short_name, "EXAMPLE") == 0 &&
            names[0].domain_index == 0 && names[0].type == WBC_SID_NAME_USER &&
            strcmp(names[0].name, "alice") == 0 &&
            names[1].domain_index == 0 && names[1].type == WBC_SID_NAME_UNKNOWN &&
            strcmp(names[1].name, "") == 0 &&
            names[2].domain_index == 0 && names[2].type == WBC_SID_NAME_DOM_GRP &&
            strcmp(names[2].name, "extra") == 0, "translated SID domain/name/type/order");
    wbcFreeMemory(domains);
    wbcFreeMemory(names);
    struct wbcDomainInfo *domain_info = NULL;
    require(wbcDomainInfo("EXAMPLE", &domain_info) == WBC_ERR_SUCCESS, "domain properties");
    require(strcmp(domain_info->short_name, "EXAMPLE") == 0 &&
            strcmp(domain_info->dns_name, "example.test") == 0 &&
            domain_info->domain_flags == (WBC_DOMINFO_DOMAIN_NATIVE | WBC_DOMINFO_DOMAIN_AD |
                                         WBC_DOMINFO_DOMAIN_PRIMARY), "explicit domain flags");
    expect_sid(&domain_info->sid, DOMAIN_SID);
    wbcFreeMemory(domain_info);
    struct wbcDomainControllerInfo *basic = NULL;
    require(wbcLookupDomainController("example.test", 0x10, &basic) == WBC_ERR_SUCCESS,
            "basic controller request header flags");
    require(strcmp(basic->dc_name, "\\\\dc.example.test") == 0, "basic controller name");
    wbcFreeMemory(basic);
    struct wbcDomainControllerInfoEx *dc = NULL;
    require(wbcLookupDomainControllerEx("example.test", NULL, "Fixture-Site", 0x10, &dc) ==
            WBC_ERR_SUCCESS, "extended controller request union flags");
    require(strcmp(dc->dc_unc, "\\\\dc.example.test") == 0 &&
            strcmp(dc->dc_address, "\\\\192.0.2.10") == 0 && dc->dc_address_type == 1 &&
            strcmp(dc->domain_name, "example.test") == 0 &&
            strcmp(dc->forest_name, "example.test") == 0 &&
            strcmp(dc->dc_site_name, "Fixture-Site") == 0 &&
            dc->client_site_name == NULL && dc->dc_flags == 0xe0000018,
            "controller facts without fabricated site or capabilities");
    char *guid_text = NULL;
    require(dc->domain_guid != NULL && wbcGuidToString(dc->domain_guid, &guid_text) == WBC_ERR_SUCCESS,
            "controller domain GUID decoding");
    require(strcmp(guid_text, "12345678-1234-5678-9abc-123456789abc") == 0, "controller domain GUID");
    wbcFreeMemory(guid_text);
    wbcFreeMemory(dc);
    dc = NULL;
    require(wbcLookupDomainControllerEx("example.test", NULL, NULL, 1, &dc) != WBC_ERR_SUCCESS &&
            dc == NULL, "unsupported forced rediscovery must not succeed");
    require(wbcLookupDomainControllerEx("example.test", NULL, "Unavailable-Site", 0x10, &dc) !=
            WBC_ERR_SUCCESS && dc == NULL, "unavailable site must not succeed");
    uid_t allocated = 0;
    require(wbcAllocateUid(&allocated) != WBC_ERR_SUCCESS, "public mutation refused");
    require(wbcSetpwent() == WBC_ERR_SUCCESS, "enumeration reset");
    for (unsigned i = 0; i < 262; i++) {
        struct passwd *pw = NULL;
        require(wbcGetpwent(&pw) == WBC_ERR_SUCCESS && pw != NULL, "libwbclient passwd enumeration");
        require(pw->pw_uid == (i < 2 ? 20001+i : 30000+i-2), "libwbclient passwd cursor");
        wbcFreeMemory(pw);
    }
    struct passwd *end = NULL;
    require(wbcGetpwent(&end) != WBC_ERR_SUCCESS && end == NULL, "libwbclient passwd EOF");
    require(wbcEndpwent() == WBC_ERR_SUCCESS, "enumeration end");
    printf("official libwbclient query ABI: pointer=%zu uid=%zu gid=%zu\n",
           sizeof(void *), sizeof(uid_t), sizeof(gid_t));
    return 0;
}
