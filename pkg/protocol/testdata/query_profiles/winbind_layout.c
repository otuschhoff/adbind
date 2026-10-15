#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/types.h>
#include <string.h>
#include "winbind_struct_protocol.h"

#define SIZE(type) printf("\"%s\":%zu,", #type, sizeof(type))
#define FIELD(type, member) printf("\"%s.%s\":%zu,", #type, #member, offsetof(type, member))

static void hex(const void *data, size_t length)
{
    const unsigned char *bytes = data;
    for (size_t i = 0; i < length; i++) {
        printf("%02x", bytes[i]);
    }
}

int main(void)
{
    const uint32_t endian = 1;
    struct winbindd_request request;
    memset(&request, 0, sizeof(request));
    request.length = sizeof(request);
    request.cmd = WINBINDD_INTERFACE_VERSION;
    printf("{\"interface\":%d,\"max_extra\":%d,\"endian\":\"%s\",",
           WINBIND_INTERFACE_VERSION, WINBINDD_MAX_EXTRA_DATA,
           *(const unsigned char *)&endian == 1 ? "little" : "big");
    printf("\"sizes\":{");
    SIZE(void *);
    SIZE(uid_t);
    SIZE(gid_t);
    SIZE(pid_t);
    SIZE(enum winbindd_cmd);
    SIZE(struct winbindd_request);
    SIZE(struct winbindd_response);
    SIZE(WINBINDD_PW);
    SIZE(WINBINDD_GR);
    printf("\"SMB_TIME_T\":%zu},\"offsets\":{", sizeof(SMB_TIME_T));
    FIELD(struct winbindd_request, length);
    FIELD(struct winbindd_request, cmd);
    FIELD(struct winbindd_request, original_cmd);
    FIELD(struct winbindd_request, pid);
    FIELD(struct winbindd_request, wb_flags);
    FIELD(struct winbindd_request, flags);
    FIELD(struct winbindd_request, domain_name);
    FIELD(struct winbindd_request, client_name);
#if WINBIND_INTERFACE_VERSION >= 32
    FIELD(struct winbindd_request, traceid);
#endif
    FIELD(struct winbindd_request, data);
    FIELD(struct winbindd_request, data.username);
    FIELD(struct winbindd_request, data.groupname);
    FIELD(struct winbindd_request, data.uid);
    FIELD(struct winbindd_request, data.gid);
    FIELD(struct winbindd_request, data.sid);
    FIELD(struct winbindd_request, data.name.dom_name);
    FIELD(struct winbindd_request, data.name.name);
    FIELD(struct winbindd_request, data.num_entries);
    FIELD(struct winbindd_request, data.list_all_domains);
    FIELD(struct winbindd_request, data.dsgetdcname.domain_name);
    FIELD(struct winbindd_request, data.dsgetdcname.domain_guid);
    FIELD(struct winbindd_request, data.dsgetdcname.site_name);
    FIELD(struct winbindd_request, data.dsgetdcname.flags);
    FIELD(struct winbindd_request, extra_data);
    FIELD(struct winbindd_request, extra_len);
    FIELD(struct winbindd_request, null_term);
    FIELD(struct winbindd_response, length);
    FIELD(struct winbindd_response, result);
    FIELD(struct winbindd_response, data);
    FIELD(struct winbindd_response, data.sid.sid);
    FIELD(struct winbindd_response, data.sid.type);
    FIELD(struct winbindd_response, data.name.dom_name);
    FIELD(struct winbindd_response, data.name.name);
    FIELD(struct winbindd_response, data.name.type);
    FIELD(struct winbindd_response, data.info.winbind_separator);
    FIELD(struct winbindd_response, data.info.samba_version);
    FIELD(struct winbindd_response, data.domain_info.name);
    FIELD(struct winbindd_response, data.domain_info.alt_name);
    FIELD(struct winbindd_response, data.domain_info.sid);
    FIELD(struct winbindd_response, data.domain_info.native_mode);
    FIELD(struct winbindd_response, data.domain_info.active_directory);
    FIELD(struct winbindd_response, data.domain_info.primary);
    FIELD(struct winbindd_response, data.dsgetdcname.dc_unc);
    FIELD(struct winbindd_response, data.dsgetdcname.dc_address);
    FIELD(struct winbindd_response, data.dsgetdcname.dc_address_type);
    FIELD(struct winbindd_response, data.dsgetdcname.domain_guid);
    FIELD(struct winbindd_response, data.dsgetdcname.domain_name);
    FIELD(struct winbindd_response, data.dsgetdcname.forest_name);
    FIELD(struct winbindd_response, data.dsgetdcname.dc_flags);
    FIELD(struct winbindd_response, data.dsgetdcname.dc_site_name);
    FIELD(struct winbindd_response, data.dsgetdcname.client_site_name);
    FIELD(struct winbindd_response, extra_data);
    FIELD(WINBINDD_PW, pw_name);
    FIELD(WINBINDD_PW, pw_passwd);
    FIELD(WINBINDD_PW, pw_uid);
    FIELD(WINBINDD_PW, pw_gid);
    FIELD(WINBINDD_PW, pw_gecos);
    FIELD(WINBINDD_PW, pw_dir);
    FIELD(WINBINDD_PW, pw_shell);
    FIELD(WINBINDD_GR, gr_name);
    FIELD(WINBINDD_GR, gr_passwd);
    FIELD(WINBINDD_GR, gr_gid);
    FIELD(WINBINDD_GR, num_gr_mem);
    printf("\"WINBINDD_GR.gr_mem_ofs\":%zu},\"results\":{\"ERROR\":%d,\"PENDING\":%d,\"OK\":%d},",
           offsetof(WINBINDD_GR, gr_mem_ofs), WINBINDD_ERROR, WINBINDD_PENDING, WINBINDD_OK);
    printf("\"commands\":{");
#include "commands.inc"
    printf("\"NUM_CMDS\":%d},\"request_flags\":{", WINBINDD_NUM_CMDS);
#include "flags.inc"
    printf("},\"version_request\":\"");
    hex(&request, sizeof(request));
    printf("\"}\n");
    return 0;
}
