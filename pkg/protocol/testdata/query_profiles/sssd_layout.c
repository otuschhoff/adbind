#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <sys/types.h>
#include <nss.h>
#include <stdio.h>
#include "sss_cli.h"

int main(void)
{
    const uint32_t endian = 1;
    printf("{\"endian\":\"%s\",\"header_size\":%u,\"nss_version\":%u,\"commands\":{",
           *(const unsigned char *)&endian == 1 ? "little" : "big",
           (unsigned)SSS_NSS_HEADER_SIZE, (unsigned)SSS_NSS_PROTOCOL_VERSION);
#include "commands.inc"
    printf("\"GET_VERSION\":%u}}\n", (unsigned)SSS_GET_VERSION);
    return 0;
}
