#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <netdb.h>
#include <nss.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef enum nss_status status;
typedef status (*control_fn)(void);
typedef status (*service_name_fn)(const char *, const char *, struct servent *, char *, size_t, int *);
typedef status (*service_port_fn)(int, const char *, struct servent *, char *, size_t, int *);
typedef status (*service_next_fn)(struct servent *, char *, size_t, int *);
typedef status (*host_name_fn)(const char *, struct hostent *, char *, size_t, int *, int *);
typedef status (*host_name2_fn)(const char *, int, struct hostent *, char *, size_t, int *, int *);
typedef status (*host_addr_fn)(const void *, socklen_t, int, struct hostent *, char *, size_t, int *, int *);
typedef status (*host_next_fn)(struct hostent *, char *, size_t, int *, int *);
typedef status (*network_name_fn)(const char *, struct netent *, char *, size_t, int *, int *);
typedef status (*network_addr_fn)(uint32_t, int, struct netent *, char *, size_t, int *, int *);
typedef status (*network_next_fn)(struct netent *, char *, size_t, int *, int *);

static service_name_fn service_name;
static service_port_fn service_port;
static service_next_fn service_next;
static host_name_fn host_name;
static host_name2_fn host_name2;
static host_addr_fn host_addr;
static host_next_fn host_next;
static network_name_fn network_name;
static network_addr_fn network_addr;
static network_next_fn network_next;
static control_fn service_set, service_end, host_set, host_end, network_set, network_end;
static unsigned host_nodata_skips;

static void require(int ok, const char *stage)
{
    if (!ok) {
        fprintf(stderr, "database oracle: %s errno=%d\n", stage, errno);
        exit(1);
    }
}

static void explicit_failure(status value, const char *stage)
{
    if (value != NSS_STATUS_TRYAGAIN && value != NSS_STATUS_UNAVAIL) {
        fprintf(stderr, "database oracle: %s false absence/success status=%d\n", stage, value);
        exit(1);
    }
}

static void *symbol(void *library, const char *name)
{
    void *value = dlsym(library, name);
    require(value != NULL, name);
    return value;
}

static int text(const char *actual, const char *expected)
{
    return actual != NULL && strcmp(actual, expected) == 0;
}

static void alias(char **actual, const char *expected)
{
    require(actual != NULL && text(actual[0], expected) && actual[1] == NULL,
            "exact alias list and NULL terminator");
}

static unsigned service_value(struct servent *value)
{
    if (text(value->s_name, "lq-service")) {
        require(ntohs((uint16_t)value->s_port) == 4242, "network-order service port");
        alias(value->s_aliases, "lq-service-alias");
        if (text(value->s_proto, "tcp")) return 1;
        if (text(value->s_proto, "udp")) return 2;
    } else if (text(value->s_name, "lq-other-service")) {
        require(ntohs((uint16_t)value->s_port) == 5353 && text(value->s_proto, "udp"),
                "second service port/protocol");
        require(value->s_aliases != NULL && value->s_aliases[0] == NULL, "zero service aliases");
        return 4;
    }
    require(0, "unexpected service record");
    return 0;
}

static unsigned host_value(struct hostent *value, int family)
{
    unsigned char expected[16];
    const char *address = NULL;
    unsigned bit = 0;
    if (text(value->h_name, "lq-host")) {
        alias(value->h_aliases, "lq-host-alias");
        address = family == AF_INET ? "192.0.2.17" : "2001:db8::17";
        bit = 1;
    } else if (text(value->h_name, "lq-other-host")) {
        require(family == AF_INET, "second host IPv4 only");
        require(value->h_aliases != NULL && value->h_aliases[0] == NULL, "zero host aliases");
        address = "192.0.2.18";
        bit = 2;
    } else if (text(value->h_name, "lq-ipv6-only")) {
        require(family == AF_INET6, "IPv6-only host family");
        alias(value->h_aliases, "lq-ipv6-alias");
        address = "2001:db8::99";
        bit = 4;
    }
    require(address != NULL && inet_pton(family, address, expected) == 1, "expected host address");
    require(value->h_addrtype == family && value->h_length == (family == AF_INET ? 4 : 16),
            "host family/address length");
    require(value->h_addr_list != NULL && value->h_addr_list[0] != NULL &&
            memcmp(value->h_addr_list[0], expected, (size_t)value->h_length) == 0 &&
            value->h_addr_list[1] == NULL, "host address bytes and NULL terminator");
    return bit;
}

static unsigned network_value(struct netent *value)
{
    require(value->n_addrtype == AF_INET, "network family");
    if (text(value->n_name, "lq-network")) {
        require(value->n_net == UINT32_C(0xc0000200), "network host-order number");
        alias(value->n_aliases, "lq-net-alias");
        return 1;
    }
    require(text(value->n_name, "lq-other-network") &&
            value->n_net == UINT32_C(0xc6336400), "second network name/address");
    require(value->n_aliases != NULL && value->n_aliases[0] == NULL, "zero network aliases");
    return 2;
}

static void lookups(void)
{
    char buffer[8192];
    struct servent service;
    struct hostent host;
    struct netent network;
    int error = 0, herror = 0;
    for (unsigned i = 0; i < 2; i++) {
        const char *protocol = i == 0 ? "tcp" : "udp";
        unsigned expected = 1U << i;
        require(service_name("lq-service-alias", protocol, &service, buffer, 1, &error) ==
                NSS_STATUS_TRYAGAIN && error == ERANGE, "tiny service lookup");
        require(service_name("lq-service-alias", protocol, &service, buffer, sizeof(buffer), &error) ==
                NSS_STATUS_SUCCESS && service_value(&service) == expected, "service alias/protocol lookup");
        require(service_port(htons(4242), protocol, &service, buffer, sizeof(buffer), &error) ==
                NSS_STATUS_SUCCESS && service_value(&service) == expected, "service port/protocol lookup");
    }
    require(service_name("lq-service", NULL, &service, buffer, sizeof(buffer), &error) ==
            NSS_STATUS_SUCCESS && service_value(&service) == 1, "NULL protocol selects tcp service name");
    require(service_port(htons(4242), NULL, &service, buffer, sizeof(buffer), &error) ==
            NSS_STATUS_SUCCESS && service_value(&service) == 1, "NULL protocol selects tcp service port");
    require(service_name("lq-service", "sctp", &service, buffer, sizeof(buffer), &error) ==
            NSS_STATUS_NOTFOUND, "service protocol mismatch");
    require(service_port(htons(4243), "tcp", &service, buffer, sizeof(buffer), &error) ==
            NSS_STATUS_NOTFOUND, "missing service port");
    require(host_name("lq-host-alias", &host, buffer, sizeof(buffer), &error, &herror) ==
            NSS_STATUS_SUCCESS && host_value(&host, AF_INET) == 1, "legacy host name uses IPv4");
    for (unsigned i = 0; i < 2; i++) {
        int family = i == 0 ? AF_INET : AF_INET6;
        unsigned char address[16];
        const char *address_text = i == 0 ? "192.0.2.17" : "2001:db8::17";
        socklen_t length = i == 0 ? 4 : 16;
        require(host_name2("lq-host-alias", family, &host, buffer, 1, &error, &herror) ==
                NSS_STATUS_TRYAGAIN && error == ERANGE, "tiny host lookup");
        require(host_name2("lq-host-alias", family, &host, buffer, sizeof(buffer), &error, &herror) ==
                NSS_STATUS_SUCCESS && host_value(&host, family) == 1, "host name2 family");
        require(inet_pton(family, address_text, address) == 1, "construct reverse address");
        require(host_addr(address, length, family, &host, buffer, sizeof(buffer), &error, &herror) ==
                NSS_STATUS_SUCCESS && host_value(&host, family) == 1, "host reverse family/address");
        explicit_failure(host_addr(address, length - 1, family, &host, buffer, sizeof(buffer),
                                   &error, &herror), "invalid reverse address length");
    }
    require(host_name2("lq-other-host", AF_INET6, &host, buffer, sizeof(buffer), &error, &herror) ==
            NSS_STATUS_TRYAGAIN && herror == NO_DATA, "host family filtering NO_DATA");
    require(host_name2("lq-ipv6-alias", AF_INET6, &host, buffer, sizeof(buffer), &error, &herror) ==
            NSS_STATUS_SUCCESS && host_value(&host, AF_INET6) == 4, "IPv6-only host name/alias");
    unsigned char ipv6_only[16];
    require(inet_pton(AF_INET6, "2001:db8::99", ipv6_only) == 1, "construct IPv6-only reverse address");
    require(host_addr(ipv6_only, sizeof(ipv6_only), AF_INET6, &host, buffer, sizeof(buffer), &error, &herror) ==
            NSS_STATUS_SUCCESS && host_value(&host, AF_INET6) == 4, "IPv6-only reverse lookup");
    require(host_name2("lq-ipv6-only", AF_INET, &host, buffer, sizeof(buffer), &error, &herror) ==
            NSS_STATUS_TRYAGAIN && herror == NO_DATA, "IPv6-only host has no IPv4 data");
    require(host_name("lq-ipv6-only", &host, buffer, sizeof(buffer), &error, &herror) ==
            NSS_STATUS_TRYAGAIN && herror == NO_DATA, "legacy IPv4 lookup of IPv6-only host");
    require(host_name2("lq-host", AF_UNSPEC, &host, buffer, sizeof(buffer), &error, &herror) ==
            NSS_STATUS_UNAVAIL && error == EAFNOSUPPORT, "unsupported host family is local");
    require(network_name("lq-net-alias", &network, buffer, 1, &error, &herror) ==
            NSS_STATUS_TRYAGAIN && error == ERANGE, "tiny network lookup");
    require(network_name("lq-net-alias", &network, buffer, sizeof(buffer), &error, &herror) ==
            NSS_STATUS_SUCCESS && network_value(&network) == 1, "network alias");
    for (unsigned i = 0; i < 2; i++) {
        require(network_addr(UINT32_C(0xc0000200), i == 0 ? AF_INET : AF_UNSPEC,
                             &network, buffer, sizeof(buffer), &error, &herror) ==
                NSS_STATUS_SUCCESS && network_value(&network) == 1, "network host-order address/unspec");
    }
    require(network_addr(UINT32_C(0xc0000200), AF_INET6, &network, buffer, sizeof(buffer), &error, &herror) ==
            NSS_STATUS_UNAVAIL && error == EAFNOSUPPORT, "IPv6 networks unsupported locally");
}

static void enumeration(int empty)
{
    char buffer[8192];
    struct servent service;
    struct hostent host;
    struct netent network;
    int error = 0, herror = 0;
    require(service_set() == NSS_STATUS_SUCCESS && host_set() == NSS_STATUS_SUCCESS &&
            network_set() == NSS_STATUS_SUCCESS, "initial enumeration SETs");
    if (!empty) {
        require(service_next(&service, buffer, sizeof(buffer), &error) == NSS_STATUS_SUCCESS,
                "consume service before reset");
        require(host_next(&host, buffer, sizeof(buffer), &error, &herror) == NSS_STATUS_SUCCESS,
                "consume host before reset");
        require(network_next(&network, buffer, sizeof(buffer), &error, &herror) == NSS_STATUS_SUCCESS,
                "consume network before reset");
    }
    require(service_set() == NSS_STATUS_SUCCESS && host_set() == NSS_STATUS_SUCCESS &&
            network_set() == NSS_STATUS_SUCCESS, "reset discards buffered enumeration");
    unsigned services = 0, hosts = 0, networks = 0;
    for (unsigned i = 0; i < (empty ? 0U : 3U); i++) {
        for (unsigned retry = 0; retry < 2; retry++)
            require(service_next(&service, buffer, 1, &error) == NSS_STATUS_TRYAGAIN && error == ERANGE,
                    "service enumeration ERANGE retains cursor");
        require(service_next(&service, buffer, sizeof(buffer), &error) == NSS_STATUS_SUCCESS,
                "service enumeration value");
        unsigned bit = service_value(&service);
        require((services & bit) == 0, "duplicate service enumeration value");
        services |= bit;
        if (i < 2) {
            for (unsigned retry = 0; retry < 2; retry++) {
                require(network_next(&network, buffer, 1, &error, &herror) == NSS_STATUS_TRYAGAIN && error == ERANGE,
                        "network enumeration ERANGE retains cursor");
            }
            require(network_next(&network, buffer, sizeof(buffer), &error, &herror) == NSS_STATUS_SUCCESS,
                    "network enumeration value");
            bit = network_value(&network);
            require((networks & bit) == 0, "duplicate network enumeration value");
            networks |= bit;
        }
    }
    unsigned no_data = 0;
    for (unsigned i = 0; i < (empty ? 0U : 3U); i++) {
        for (unsigned retry = 0; retry < 2; retry++)
            require(host_next(&host, buffer, 1, &error, &herror) == NSS_STATUS_TRYAGAIN && error == ERANGE,
                    "mixed-family host enumeration ERANGE retains cursor");
        error = herror = 0;
        status result = host_next(&host, buffer, sizeof(buffer), &error, &herror);
        if (result == NSS_STATUS_TRYAGAIN && herror == NO_DATA) {
            require(++no_data == 1, "IPv6-only NO_DATA advances rather than stalls");
            host_nodata_skips++;
            continue;
        }
        require(result == NSS_STATUS_SUCCESS, "mixed-family host enumeration value");
        unsigned bit = host_value(&host, AF_INET);
        require((hosts & bit) == 0, "duplicate mixed-family host enumeration value");
        hosts |= bit;
    }
    require(no_data == (empty ? 0U : 1U), "exact IPv6-only host enumeration NO_DATA count");
    require(services == (empty ? 0U : 7U) && hosts == (empty ? 0U : 3U) &&
            networks == (empty ? 0U : 3U), "exact independent enumeration sets");
    for (unsigned retry = 0; retry < 2; retry++) {
        require(service_next(&service, buffer, sizeof(buffer), &error) == NSS_STATUS_NOTFOUND,
                "stable service EOF");
        require(host_next(&host, buffer, sizeof(buffer), &error, &herror) == NSS_STATUS_NOTFOUND,
                "stable host EOF");
        require(network_next(&network, buffer, sizeof(buffer), &error, &herror) == NSS_STATUS_NOTFOUND,
                "stable network EOF");
    }
    require(service_end() == NSS_STATUS_SUCCESS && host_end() == NSS_STATUS_SUCCESS &&
            network_end() == NSS_STATUS_SUCCESS, "active enumeration ENDs");
}

static void missing(void)
{
    char buffer[8192];
    struct servent service;
    struct hostent host;
    struct netent network;
    unsigned char address[16];
    int error = 0, herror = 0;
    require(service_name("absent", NULL, &service, buffer, sizeof(buffer), &error) ==
            NSS_STATUS_NOTFOUND, "missing service name");
    require(host_name2("absent", AF_INET, &host, buffer, sizeof(buffer), &error, &herror) ==
            NSS_STATUS_NOTFOUND && herror == HOST_NOT_FOUND, "missing host name");
    require(inet_pton(AF_INET, "203.0.113.99", address) == 1, "construct absent address");
    require(host_addr(address, 4, AF_INET, &host, buffer, sizeof(buffer), &error, &herror) ==
            NSS_STATUS_NOTFOUND && herror == HOST_NOT_FOUND, "missing host reverse");
    require(network_name("absent", &network, buffer, sizeof(buffer), &error, &herror) ==
            NSS_STATUS_NOTFOUND && herror == HOST_NOT_FOUND, "missing network name");
    require(network_addr(UINT32_C(0xcb007100), AF_INET, &network, buffer, sizeof(buffer), &error, &herror) ==
            NSS_STATUS_NOTFOUND && herror == HOST_NOT_FOUND, "missing network address");
}

static void failures(void)
{
    char buffer[8192];
    struct servent service;
    struct hostent host;
    struct netent network;
    unsigned char address[16];
    int error = 0, herror = 0;
    require(inet_pton(AF_INET, "192.0.2.17", address) == 1, "failure address");
    explicit_failure(service_name("lq-service", "tcp", &service, buffer, sizeof(buffer), &error), "service name");
    explicit_failure(service_port(htons(4242), "tcp", &service, buffer, sizeof(buffer), &error), "service port");
    explicit_failure(host_name2("lq-host", AF_INET, &host, buffer, sizeof(buffer), &error, &herror), "host name");
    explicit_failure(host_addr(address, 4, AF_INET, &host, buffer, sizeof(buffer), &error, &herror), "host address");
    explicit_failure(network_name("lq-network", &network, buffer, sizeof(buffer), &error, &herror), "network name");
    explicit_failure(network_addr(UINT32_C(0xc0000200), AF_INET, &network, buffer, sizeof(buffer), &error, &herror),
                     "network address");
    explicit_failure(service_set(), "service enumeration SET");
    explicit_failure(host_set(), "host enumeration SET");
    explicit_failure(network_set(), "network enumeration SET");
    explicit_failure(service_next(&service, buffer, sizeof(buffer), &error), "service enumeration GET");
    explicit_failure(host_next(&host, buffer, sizeof(buffer), &error, &herror), "host enumeration GET");
    explicit_failure(network_next(&network, buffer, sizeof(buffer), &error, &herror), "network enumeration GET");
}

int main(int argc, char **argv)
{
    require(argc == 2, "mode argument");
    void *library = dlopen("libnss_sss.so.2", RTLD_NOW | RTLD_LOCAL);
    require(library != NULL, "load pinned stock NSS module");
#define LOAD(variable, type, name) variable = (type)symbol(library, "_nss_sss_" name)
    LOAD(service_name, service_name_fn, "getservbyname_r");
    LOAD(service_port, service_port_fn, "getservbyport_r");
    LOAD(service_next, service_next_fn, "getservent_r");
    LOAD(host_name, host_name_fn, "gethostbyname_r");
    LOAD(host_name2, host_name2_fn, "gethostbyname2_r");
    LOAD(host_addr, host_addr_fn, "gethostbyaddr_r");
    LOAD(host_next, host_next_fn, "gethostent_r");
    LOAD(network_name, network_name_fn, "getnetbyname_r");
    LOAD(network_addr, network_addr_fn, "getnetbyaddr_r");
    LOAD(network_next, network_next_fn, "getnetent_r");
    LOAD(service_set, control_fn, "setservent");
    LOAD(service_end, control_fn, "endservent");
    LOAD(host_set, control_fn, "sethostent");
    LOAD(host_end, control_fn, "endhostent");
    LOAD(network_set, control_fn, "setnetent");
    LOAD(network_end, control_fn, "endnetent");
#undef LOAD
    if (strcmp(argv[1], "full") == 0) {
        lookups();
        missing();
        enumeration(0);
        enumeration(0);
    } else if (strcmp(argv[1], "empty") == 0) {
        missing();
        enumeration(1);
    } else {
        require(strcmp(argv[1], "failure") == 0, "known mode");
        failures();
    }
    printf("{\"mode\":\"%s\",\"pointer_bytes\":%zu,\"host_enum_nodata_skips\":%u,"
           "\"stock_database_oracle\":\"passed\"}\n", argv[1], sizeof(void *), host_nodata_skips);
    dlclose(library);
    return 0;
}
