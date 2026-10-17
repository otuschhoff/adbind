//go:build linux

package nslcdquery

const nslcdPublicClient = `
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <grp.h>
#include <gnu/libc-version.h>
#include <link.h>
#include <netdb.h>
#include <pwd.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "line=%d check=%s errno=%d\n", __LINE__, #c, errno); exit(1); } } while (0)
static char buf[65536];
static char tiny[1];
static int original_loaded;
static int module(struct dl_phdr_info *info, size_t size, void *data) {
  (void)size; (void)data;
  if (strstr(info->dlpi_name, "libnss_ldap.so.2")) {
    CHECK(!strncmp(info->dlpi_name, "/original/", 10));
    original_loaded++;
    printf("observed original module=%s\n", info->dlpi_name);
  }
  return 0;
}

static void alternate_primary(void) {
  gid_t gids[16];
  int n = 1;
  int rc = getgrouplist("alice", 999, gids, &n);
  printf("alternate-primary sizing: rc=%d required=%d expected=3\n", rc, n);
  CHECK(rc == -1 && n == 3);
  n = 16;
  rc = getgrouplist("alice", 999, gids, &n);
  int caller = 0, directory_primary = 0, extra = 0;
  for (int i = 0; i < n && i < 16; i++) {
    caller += gids[i] == 999;
    directory_primary += gids[i] == 21001;
    extra += gids[i] == 21002;
  }
  printf("alternate-primary full: rc=%d count=%d caller999=%d directory21001=%d extra21002=%d\n",
         rc, n, caller, directory_primary, extra);
  CHECK(rc == 3 && n == 3 && caller == 1 && directory_primary == 1 && extra == 1);
  printf("alternate caller primary: only caller-supplied skipgroup is excluded PASS\n");
}

static void passwd_group(void) {
  struct passwd pw, *p = NULL;
  struct group gr, *g = NULL;
  CHECK(getpwnam_r("alice", &pw, tiny, sizeof(tiny), &p) == ERANGE && !p);
  CHECK(!getpwnam_r("alice", &pw, buf, sizeof(buf), &p) && p && pw.pw_uid == 20001);
  CHECK(!strcmp(pw.pw_name, "alice@example.test") && pw.pw_gid == 21001);
  CHECK(!strcmp(pw.pw_passwd, "x") || !strcmp(pw.pw_passwd, "*") || !strcmp(pw.pw_passwd, "!"));
  CHECK(!strcmp(pw.pw_gecos, "Alice Example") && !strcmp(pw.pw_dir, "/home/alice") && !strcmp(pw.pw_shell, "/bin/bash"));
  CHECK(!getpwuid_r(20002, &pw, buf, sizeof(buf), &p) && p && pw.pw_uid == 20002);
  CHECK(!getpwnam_r("lq-files", &pw, buf, sizeof(buf), &p) && p && pw.pw_uid == 900001);
  CHECK(!getpwnam_r("lq-absent", &pw, buf, sizeof(buf), &p) && !p);
  CHECK(!getpwuid_r(998877, &pw, buf, sizeof(buf), &p) && !p);
  CHECK(getgrnam_r("extra", &gr, tiny, sizeof(tiny), &g) == ERANGE && !g);
  CHECK(!getgrnam_r("extra", &gr, buf, sizeof(buf), &g) && g && gr.gr_gid == 21002);
  CHECK(!strcmp(gr.gr_name, "extra@example.test"));
  CHECK(!strcmp(gr.gr_passwd, "x") || !strcmp(gr.gr_passwd, "*") || !strcmp(gr.gr_passwd, "!"));
  int members = 0, alice = 0, bob = 0;
  for (char **m = gr.gr_mem; *m; m++) {
    members++; alice += !strcmp(*m, "alice@example.test"); bob += !strcmp(*m, "bob@example.test");
  }
  CHECK(members == 2 && alice == 1 && bob == 1);
  CHECK(!getgrgid_r(21001, &gr, buf, sizeof(buf), &g) && g && gr.gr_gid == 21001);
  CHECK(!getgrnam_r("lq-files", &gr, buf, sizeof(buf), &g) && g && gr.gr_gid == 900001);
  CHECK(!getgrnam_r("lq-absent", &gr, buf, sizeof(buf), &g) && !g);
  CHECK(!getgrgid_r(998877, &gr, buf, sizeof(buf), &g) && !g);
  gid_t gids[16]; int n = 1;
  CHECK(getgrouplist("alice", 21001, gids, &n) == -1 && n == 2);
  n = 16;
  CHECK(getgrouplist("alice", 21001, gids, &n) == 2 && n == 2);
  CHECK((gids[0] == 21001 && gids[1] == 21002) || (gids[1] == 21001 && gids[0] == 21002));
  int users = 0, groups = 0, local = 0;
  setpwent();
  CHECK(getpwent_r(&pw, tiny, sizeof(tiny), &p) == ERANGE);
  while (!getpwent_r(&pw, buf, sizeof(buf), &p) && p) {
    users += pw.pw_uid < 90000; local += pw.pw_uid == 900001;
  }
  endpwent();
  CHECK(users == 262 && local == 1);
  local = 0;
  setgrent();
  CHECK(getgrent_r(&gr, tiny, sizeof(tiny), &g) == ERANGE);
  while (!getgrent_r(&gr, buf, sizeof(buf), &g) && g) {
    groups += gr.gr_gid < 90000; local += gr.gr_gid == 900001;
  }
  endgrent();
  CHECK(groups == 262 && local == 1);
  setpwent();
  CHECK(!getpwent_r(&pw, buf, sizeof(buf), &p) && p);
  endpwent();
  printf("passwd/group: keys, placeholders, ERANGE retry, 262-record enum EOF+files, reset, negative, fallback trap, primary/dedup/capacity PASS\n");
}

static void services(void) {
  struct servent s, *p = NULL;
  CHECK(getservbyname_r("lq-service", "tcp", &s, tiny, sizeof(tiny), &p) == ERANGE && !p);
  CHECK(!getservbyname_r("lq-service-alias", "tcp", &s, buf, sizeof(buf), &p) && p);
  CHECK(ntohs((uint16_t)s.s_port) == 4242 && !strcmp(s.s_proto, "tcp") && !strcmp(s.s_name, "lq-service"));
  CHECK(!strcmp(s.s_aliases[0], "lq-service-alias") && !s.s_aliases[1]);
  CHECK(!getservbyport_r(htons(4242), "udp", &s, buf, sizeof(buf), &p) && p && !strcmp(s.s_proto, "udp"));
  CHECK(!getservbyname_r("lq-service", NULL, &s, buf, sizeof(buf), &p) && p && ntohs((uint16_t)s.s_port) == 4242);
  CHECK(!getservbyname_r("lq-files-service", "tcp", &s, buf, sizeof(buf), &p) && p && ntohs((uint16_t)s.s_port) == 49001);
  int rc = getservbyname_r("lq-absent", "tcp", &s, buf, sizeof(buf), &p);
  CHECK((rc == 0 || rc == ENOENT) && !p);
  rc = getservbyport_r(htons(65000), "tcp", &s, buf, sizeof(buf), &p);
  CHECK((rc == 0 || rc == ENOENT) && !p);
  int count = 0;
  setservent(0);
  CHECK(getservent_r(&s, tiny, sizeof(tiny), &p) == ERANGE);
  while (!getservent_r(&s, buf, sizeof(buf), &p) && p)
    count += ntohs((uint16_t)s.s_port) == 4242 || ntohs((uint16_t)s.s_port) == 5353;
  endservent();
  CHECK(count == 3);
  printf("services: aliases, NULL protocol, tcp/udp, network-order libc ports, ERANGE enum, negatives, fallback PASS\n");
}

static void hosts(void) {
  struct hostent h, *p = NULL;
  int he = 0;
  CHECK(gethostbyname2_r("lq-host", AF_INET, &h, tiny, sizeof(tiny), &p, &he) == ERANGE && !p);
  CHECK(!gethostbyname2_r("lq-host-alias", AF_INET, &h, buf, sizeof(buf), &p, &he) && p);
  unsigned char v4[4], v6[16];
  CHECK(inet_pton(AF_INET, "192.0.2.17", v4) == 1);
  CHECK(inet_pton(AF_INET6, "2001:db8::17", v6) == 1);
  CHECK(h.h_addrtype == AF_INET && h.h_length == 4 && !memcmp(h.h_addr_list[0], v4, 4) && !h.h_addr_list[1]);
  CHECK(!strcmp(h.h_name, "lq-host") && !strcmp(h.h_aliases[0], "lq-host-alias"));
  CHECK(!gethostbyname2_r("lq-host", AF_INET6, &h, buf, sizeof(buf), &p, &he) && p);
  CHECK(h.h_addrtype == AF_INET6 && h.h_length == 16 && !memcmp(h.h_addr_list[0], v6, 16) && !h.h_addr_list[1]);
  CHECK(!gethostbyaddr_r(v4, 4, AF_INET, &h, buf, sizeof(buf), &p, &he) && p && !strcmp(h.h_name, "lq-host"));
  CHECK(!gethostbyaddr_r(v6, 16, AF_INET6, &h, buf, sizeof(buf), &p, &he) && p && !strcmp(h.h_name, "lq-host"));
  CHECK(!gethostbyname_r("lq-host", &h, buf, sizeof(buf), &p, &he) && p && h.h_addrtype == AF_INET);
  CHECK(!gethostbyname2_r("lq-ipv6-only", AF_INET6, &h, buf, sizeof(buf), &p, &he) && p);
  int rc = gethostbyname2_r("lq-ipv6-only", AF_INET, &h, buf, sizeof(buf), &p, &he);
  CHECK((rc == 0 || rc == ENOENT) && !p);
  CHECK(!gethostbyname2_r("lq-files-host", AF_INET, &h, buf, sizeof(buf), &p, &he) && p);
  rc = gethostbyname2_r("lq-absent", AF_INET, &h, buf, sizeof(buf), &p, &he);
  CHECK((rc == 0 || rc == ENOENT) && !p);
  unsigned char absent[4] = {198, 51, 100, 123};
  rc = gethostbyaddr_r(absent, 4, AF_INET, &h, buf, sizeof(buf), &p, &he);
  CHECK((rc == 0 || rc == ENOENT) && !p);
  int count = 0;
  sethostent(0);
  CHECK(gethostent_r(&h, tiny, sizeof(tiny), &p, &he) == ERANGE);
  while (!gethostent_r(&h, buf, sizeof(buf), &p, &he) && p) {
    CHECK(h.h_addrtype == AF_INET);
    count += ((unsigned char *)h.h_addr_list[0])[0] == 192;
  }
  endhostent();
  CHECK(count == 2);
  printf("hosts: AF_INET/AF_INET6, mixed-address filtering, v4/v6 reverse, v4-only enum, ERANGE, negative, files trap PASS\n");
}

static void networks(void) {
  struct netent n, *p = NULL;
  int he = 0;
  CHECK(getnetbyname_r("lq-network", &n, tiny, sizeof(tiny), &p, &he) == ERANGE && !p);
  CHECK(!getnetbyname_r("lq-net-alias", &n, buf, sizeof(buf), &p, &he) && p);
  CHECK(n.n_addrtype == AF_INET && n.n_net == UINT32_C(0xc0000200) && !strcmp(n.n_name, "lq-network"));
  CHECK(!strcmp(n.n_aliases[0], "lq-net-alias") && !n.n_aliases[1]);
  CHECK(!getnetbyaddr_r(UINT32_C(0xc0000200), AF_INET, &n, buf, sizeof(buf), &p, &he) && p && !strcmp(n.n_name, "lq-network"));
  CHECK(!getnetbyname_r("lq-files-network", &n, buf, sizeof(buf), &p, &he) && p);
  int rc = getnetbyname_r("lq-absent", &n, buf, sizeof(buf), &p, &he);
  CHECK((rc == 0 || rc == ENOENT) && !p);
  rc = getnetbyaddr_r(UINT32_C(0xcb006300), AF_INET, &n, buf, sizeof(buf), &p, &he);
  CHECK((rc == 0 || rc == ENOENT) && !p);
  int count = 0;
  setnetent(0);
  CHECK(getnetent_r(&n, tiny, sizeof(tiny), &p, &he) == ERANGE);
  while (!getnetent_r(&n, buf, sizeof(buf), &p, &he) && p)
    count += n.n_net == UINT32_C(0xc0000200) || n.n_net == UINT32_C(0xc6336400);
  endnetent();
  CHECK(count == 2);
  printf("networks: canonical/alias, host-order public n_net, byaddr, IPv4 enum, ERANGE, negative, files trap PASS\n");
}

static void netgroups(void) {
  char *h, *u, *d;
  CHECK(setnetgrent("normal"));
  int count = 0, wildcard = 0, literal = 0, host1 = 0, retries = 0;
  for (;;) {
    errno = 0;
    if (!getnetgrent_r(&h, &u, &d, tiny, sizeof(tiny))) {
      if (errno != ERANGE) break;
      retries++;
      CHECK(getnetgrent_r(&h, &u, &d, buf, sizeof(buf)));
    }
    count++; wildcard += !h && !u && !d;
    literal += h && !strcmp(h, "-") && u && !strcmp(u, "*") && d && !strcmp(d, "-");
    host1 += h && u && d && !strcmp(h, "host1") && !strcmp(u, "alice") && !strcmp(d, "example.test");
  }
  endnetgrent();
  CHECK(count == 3 && wildcard == 1 && literal == 1 && host1 == 1 && retries >= 1);
  CHECK(setnetgrent("nested")); count = 0;
  while (getnetgrent_r(&h, &u, &d, buf, sizeof(buf))) count++;
  endnetgrent(); CHECK(count == 4);
  CHECK(innetgr("strict", "host1", "alice", "example.test"));
  CHECK(!innetgr("strict", "wrong", "alice", "example.test"));
  CHECK(innetgr("normal", "anything", "anyone", "elsewhere"));
  CHECK(innetgr("literal", "-", "*", "-"));
  CHECK(!innetgr("literal", "host", "user", "domain"));
  CHECK(setnetgrent("empty"));
  CHECK(!getnetgrent_r(&h, &u, &d, buf, sizeof(buf)));
  endnetgrent();
  CHECK(!setnetgrent("lq-absent")); endnetgrent();
  printf("netgroups: ERANGE rewind, typed triples, wildcard/literal, nested projection, innetgr, empty/missing PASS\n");
}

static void unsuccessful(int optional_only) {
  struct passwd pw, *p = NULL;
  struct group gr, *g = NULL;
  struct servent s, *sp = NULL;
  struct hostent h, *hp = NULL;
  struct netent n, *np = NULL;
  int he = 0;
  if (!optional_only) {
    (void)getpwnam_r("alice", &pw, buf, sizeof(buf), &p); CHECK(!p);
    (void)getpwuid_r(20001, &pw, buf, sizeof(buf), &p); CHECK(!p);
    (void)getgrnam_r("extra", &gr, buf, sizeof(buf), &g); CHECK(!g);
    (void)getgrgid_r(21002, &gr, buf, sizeof(buf), &g); CHECK(!g);
  }
  (void)getservbyname_r("lq-service", "tcp", &s, buf, sizeof(buf), &sp); CHECK(!sp);
  (void)getservbyport_r(htons(4242), "tcp", &s, buf, sizeof(buf), &sp); CHECK(!sp);
  (void)gethostbyname2_r("lq-host", AF_INET, &h, buf, sizeof(buf), &hp, &he); CHECK(!hp);
  (void)gethostbyname2_r("lq-host", AF_INET6, &h, buf, sizeof(buf), &hp, &he); CHECK(!hp);
  (void)getnetbyname_r("lq-network", &n, buf, sizeof(buf), &np, &he); CHECK(!np);
  (void)getnetbyaddr_r(UINT32_C(0xc0000200), AF_INET, &n, buf, sizeof(buf), &np, &he); CHECK(!np);
  if (!optional_only) {
    setpwent(); (void)getpwent_r(&pw, buf, sizeof(buf), &p); CHECK(!p); endpwent();
    setgrent(); (void)getgrent_r(&gr, buf, sizeof(buf), &g); CHECK(!g); endgrent();
  }
  setservent(0); (void)getservent_r(&s, buf, sizeof(buf), &sp); CHECK(!sp); endservent();
  sethostent(0); (void)gethostent_r(&h, buf, sizeof(buf), &hp, &he); CHECK(!hp); endhostent();
  setnetent(0); (void)getnetent_r(&n, buf, sizeof(buf), &np, &he); CHECK(!np); endnetent();
  CHECK(!setnetgrent("normal")); endnetgrent();
  printf("provider-failure: all public families/enum expose no partial success (transport checked separately) PASS\n");
}

static void missing_final_failure(void) {
  struct passwd pw, *p = NULL;
  struct group gr, *g = NULL;
  struct servent s, *sp = NULL;
  struct hostent h, *hp = NULL;
  struct netent n, *np = NULL;
  int he = 0;
  unsigned char address[4] = {203, 0, 113, 201};
  (void)getpwnam_r("lq-files", &pw, buf, sizeof(buf), &p); CHECK(!p);
  (void)getpwuid_r(900001, &pw, buf, sizeof(buf), &p); CHECK(!p);
  (void)getgrnam_r("lq-files", &gr, buf, sizeof(buf), &g); CHECK(!g);
  (void)getgrgid_r(900001, &gr, buf, sizeof(buf), &g); CHECK(!g);
  (void)getservbyname_r("lq-files-service", "tcp", &s, buf, sizeof(buf), &sp); CHECK(!sp);
  (void)getservbyport_r(htons(49001), "tcp", &s, buf, sizeof(buf), &sp); CHECK(!sp);
  (void)gethostbyname2_r("lq-files-host", AF_INET, &h, buf, sizeof(buf), &hp, &he); CHECK(!hp);
  (void)gethostbyaddr_r(address, 4, AF_INET, &h, buf, sizeof(buf), &hp, &he); CHECK(!hp);
  (void)getnetbyname_r("lq-files-network", &n, buf, sizeof(buf), &np, &he); CHECK(!np);
  (void)getnetbyaddr_r(UINT32_C(0xcb007100), AF_INET, &n, buf, sizeof(buf), &np, &he); CHECK(!np);
  CHECK(!setnetgrent("lq-absent")); endnetgrent();
  gid_t gids[16]; int count = 16;
  CHECK(getgrouplist("lq-files", 999, gids, &count) == 1 && count == 1 && gids[0] == 999);
  printf("missing-lookup final borrow fence: files fallback traps suppressed; all 12 missing requests EOF-only PASS\n");
}

static void enum_checkpoint_failure(void) {
  struct passwd pw, *p = NULL;
  struct group gr, *g = NULL;
  setpwent();
  (void)getpwent_r(&pw, buf, sizeof(buf), &p);
  CHECK(!p);
  endpwent();
  setgrent();
  (void)getgrent_r(&gr, buf, sizeof(buf), &g);
  CHECK(!g);
  endgrent();
  printf("late enumeration checkpoint NotFound: passwd/group ALL unavailable, no files fallback or partial inventory PASS\n");
}

static void empty_enumeration(void) {
  struct passwd pw, *p = NULL;
  struct group gr, *g = NULL;
  int users = 0, groups = 0;
  setpwent();
  while (!getpwent_r(&pw, buf, sizeof(buf), &p) && p) {
    CHECK(pw.pw_uid >= 900000);
    users++;
  }
  endpwent();
  setgrent();
  while (!getgrent_r(&gr, buf, sizeof(buf), &g) && g) {
    CHECK(gr.gr_gid >= 900000);
    groups++;
  }
  endgrent();
  CHECK(users == 2 && groups == 2);
  printf("genuine empty complete inventory: passwd/group ALL END continues to both files records PASS\n");
}

int main(int argc, char **argv) {
  alarm(35);
  CHECK(argc == 2);
  const char *expected_libc = getenv("ADBIND_NSLCD_EXPECT_LIBC");
  CHECK(expected_libc && !strcmp(expected_libc, gnu_get_libc_version()));
  printf("original public libc caller pointer_bits=%zu libc=%s uid=%lu mode=%s\n", sizeof(void *) * 8, gnu_get_libc_version(), (unsigned long)getuid(), argv[1]);
  if (!strcmp(argv[1], "failure")) unsuccessful(0);
  else if (!strcmp(argv[1], "optional-failure")) unsuccessful(1);
  else if (!strcmp(argv[1], "alternate-primary")) alternate_primary();
  else if (!strcmp(argv[1], "missing-final-failure")) missing_final_failure();
  else if (!strcmp(argv[1], "enum-checkpoint-failure")) enum_checkpoint_failure();
  else if (!strcmp(argv[1], "empty-enum")) empty_enumeration();
  else {
    CHECK(!strcmp(argv[1], "full"));
    passwd_group(); services(); hosts(); networks(); netgroups();
  }
  dl_iterate_phdr(module, NULL);
  CHECK(original_loaded == 1);
  return 0;
}
`
