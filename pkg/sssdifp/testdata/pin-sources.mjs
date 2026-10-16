// Run from the repository root. Original upstream bytes are retained, not regenerated.
import { readFile, writeFile, mkdir } from 'node:fs/promises';
import { createHash } from 'node:crypto';
const catalog = JSON.parse(await readFile('pkg/protocol/testdata/query_profiles/catalog.json'));
const paths = [
  'src/responder/ifp/ifp_iface/ifp_iface.xml',
  'src/responder/ifp/ifp_iface/ifp_iface.c',
  'src/responder/ifp/ifp_iface_nodes.c',
  'src/responder/ifp/ifp_users.c',
  'src/responder/ifp/ifp_groups.c',
  'src/responder/ifp/ifp_domains.c',
  'src/responder/ifp/ifpsrv.c',
  'src/responder/ifp/ifpsrv_util.c',
  'src/responder/ifp/ifp_private.h',
  'src/sbus/sbus_opath.c',
  'src/sbus/sbus_errors.c',
  'src/sbus/sbus_errors.h',
  'src/sbus/interface/sbus_properties.c',
  'src/sbus/interface/sbus_introspection.c',
  'src/db/sysdb_search.c',
  'src/lib/sifp/sss_sifp.h',
  'src/lib/sifp/sss_sifp.c',
  'src/lib/sifp/sss_sifp_dbus.c',
  'src/lib/sifp/sss_sifp_attrs.c',
  'src/lib/sifp/sss_sifp_parser.c',
  'src/lib/sifp/sss_sifp_common.c',
  'src/lib/sifp/sss_sifp_utils.c',
];
const sources = [];
for (const profile of catalog.profiles) {
  const { commit, version } = profile.sssd_source;
  const prior = sources.find(s => s.commit === commit);
  if (prior) { prior.profiles.push(profile.id); continue; }
  const source = { commit, version, profiles: [profile.id], files: [], upstream_absent: [] };
  await Promise.all(paths.map(async path => {
    const url = `https://raw.githubusercontent.com/SSSD/sssd/${commit}/${path}`;
    const response = await fetch(url);
    if (response.status === 404 && commit === '7116806484d141b0f6cb051883041b059b6ab29c' && path.startsWith('src/lib/sifp/')) {
      source.upstream_absent.push(path);
      return;
    }
    if (!response.ok) throw new Error(`${url}: ${response.status}`);
    const bytes = Buffer.from(await response.arrayBuffer());
    const local = `pkg/sssdifp/testdata/upstream/${commit}/${path}`;
    await mkdir(local.slice(0, local.lastIndexOf('/')), { recursive: true });
    await writeFile(local, bytes);
    source.files.push({
      path, url, sha256: createHash('sha256').update(bytes).digest('hex'),
      git_blob_sha1: createHash('sha1').update(`blob ${bytes.length}\0`).update(bytes).digest('hex'),
    });
  }));
  source.files.sort((a, b) => a.path.localeCompare(b.path));
  source.upstream_absent.sort();
  sources.push(source);
}
const receipt = {
  schema: 1,
  status: 'frozen-source-and-private-bus-qualification-not-production-support',
  scope: ['Users.FindByName', 'Users.FindByID', 'Groups.FindByName', 'Groups.FindByID',
    'public-identity-and-membership-properties', 'FindDomainByName', 'ListDomains'],
  excluded: ['user-group-list-filter-certificate-queries', 'arbitrary-extraAttributes',
    'backend-status-control', 'cache-mutation', 'host-bus-policy', 'live-directory-claims',
    'uniqueID-without-typed-verified-UUID', 'Group.groups-without-typed-nested-membership-inventory'],
  abi: {
    destination: 'org.freedesktop.sssd.infopipe',
    root: '/org/freedesktop/sssd/infopipe',
    path_composition: 'POSIX: /Users/<escaped-domain>/<uid>; /Groups/<escaped-domain>/<gid>; /Domains/<escaped-domain>',
    escape: 'ASCII alphanumeric unchanged; every other byte including underscore becomes _%02x; empty string becomes _',
    uniqueID: 'SYSDB_UUID (not SID); missing UUID returns ENOENT (sbus.Error.NotFound); GetAll skips ENOENT/EACCES/EPERM properties',
    group_membership: 'SYSDB_MEMBER direct ASQ members split by objectCategory into users/groups object paths; nested groups are not flattened',
    user_membership: 'initgroups results retain the user record first: its gidNumber yields the primary group, followed by supplementary groups; Group.users does not synthesize users sharing that primary GID',
    public_name: 'upstream ifp_format_name_attr formats according to domain fqnames; this qualification uses fully-qualified canonical name@domain output',
    original_uid_helper_discrepancy: 'sss_sifp_fetch_user_by_uid promotes uid_t to uint64_t and sends DBUS_TYPE_UINT64 (t), conflicting with original XML FindByID(u); preserve InvalidArgs negative control rather than widening ABI',
    domain_property_interface: 'org.freedesktop.sssd.infopipe.Domains',
    find_by_name: 's->o', find_by_id: 'u->o',
    list_domains: '->ao', find_domain_by_name: 's->o',
    supported_user_properties: {
      name: 's', uidNumber: 'u', gidNumber: 'u', gecos: 's', homeDirectory: 's',
      loginShell: 's', groups: 'ao', domain: 'o', domainname: 's',
    },
    supported_group_properties: { name: 's', gidNumber: 'u', users: 'ao' },
    supported_domain_properties: { name: 's' },
  },
  sources,
};
try {
  const previous = JSON.parse(await readFile('pkg/protocol/testdata/query_profiles/sssd_ifp_sources.json'));
  for (const key of ['stock_clients', 'independent_public_client', 'client_limitations']) {
    if (previous[key] !== undefined) receipt[key] = previous[key];
  }
} catch (error) {
  if (error.code !== 'ENOENT') throw error;
}
await writeFile('pkg/protocol/testdata/query_profiles/sssd_ifp_sources.json', JSON.stringify(receipt, null, 2) + '\n');
console.log(`Pinned ${sources.length} immutable source commits, ${paths.length} files each`);
