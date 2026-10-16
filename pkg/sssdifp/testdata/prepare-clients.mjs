import fs from 'node:fs';
import cp from 'node:child_process';
import crypto from 'node:crypto';
const session = process.env.ADBIND_SESSION_DIR || '/var/tmp/adbind-qualification/files';
const work = session + '/lq066-clients';
const inventory = JSON.parse(fs.readFileSync(session + '/lq04-clients/inventory.json'));
const hash = b => crypto.createHash('sha256').update(b).digest('hex');
fs.mkdirSync(work, { recursive: true });
fs.mkdirSync(work + '/go-work', { recursive: true });
const clients = [];
for (const tuple of inventory.tuples) {
  const id = tuple.id, dir = work + '/' + id;
  fs.mkdirSync(dir + '/root', { recursive: true });
  fs.mkdirSync(dir + '/packages', { recursive: true });
  const old = JSON.parse(fs.readFileSync(session + '/lq03/' + id + '/downloads.json')).receipts;
  const packages = [];
  if (id === 'ubuntu2204-amd64' || id === 'debian12-amd64' || id === 'debian12-i386') {
    const arch = id.endsWith('i386') ? 'i386' : 'amd64';
    const base = old.find(p => p.package === 'sssd-common' && p.url.endsWith(`_${arch}.deb`));
    packages.push(base.url.replace('sssd-common_', 'libsss-simpleifp0_'));
    const dhash = old.find(p => /^libdhash1/.test(p.package) && p.url.endsWith(`_${arch}.deb`));
    packages.push(dhash.url.replace(/libdhash1(?:t64)?_/, 'libdhash-dev_'));
  } else if (id === 'ubuntu2404-amd64' || id === 'debian13-amd64') {
    const base = id.startsWith('ubuntu')
      ? 'https://archive.ubuntu.com/ubuntu/pool/main/g/glib2.0/'
      : 'https://deb.debian.org/debian/pool/main/g/glib2.0/';
    const version = id.startsWith('ubuntu') ? '2.80.0-6ubuntu3.10' : '2.84.4-3~deb13u5';
    for (const name of ['libglib2.0-bin', 'libglib2.0-0t64']) {
      packages.push(`${base}${name}_${version}_amd64.deb`);
    }
  } else if (id.startsWith('leap')) {
    for (const name of ['glib2-tools', 'libgio-2_0-0', 'libglib-2_0-0', 'libgobject-2_0-0', 'libgmodule-2_0-0']) {
      packages.push(`https://download.opensuse.org/distribution/leap/16.0/repo/oss/x86_64/${name}-2.84.4-160000.5.1.x86_64.rpm`);
    }
    const dbus = old.find(p => p.package === 'libdbus-1-3');
    packages.push(dbus.url.replace('/libdbus-1-3-', '/dbus-1-'));
  }
  const receipts = [];
  for (const url of packages) {
    const response = await fetch(url);
    if (!response.ok) throw Error(`${url}: ${response.status}`);
    const bytes = Buffer.from(await response.arrayBuffer());
    const filename = decodeURIComponent(url.split('/').pop());
    fs.writeFileSync(dir + '/packages/' + filename, bytes);
    receipts.push({ url, filename, sha256: hash(bytes) });
    if (filename.endsWith('.deb')) {
      cp.execFileSync('dpkg-deb', ['-x', dir + '/packages/' + filename, dir + '/root']);
    } else {
      const tar = cp.execFileSync('sudo', ['-n', 'docker', 'run', '--rm', '--network', 'none', '--read-only',
        '--tmpfs', '/work:exec,mode=1777',
        '--mount', `type=bind,src=${dir}/packages,dst=/packages,readonly`,
        tuple.image_id, 'sh', '-c', `cd /work && rpm2cpio /packages/${filename} | cpio -id --quiet && tar -cf - usr`],
      { maxBuffer: 32 << 20 });
      cp.execFileSync('tar', ['-xf', '-', '-C', dir + '/root'], { input: tar });
    }
  }
  const probe = cp.execFileSync('sudo', ['-n', 'docker', 'run', '--rm', '--network', 'none', '--read-only',
    '--mount', `type=bind,src=${dir}/root,dst=/restored,readonly`, tuple.image_id, 'sh', '-c',
    'for d in /restored/usr/lib /restored/usr/lib64 /usr/lib64; do find "$d" -name "libsss_simpleifp.so*" -type f 2>/dev/null; done; for t in gdbus busctl dbus-daemon dbus-send; do command -v "$t" || :; test ! -x /restored/usr/bin/"$t" || echo /restored/usr/bin/"$t"; done'],
  { encoding: 'utf8' });
  fs.writeFileSync(dir + '/tools.log', probe);
  const module = probe.split('\n').find(line => line.includes('libsss_simpleifp.so') &&
    (!id.endsWith('i386') || line.includes('i386-linux-gnu'))) || '';
  const native = probe.split('\n').filter(line => /^\/.*(?:gdbus|busctl|dbus-daemon|dbus-send)$/.test(line));
  fs.mkdirSync(dir + '/work', { recursive: true });
  const catalog = JSON.parse(fs.readFileSync('pkg/protocol/testdata/query_profiles/catalog.json'));
  const commit = catalog.profiles.find(p => p.id === id).sssd_source.commit;
  const mount = [
    '--mount', `type=bind,src=${dir}/root,dst=/restored,readonly`,
    '--mount', `type=bind,src=${dir}/work,dst=/work`,
    '--mount', `type=bind,src=${process.cwd()}/pkg/sssdifp/testdata/sifp-client.c,dst=/client.c,readonly`,
    '--mount', `type=bind,src=${process.cwd()}/pkg/sssdifp/testdata/upstream/${commit}/src/lib/sifp,dst=/headers,readonly`,
  ];
  const libpath = '/restored/usr/lib/' + (id.endsWith('i386') ? 'i386' : 'x86_64') +
    '-linux-gnu:/restored/usr/lib64:/restored/usr/lib';
  const tools = native.filter(p => /(?:gdbus|busctl|dbus-send)$/.test(p));
  const shell = 'set -e; ' + (module ? `gcc ${id.endsWith('i386') ? '-m32' : ''} -std=c11 -Wall -Wextra -Werror ` +
    '-I/headers -I/restored/usr/include /client.c -ldl -o /work/sifp-client && file /work/sifp-client; ' : '') +
    (tools.length ? `ldd ${tools[0]}; ${tools[0]} ${tools[0].endsWith('gdbus') ? 'help' : '--help'} >/work/tool-help.log` +
      (tools[0].endsWith('dbus-send') ? ' || test "$?" = 1' : '') + '; ' : '') +
    (module ? `ldd ${module}; if DBUS_SYSTEM_BUS_ADDRESS=unix:path=/work/no-bus /work/sifp-client ${module} domains; then exit 1; else test $? = 91; fi` : 'true');
  // Fedora no longer ships the public simpleifp header; no library caller is built there.
  const actualMount = module ? mount : mount.slice(0, 6);
  const output = cp.execFileSync('sudo', ['-n', 'docker', 'run', '--rm', '--network', 'none', '--read-only',
    '--env', 'TMPDIR=/work', '--env', `LD_LIBRARY_PATH=${libpath}`, ...actualMount, tuple.image_id, 'sh', '-c', shell],
  { encoding: 'utf8', maxBuffer: 1 << 20 });
  fs.writeFileSync(dir + '/runtime-probe.log', output);
  const hashPaths = [...new Set([module, ...native, ...[...output.matchAll(/(?:=>\s+)?(\/[^\s()]+)\s+\(/g)].map(m => m[1])].filter(Boolean))];
  const hashes = cp.execFileSync('sudo', ['-n', 'docker', 'run', '--rm', '--network', 'none', '--read-only',
    ...actualMount, tuple.image_id, 'sha256sum', ...hashPaths], { encoding: 'utf8' });
  const libraries = hashes.trim().split('\n').map(line => ({ path: line.slice(66).trim(), sha256: line.slice(0, 64) }));
  const elf = module ? fs.readFileSync(dir + '/root' + module.slice('/restored'.length))[4] : 2;
  const callerHash = module ? hash(fs.readFileSync(dir + '/work/sifp-client')) : '';
  clients.push({ profile: id, image_id: tuple.image_id, elf_class: elf, module, native_tools: native,
    caller_sha256: callerHash, libraries, packages: receipts });
  console.log(id, module || 'public simpleifp not shipped in original tuple; stock GDBus', native.join(','));
}
fs.writeFileSync(work + '/inventory.json', JSON.stringify({ schema: 1, clients }, null, 2) + '\n');
const receiptPath = 'pkg/protocol/testdata/query_profiles/sssd_ifp_sources.json';
const sourceReceipt = JSON.parse(fs.readFileSync(receiptPath));
sourceReceipt.stock_clients = clients;
sourceReceipt.independent_public_client = {
  path: 'pkg/sssdifp/testdata/sifp-client.c',
  sha256: hash(fs.readFileSync('pkg/sssdifp/testdata/sifp-client.c')),
  build: 'gcc [-m32 on debian12-i386] -std=c11 -Wall -Wextra -Werror -I/pinned-public-header -I/restored/usr/include client.c -ldl',
  transport: 'genuine libsss_simpleifp DBUS_SYSTEM_BUS_ADDRESS points only at isolated private daemon',
};
sourceReceipt.client_limitations = [
  'Synthetic typed identity backend; no live directory or directory-authentication qualification',
  'No host bus, host policy installation, SSSD daemon, cache-control, or backend-control effects',
  'ELF32 libsss_simpleifp and ELF32 public-header caller measured on debian12-i386; service remains ELF64',
  'Other tuple clients are genuine installed/restored GDBus tools; no inferred availability of a public library',
];
fs.writeFileSync(receiptPath, JSON.stringify(sourceReceipt, null, 2) + '\n');
