# DNS subsystem diagnostic

`adctl dnsdiag live-test` checks how the DNS resolver's routes change as domain
controllers are configured. It makes live SRV queries, but does not bind to
LDAP, acquire Kerberos tickets, or write to Active Directory.

```bash
go build -o bin/adctl ./cmd/adctl
./bin/adctl dnsdiag live-test \
  --config config.yaml \
  --all-dc 192.0.2.10,192.0.2.11
```

The shared YAML configuration must be a regular file no larger than 1 MiB
and declare `domain.dns_domain`. The diagnostic validates it before loading
the system DNS server list or sending any DNS queries, without
auto-discovering the domain or loading runtime credentials.

## Options

| Flag | Purpose |
|---|---|
| `-c`, `--config` | Configuration file (default `config.yaml`) |
| `--bootstrap-dns` | Override the system DNS server list |
| `--all-dc` | Required joined-domain DNS servers |
| `--pref-dc` | Optional site-local server metadata |
| `--trust-dom` | Optional trusted domain, distinct from the joined domain |
| `--trust-dom-all-dc` | Required with `--trust-dom`: trusted-domain DNS servers |
| `--dc-delay-ms` | Earliest start of stage 2 after bootstrap (default 1000 ms) |
| `--pref-dc-delay-ms` | Earliest start of stage 3 after bootstrap (default 3000 ms) |
| `--trust-dom-delay-ms` | Earliest start of stage 4 after bootstrap (default 2000 ms) |

Server flags take comma-separated IP literals, optionally with ports
(`192.0.2.53:5353`, `[2001:db8::53]:5353`). The default port is 53. Hostnames
are not accepted because resolving them would introduce an unconfigured DNS
lookup. If no usable system servers are available, supply `--bootstrap-dns`
with servers authorized to receive your directory names. The diagnostic never
substitutes a public resolver. System discovery uses `/etc/resolv.conf` on Unix
and native adapter discovery on Windows.

## Stages and exit status

1. **Bootstrap:** Query joined-domain LDAP SRV records using bootstrap servers.
2. **Domain DC discovery:** Install the joined-domain route and query LDAP SRV
   records again using that route.
3. **Site metadata** (optional): Set and verify site metadata, then query
   joined-domain Kerberos SRV records. Current DNS routing remains single-tier:
   this stage does not route queries to `--pref-dc` or add fallback servers.
4. **Before trusted-domain discovery** (optional): Query trusted-domain LDAP
   SRV records using bootstrap servers, or the joined-domain route if the
   trusted domain is a child of the joined domain.
5. **Trusted-domain discovery** (optional): Install the trusted-domain route
   at least 100 ms after stage 4 completes. Query with the new route and verify
   that the joined-domain route is unchanged.

Stages run in order even if their configured delays overlap. Each live lookup
has a 500 ms budget and uses a fresh resolver cache so an earlier answer cannot
mask a route change. A plan mismatch, failed or empty lookup, cancellation, or
failed output write ends the diagnostic with nonzero status. Success is
reported on stdout only after every enabled stage completes. Ctrl+C (and
SIGTERM on Unix) cancel waits and active DNS exchanges. On Linux, they also
interrupt stage headings, answer output, the final report, and ordinary
command errors blocked on an anonymous byte-stream pipe. If the command
is already canceled, an ordinary error is written only if it can make
immediate progress, so a signal message can still reach a writable stderr.
A canceled write can leave partial output; the command exits nonzero
without retrying or printing the output cancellation back to stderr,
which may be the same pipe. The pipe must be reopenable through
`/proc/self/fd`; there is no fallback to a blocking write.
Local file and OS configuration reads, and writes to other sinks (including
terminals, named FIFOs, and non-Linux output), are not interrupted.
Once cancellation has begun, prior signal handling is restored so a second
signal can terminate a stuck command if the previous disposition allows it.

## Offline regression tests

Run `go test ./internal/dnsdiag` without a directory or upstream DNS server. The
command tests use temporary configuration files, an injected system DNS list,
and private loopback peers. They check the exit code and output as well as which
peers receive queries. These tests do not qualify live DNS routes or native
system DNS discovery.
