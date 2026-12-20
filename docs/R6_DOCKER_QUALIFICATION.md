# R6 Docker Qualification

Date: 2026-10-07. Tested daemon source: `91ee680`, Go 1.26.3, Linux/amd64.

**Historical evidence only.** This record does not certify current HEAD or
supply a checkout-reproducible CI gate. Current architecture, remediation and
qualification boundaries are maintained in
[REFACTORING.md](REFACTORING.md#f6--p1-offline-checks-do-not-close-release-qualification).
The newer [LQ08 container controls](LINUX_QUERY_PROTOCOL_DESIGN.md#721-lq082-container-deployment-rehearsals)
are maintained offline fixtures, not a rerun of this live-directory record.

The designated `eu.example.com` AD domain was accessed read-only using the project keytab. The principal was selected from entries matching that realm, preferring the machine principal, following the existing read-only interoperability test. Parsed temporary key copies were erased. Neither account/password/SPN mutations nor credential rotation were performed.

## Isolation

The cached `gokrb5-samba-ad:latest` image is Fedora 44. Its normal entrypoint was overridden; no Samba AD service was started. Containers used Docker bridge networking, explicit corporate DNS and no published ports. Keytab and CA bundle mounts were read-only. Database, runtime socket and ownership journal were container-local. Only container configuration files were changed. Active host dnsmasq, NetworkManager and SSH services were not stopped or reconfigured. Readable host resolver/SSH configuration checksums matched before and after. Qualification containers were removed.

## Passed Checks

- Real daemon startup bound DNS UDP/TCP on port 53 and Kerberos UDP/TCP on port 88 inside the container, completed certificate-verified StartTLS/GSSAPI and RootDSE probing, and accepted production Unix socket requests.
- A valid `ldap.disable_read_hedge` change with SIGHUP published a replacement generation; subsequent PING and DOMAIN_NAME requests succeeded.
- An invalid configuration with an unknown key was rejected while requests continued on the retained generation.
- Explicit resolver/Kerberos ownership wrote a regular container-local resolver and owned Kerberos include. Clean termination restored exact administrator resolver bytes and removed the owned include.
- SIGKILL followed by daemon restart recovered the ownership journal. Subsequent clean termination restored the original baseline and removed the include.
- A simulated external administrator resolver edit was preserved on shutdown, with the ownership journal retained for resolution.
- A separate root/no-network container exercised the real Docker bind-mounted `/etc/resolv.conf`: attempted atomic replacement failed and original bytes remained unchanged.
- Earlier root ownership fixtures passed 20 shuffled race repetitions in transient mount/network namespaces.

The original executable helpers were local Git-ignored artifacts under
`test/live/r6-docker/`, not shipped source or reproducible checkout links.
Their historical runner accepted `ADBIND_LIVE_PRINCIPAL`, which had to match
the designated keytab, built static binaries and removed its owned containers.
A new live run requires a separately reviewed maintained harness, exact
fixtures/provenance and explicit target authorization; do not depend on these
untracked historical helper paths.

## Remaining Limits

The cached image has no SSH server and systemctl reports `offline`. Actual `sshd -t`, effective SSH include precedence and `systemctl reload ssh.service` activation/rollback were therefore not qualified. No host service bus or privileged host cgroup mount was exposed as a workaround. Use a disposable systemd-capable deployment environment for that gate.

The crash test restarted the daemon within its container, not the container/kernel or physical host; the journal lived in container tmpfs. It does not prove persistence through container recreation, power loss or production-filesystem failure. Positive resolver ownership used a plain container-local file, not active host resolver integration or NetworkManager/systemd-resolved APIs.

Requests were checked across transitions; continuous-load latency, NSS/PAM password parity, actual live DNS/DC-IP mutation and cross-realm reload were not measured. Existing R0.3/R5 foreign-certificate, account-mutation/parity and ticket-lifetime blockers remain unchanged. These results qualify the listed R6 scenarios, not every platform or live release gate.