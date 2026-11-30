# Linux query protocol design and qualification history

The [central plan](REFACTORING.md#linux-query-contracts-and-qualification)
owns current refactoring work. Configure and operate profiles using the
[deployment guide](DEPLOYMENT_GUIDE.md); check the
[support catalog](LINUX_QUERY_SUPPORT.json) and
[protocol reference](https://github.com/otuschhoff/adbind/blob/42488e7f248002e57246e5e504f31abef2d2b18f/PROTOCOL_COMMANDS.md)
for supported operations.
The [source-pinned design](https://github.com/otuschhoff/adbind/blob/42488e7f248002e57246e5e504f31abef2d2b18f/LINUX_QUERY_PROTOCOL_DESIGN.md)
retains wire details and source-bound evidence. Append any section fragment
below to that URL to jump to the original detail. The headings are retained
for compatibility and do not imply host or native qualification.

## 7.3 Implemented LQ02 lifecycle boundary

Preserve bind vs. activation ownership, access control and bounded drain.

## 7.4 LQ03 native profile implementation

Do not treat synthetic protocol fixtures as certification of a native client.

## 7.9 LQ06.2 services hosts and networks

Check profile-specific data sources and response constraints in the guide.

## 7.10 LQ06.3 read-only SSSD automount queries

Keep map/key lookup and enumeration semantics distinct.

## 7.11 LQ06.4 SSSD SSH public key queries

Keep authorized source and key-record validation. See the
[original SSH key contract](https://github.com/otuschhoff/adbind/blob/42488e7f248002e57246e5e504f31abef2d2b18f/LINUX_QUERY_PROTOCOL_DESIGN.md#711-lq064-sssd-ssh-public-key-queries).

## 7.12 LQ06.5 read-only SSSD sudo rule queries

The profile serves rules; authorization and execution remain with the client.

## 7.13 LQ06.6 selected read-only SSSD InfoPipe

This is the supported subset, not a general SSSD service replacement.

## 7.14 LQ06.7 provisioned subordinate ID ranges

Use configured/provisioned ranges, not inferred defaults.

## 7.15 LQ06.8 exact certificate-to-user associations

Preserve complete exact matching and ambiguity rejection.

## 7.16 LQ06.9 explicit WINS and NetBIOS queries

Keep the configured WINS source and profile scope.

## 7.17 LQ07.1 NSCD deferred pending complete host NSS aggregation

Do not present a partial directory view as the host NSS aggregate.

## 7.18 LQ07.2 query-only nslcd

No authentication or write surface is implied.

## 7.19 LQ07.3 public systemd userdb

Preserve the separate socket and public record projection.

## 7.20 LQ08.1 offline capacity and reliability

See [capacity qualification](https://github.com/otuschhoff/adbind/blob/42488e7f248002e57246e5e504f31abef2d2b18f/R8_QUALIFICATION.md)
for fixture scope and limits.

## 7.21 LQ08.2 container deployment rehearsals

See [container qualification](https://github.com/otuschhoff/adbind/blob/42488e7f248002e57246e5e504f31abef2d2b18f/R6_DOCKER_QUALIFICATION.md)
for the rehearsed
flows and remaining native/release gates.
