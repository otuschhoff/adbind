# Go SDK design and migration history

The active work is in [REFACTORING.md](REFACTORING.md#ad-sdk-boundaries-and-consumer-status).
Use the [SDK guide](ad/README.md) for the public contract. This page preserves
old links; its section names are historical, not new commitments.

The [source-pinned SDK design](https://github.com/otuschhoff/adbind/blob/42488e7f248002e57246e5e504f31abef2d2b18f/GO_LIBRARY_DESIGN.md)
retains the complete design and qualification receipts. Most section
fragments below jump to the same section there; exceptions are linked directly.

## L2 Extract instance-owned discovery

Discovery and route health belong to instances, not process globals.

## L3 Extract credential and ticket ownership

Keep ticket sources and borrowed credential lifetime explicit.

## L4 Extract protected LDAP and directory reads

The SDK owns protected wire mechanics and AD-native reads; callers own policy.

## L5 Add the optional AD facade and real consumer examples

The facade assembles public SDK owners; use the SDK guide for current examples.

## L6 Complete application adoption and compatibility

Internal SDK adoption does not replace daemon wire/config compatibility gates.

## L7 Prove independent consumption and publishability

Qualify exact public versions without local replaces or private APIs.

## 10 Unified AD application composition

Application composition remains outside the SDK.

## Opsctl AD migration readiness 2026-11-13

This date labels the historical review, not current readiness. See the
[current consumer status](REFACTORING.md#ad-sdk-boundaries-and-consumer-status).

## Deferred mutation proposal not implemented

This heading referred to a broader proposal. It does not describe the
published bounded mutation surface; see the
[mutation guardrails](REFACTORING.md#mutation-guardrails).

## AD-aware DNS track

See the [current ownership and scope](REFACTORING.md#ad-aware-dns-track).

### D1-D5 implementation phases and acceptance

See the [original phase-specific criteria and receipts](https://github.com/otuschhoff/adbind/blob/42488e7f248002e57246e5e504f31abef2d2b18f/GO_LIBRARY_DESIGN.md#d1-d5-implementation-phases-and-acceptance).

### D5 Independent DNS qualification

Replacement-free offline qualification does not prove live deployment.

### Bounded defaults observability and ownership

Use the SDK guide for current defaults and the historical design for the
original DNS boundaries.
