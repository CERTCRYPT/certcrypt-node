# CHANGELOG

This node follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html). The
version covers the HTTP API in [`openapi/node.openapi.yaml`](openapi/node.openapi.yaml),
the environment the binary reads and the submission sets it produces.

Entries are one line per change: `type:scope: what changed`, where `type` is
`feature`, `bugfix`, `breaking`, `deprecation`, `security` or `docs`.

## 1.0.2

* bugfix:HTTP API: `GET /v1/emissions/unresolved` and `GET /v1/emissions/by-commitment/{independence_ref}` relay the issuance service's `Retry-After` when it answers 503 or 429, so the issuer's SDK waits as long as the service asked; every relayed `Retry-After`, `POST /v1/integrations/activate` included, is clamped to 1 to 900 seconds; `by-commitment` relays that 503 or 429 with `upstream_unavailable` instead of answering 502
* bugfix:Journal: a retention batch reads only the rows it can stamp or purge, through partial indexes, so its cost no longer grows with the size of the journal; on a journal of millions of records each batch used to walk the whole table to stamp rows that, once stamped, never return. The indexes are built once, the first time this version opens the journal
* feature:HTTP API: `GET /v1/operations/{operation_id}` coalesces its reads of the issuance service per issuer and upstream operation: concurrent reads of members of one submission set send one upstream request, and an answer that is not terminal (or a `429`/`503`) is reused for up to 2 seconds; a terminal answer is never reused; the node keeps up to 250,000 such answers (one per upstream operation in progress, not per member), and expiring or evicting them costs, on average, the same however many are kept

## 1.0.1

* bugfix:HTTP API: `GET /v1/operations/{operation_id}`, `GET /v1/emissions/by-commitment/{independence_ref}` and `GET /v1/emissions/unresolved` relay the issuance service's `403 integration_not_active` (the issuer's integration was deactivated, or its key regenerated and the new key not yet activated) instead of serving the local record, which kept the issuer waiting at `accepted`

## 1.0.0

* feature:HTTP API: `POST /v1/activate`, `POST /v1/issue`, `GET /v1/operations/{operation_id}`, `GET /v1/emissions/by-commitment/{independence_ref}`, `GET /v1/emissions/unresolved`, `GET /v1/outbox/dead` and `POST /v1/outbox/dead/{request_id}/redrive`, specified in `openapi/node.openapi.yaml`
* feature:Submission sets: commitments accumulated in a durable journal are closed into `submission-set/1` with its canonical Merkle construction, and submitted with retries and idempotency through a durable outbox
* feature:Contracts: one node serves one contract or several isolated contracts, with the same public semantics for equivalent inputs
* feature:Upgrades: two node processes can share one journal and outbox while one replaces the other; background delivery, domain binding and retention run in the one holding `<NODE_JOURNAL>.background.lock`
* security:Issuer authentication: every request carries an issuer proof bound to its challenge, host, method, path and body digest; a challenge is accepted once
* security:Foundation: the node starts only after verifying the signed system foundation of the configured system domain against the pinned root fingerprint
* docs:HTTP API: every operation in `openapi/node.openapi.yaml` carries request, parameter and response examples, checked against their schemas by the test suite
* feature:Protocol core: `crates/protocol-core/` carries the wire types, canonicalization, digests, Merkle rules, composite signatures and manifest resolution, held to the published conformance vectors
