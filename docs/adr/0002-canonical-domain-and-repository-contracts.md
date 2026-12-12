# ADR 0002 — Canonical domain ownership and production-defined repository semantics

Status: proposed in PR #31, pending full CI and independent review.

## Context

The repository still carried three internal forwarding namespaces and PostgreSQL dot imports after the first architecture batch. They obscured type and error ownership without providing behavior. The memory repository also diverged from durable storage: callers could mutate stored registration slices through input or returned snapshots; restoring an identical settings snapshot reused the put idempotency path rather than writing a new revision. Invalid JSON could be accepted by memory but not PostgreSQL.

## Alternatives

1. Keep the compatibility aliases and maintain independent memory behavior. This preserves historical source spellings but makes production/test contracts harder to reason about.
2. Build a generic repository framework or share transaction implementation. This risks leaking SQL and concurrency semantics into domain code.
3. Remove alias namespaces, use explicit package references, share tests through existing repository ports and align only the test adapter where production behavior is already established.

## Decision

Choose option 3. Domain owns models, repository interfaces and sentinel errors; config owns settings; security owns credential primitives. Production application and storage packages call canonical owners directly. Internal dot imports and direct top-level type/value re-exports from domain/config/security are rejected by the existing AST checker. The rule is deliberately narrow; it does not prohibit new named types or derived values.

Use PostgreSQL behavior as the existing durable contract. Registration reads return detached, redacted snapshots; writes take ownership of copied mutable data. Settings puts preserve revision conflicts and idempotent same-hash writes, validate new JSON, and restores append a revision even for identical content. The memory adapter shares one append-revision path for both operations, and only the put path has the idempotency check. PostgreSQL SQL, API routes, and wire formats are unchanged.

Run registration and settings contract cases against both existing implementations within the tagged PostgreSQL integration suite. Reuse the PostgreSQL connection fixture rather than introducing a new testing framework. Extend coverage by capability before merging transaction or retry logic.

## Consequences

The source of a domain concept is apparent at each call site. Existing Go compilation and the AST guard protect the package graph and prevent recurrence of the removed aliases. In-memory test behavior better reflects the durable service without adding a new production implementation. Independent review and full CI (including the vulnerability scan) remain mandatory.
