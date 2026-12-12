# ADR 0003 — Atomic repository policy and the legacy import boundary

Status: implemented on PR #31, pending final head CI and independent review.

## Context

The same delivery retry policy was implemented with Go and SQL exponentiation. The SQL expression could overflow before applying its cap. Tests also exposed ambiguous timestamp arithmetic and an error wrapper that returned a non-nil error for successful operations. Registration and auth session creation used a preliminary existence check, leaving concurrent first writes insufficiently protected by that check alone. In-memory adapters retained obsolete file-constructor arguments, persistence stubs and legacy serialization envelopes despite never opening files.

## Decision

- Domain owns the bounded delivery/EventSub retry schedule and failure threshold. Memory obtains its delay from that policy; PostgreSQL binds the schedule and indexes it in an atomic update. Preserve the existing failure threshold, capped schedule, expiry and successful-send semantics. Explicitly type SQL retry timestamps.
- Guard registration and session conflict updates on the existing device hash. Preserve the existing constant-time check for known bindings; the conflict predicate protects the case when neither concurrent transaction sees the other's first insert. Session replacement is a single guarded upsert, not a delete followed by an insert. Preserve device mismatch error identity and current capacity semantics, accounting for an existing session replacement.
- Security owns AES-GCM construction; reject malformed nonce lengths before decryption. Keep the same configured key and ciphertext format.
- Test memory adapters expose only their real constructors and repository operations. Remove no-op persistence, unreachable rollback and forwarding code. Validate all device revocation artifacts before mutation. Compile-time assertions enforce port implementation.
- Domain owns Unicode-aware audit text normalization for new records. Both adapters implement the durable ordering and duplicate-ID behavior; historical imports retain their existing audit semantics.
- The one-time legacy importer owns its private JSON file envelopes, with the same keys, filenames and record types. Memory owns lock-protected runtime state, not an emulated legacy disk format. Keep migration SQL, the import command, and mobile wire contracts intact.

## Alternatives

Keeping separate Go and SQL backoff formulae invites drift. Reading state into Go and writing it back would weaken atomicity. A SQL function or new schema migration is unnecessary when an array parameter expresses the bounded policy without duplicating it.

Retaining only a SELECT-before-write binding check does not serialize absent rows. Global advisory locking would serialize unrelated traffic or require a broader lock protocol; guarded conflict updates enforce the invariant at the relevant write without new schema or global locks.

Retaining the obsolete file-backed namespace obscures ownership. Removing the real importer would break an established compatibility contract. Isolate that contract instead; don't introduce a new generic serialization or repository framework.

## Verification and limits

Shared adapter contract suites cover registration, settings, retry and EventSub, channel state, sessions/device revocation and audit. PostgreSQL concurrency tests hold an uncommitted first insert and observe blocking before releasing it. Unit tests cover capped retry and malformed encryption input. Historical-key fixtures exercise the real legacy JSON reader. Full CI checkpoints `cc32d63` (46435127732) and `7a55e6a` (46435706742) passed, including govulncheck.

This is not a claim of exhaustive transaction safety. Account-level revocation, global credential cleanup, cross-store coordination, capacity/TTL extremes and full legacy import transaction/idempotency scenarios remain separate work. Multi-replica operation and encryption-key rotation require explicit operational decisions. No schema migration or external API version change is introduced.
