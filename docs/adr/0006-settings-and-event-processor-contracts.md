# ADR 0006 — Settings and event processing contracts

Status: implemented on PR #31, pending final head CI and independent review.

## Context

Registration and settings repository reads logged database failures and returned empty results. This could delete desired EventSub subscriptions, complete an event without fanout, stop user-chat sessions, or present a missing backup/history during a database outage. An incomplete registration list could also be used for destructive account revocation. Channel notification state coordination remained on Server. PUT and restore duplicated settings SQL; memory and PostgreSQL repeated revision planning.

## Decision

- Registration listing and settings current/history reads return explicit errors, distinct from an empty successful result. All callers migrate in the same batch, including account revocation. Failed registration enumeration prevents any Twitch reconcile or destructive revoke, skips a background reconciliation cycle, and makes inbox processing retry instead of complete. HTTP settings reads and failed credential lookup return 500 on infrastructure failure; a genuinely missing current snapshot retains 204. Admin reconciliation returns 503 when the registration snapshot is unavailable. Error messages do not expose internal database details to clients.
- Extract eventprocessor as a capability that accepts a registration lister, narrow channel-state repository, enqueue callback, audit callback and logger. Preserve channel state initialization/unchanged behavior. Serialize per channel; keep previous state until durable fanout succeeds, copy computed routing flags rather than modify the stored envelope, and use one evaluation time for recipients. A retry preserves the event ID and relies on durable delivery deduplication. Reuse the reclaiming keyed lock from delivery in a private primitive; do not share lock instances or create global state.
- Domain owns settings revision planning and detached snapshot construction. Evaluate conflict before same-hash idempotency under each existing lock/transaction. Restore creates a revision even when content is unchanged. PostgreSQL PUT/restore use a single live insert/retention helper, with no change to legacy import SQL or migrations.
- Extract settingssync use cases: backup envelope validation, client validation error identity, revision operations, metadata-only history and success audit. HTTP handlers keep request parsing, session/credential authorization and response mapping. No successful response shape or backup format version changes.
- Extend the AST policy to enforce one-way capability dependencies. Eventprocessor and settingssync cannot import the parent application or concrete stores; memory imports are test-only.

## Alternatives and limits

Treating a failed read as empty loses information at a trust boundary. Adding another fallback repository or retrying inside an adapter could conceal the failure. Propagating the error lets the owning capability choose retry, skip, or fail before side effects. Generic transaction frameworks or a new database/queue are not needed for this bounded migration.

Process-local serialization and durable delivery deduplication do not provide distributed exactly-once processing. Cross-event ordering, stale channel state on retries, account-wide cross-store transaction safety, remaining queue/audit read errors and failed delivery transitions need separate work. The stored moderator-role freshness and existing queued privileged deliveries remain separate security questions.

## Verification

Closed-pool integration tests verify real database read errors, HTTP fault injection verifies 500/503 rather than empty success and no remote reconciliation, and account-revoke tests verify no mutations or Twitch calls when enumeration fails. Processor tests cover initial/unchanged state, partial fanout, stable retry identity and unchanged input payload; keylock tests cover waiting callers and reclamation. Shared revision tests cover force, idempotency, conflicts, restore, retention and payload ownership. Settings use-case tests cover backup versions, typed validation, metadata-only history and audit. Full CI at `752fba2` (46643289810) passed; final head CI and independent review remain required.
