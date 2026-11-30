# Architecture

Ferventio Backend is a single Go service for the Android and iOS clients. PostgreSQL is the only production persistence layer. The production composition root constructs concrete adapters; the application orchestrates capabilities through domain ports. A modular monolith is the current target: introduce new package boundaries only when they hide complexity and have a stable contract.

## Package and ownership map

| Package | Responsibility and entry points | Internal dependencies |
| --- | --- | --- |
| `cmd/ferventio-backend` | Load config, open PostgreSQL, construct push sender and application, manage HTTP and worker lifetime | application, config, push, postgres |
| `cmd/ferventio-migrate-json` | Explicit one-time import of legacy data through PostgreSQL | config, postgres |
| `cmd/vapid` | Generate VAPID keys | none |
| `internal/domain` | Shared models, errors, repository interfaces, retry schedule/failure threshold and audit normalization; no I/O | none |
| `internal/config` | Environment and dotenv resolution, validation and defaults | none |
| `internal/security` | Credential hashing, secret comparison, AES-GCM construction, purpose-bound encryption and outbound HTTPS safety | domain |
| `internal/application` | HTTP handlers, Twitch OAuth, EventSub, notifications, settings sync, rate limiting, worker coordination | config, domain, security |
| `internal/push` | FCM, APNs and UnifiedPush/Web Push adapters | config, domain, security |
| `internal/storage/postgres` | Durable repository implementations, transactions, migrations, legacy import | config, domain, security |
| `internal/storage/memory` | Isolated test adapters, never a production fallback | config, domain, security |

The table shows direct package relationships, not every allowed edge. The machine-readable policy in [check-imports.go](../scripts/architecture/check-imports.go) is authoritative for allowed imports. The CI and local architecture entry point is [check-package-boundaries.sh](../scripts/architecture/check-package-boundaries.sh); it parses Go source (including build-tagged files), distinguishes production from tests, rejects internal dot imports and direct canonical re-exports in production application/storage packages, and retains the SQL and Compose checks. The architecture gate also requires the Docker builder Go version to match the explicit go.mod toolchain directive. The Go compiler rejects package cycles. Cross-group edges must not be added without an explicit policy decision. Test-only memory imports are allowed in application, PostgreSQL contract tests and the backend command's tests.

Production construction is `application.New(application.Dependencies{...})` with concrete repositories supplied by the caller. Focused application tests use `newTestServer` in a `_test.go` file. The application must never open or select a concrete repository. In-memory test fixtures are constructed with `New*Store` and do not accept filesystem paths. Compile-time assertions on all repository implementations supplement the package dependency checks.

## Application capabilities and state ownership

| Capability / state | Authority | Application entry points and lifetime |
| --- | --- | --- |
| OAuth credentials, pending state, handoffs, sessions, device/account revocation | domain auth models and ports; PostgreSQL auth tables | `auth_handlers.go`, `twitch_oauth.go`; credential refresh coordination is process-local |
| Registration and per-channel notification rules/mutes | domain Registration; PostgreSQL registrations | `server.go`, `eventsub.go`, `user_chat_eventsub.go` |
| EventSub inbox, deduplication and channel notification state | PostgreSQL delivery repository; domain retry schedule and failure threshold | `eventsub.go`, `eventsub_subscriptions.go`, `user_chat_eventsub.go`; local queue, in-flight tracking, reconciliation signals and locks |
| Notification delivery and acknowledgements | PostgreSQL delivery records; domain retry schedule and failure threshold | `delivery_dispatch.go`, `push_socket.go`; active socket connections and flush locks live in process |
| External push transport | push sender implementations | FCM, APNs, UnifiedPush; provider clients and APNs provider token cache live in process |
| Settings snapshots and revision history | domain SettingsSyncSnapshot and PostgreSQL settings repository | `sync_handlers.go`; revision conflicts and restore |
| Audit events | PostgreSQL audit repository; domain text normalization | Application emits structured audit records; distinct from process logs |
| Rate limits | config defaults; process-local limiter | `rate_limit.go`; token buckets and trusted proxy interpretation |
| Twitch metadata | Twitch API; process-local client/cache | `twitch_metadata.go` |
| Deployment config and secrets | `internal/config`, with documented environment interface | Loaded at startup; example file and Compose are deployment inputs, not alternate business-rule implementations |

The memory adapters simulate repository behavior for tests; they are not another authority for durable state. The shared [repository contract tests](../internal/storage/postgres/repository_contract_test.go) exercise both implementations through the same domain interfaces, covering registration and settings as well as delivery/EventSub retry, auth sessions and device revocation, channel state, and audit. Coverage is not exhaustive. Registration snapshots are detached from stored mutable state and redact secrets. A settings put with the current content hash is idempotent after revision validation; restore creates a new revision, even if the restored content is already current. The legacy JSON import is a real compatibility contract, not an active storage backend. Its versioned file envelopes are private to `legacy_import.go`; runtime memory state has no file version or persistence API. Historical JSON key fixtures verify the decoding boundary.

## PostgreSQL and external contracts

SQL migrations live in `internal/storage/postgres/migrations` and are embedded into the binary. With `DATABASE_MIGRATE=true`, startup applies unapplied `.up.sql` files in lexical order while holding a PostgreSQL advisory lock. Applied filenames are recorded in `schema_migrations`. Never modify a migration that may have been deployed; add a new numbered migration.

PostgreSQL owns durable OAuth state, push registrations, EventSub inbox/deduplication, deliveries, audit records and settings snapshots. Domain retry policy is bound as an array to atomic SQL updates instead of recomputing backoff in SQL. Registration and session conflicts enforce device binding in the write statement, including concurrent first inserts; pre-existing binding checks retain constant-time comparison. Successful database operations return nil and real errors remain wrapped. Cross-artifact/global auth coordination and cross-store revocation still need dedicated review.

The HTTP API is versioned under `/v1`. Service semantic versions do not renumber the API route automatically. `/healthz` is process liveness; `/readyz` includes PostgreSQL readiness. Android and iOS release independently; breaking changes require a versioned route or coordinated client/server release. Preserve JSON field names, status codes, auth and revocation semantics, websocket protocol, retry behavior, environment keys and legacy import format during mechanical refactors.

## Scaling and operations

Database uniqueness constraints protect durable deduplication and settings revisions, but rate limiting and reconciliation coordination remain process-local. Use one replica during the beta. Horizontal scaling, auth-key rotation and breaking data migrations are separate product/operational decisions. See [operations.md](operations.md).

For governance history, reviewed deviations and the next work packages, see [architecture-convergence.md](architecture-convergence.md). Decisions are recorded in [ADR 0001](adr/0001-explicit-adapters-and-canonical-primitives.md) [ADR 0002](adr/0002-canonical-domain-and-repository-contracts.md), and [ADR 0003](adr/0003-atomic-repository-policy-and-legacy-boundary.md).
