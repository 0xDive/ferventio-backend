# Architecture

Ferventio Backend is a single Go service for the Android and iOS clients. PostgreSQL is the only production persistence layer. The production composition root constructs concrete adapters; the application orchestrates capabilities through domain ports. A modular monolith is the current target: introduce new package boundaries only when they hide complexity and have a stable contract.

## Package and ownership map

| Package | Responsibility and entry points | Internal dependencies |
| --- | --- | --- |
| `cmd/ferventio-backend` | Load config, open PostgreSQL, construct push sender and application, manage HTTP and worker lifetime | application, config, push, postgres |
| `cmd/ferventio-migrate-json` | Explicit one-time import of legacy data through PostgreSQL | config, postgres |
| `cmd/vapid` | Generate VAPID keys | none |
| `internal/domain` | Shared models, errors, repository interfaces, notification routing/preferences, settings revision policy, retry policy and audit normalization; no I/O | none |
| `internal/config` | Environment and dotenv resolution, validation and defaults | none |
| `internal/security` | Credential hashing, secret comparison, AES-GCM construction, purpose-bound encryption and outbound HTTPS safety | domain |
| `internal/application` | HTTP handlers, Twitch transport adapters, capability composition, rate limiting, worker coordination | config, domain, security, eventinbox, eventprocessor, delivery, pushsocket, settingssync, twitchoauth |
| `internal/application/eventinbox` | Durable EventSub ingestion, local queue/reservations, worker and retry lifecycle | domain |
| `internal/application/eventprocessor` | Channel-state observation/commit, notification fanout and retry-safe event identity | domain, private keylock |
| `internal/application/delivery` | Durable notification enqueue, transport dispatch, acknowledgement, periodic flush and local installation serialization | domain, security, private keylock |
| `internal/application/pushsocket` | Embedded WebSocket protocol, pre-auth capacity, active connection lifecycle and socket transport | domain, security |
| `internal/application/settingssync` | Backup validation, settings use cases, history projection, success audit | domain |
| `internal/application/twitchoauth` | Twitch code exchange, token validation/lease/refresh/revoke, moderated-channel lookup and cache | config, domain, security |
| `internal/application/internal/keylock` | Process-local keyed serialization with idle entry reclamation | none |
| `internal/push` | FCM, APNs and UnifiedPush/Web Push adapters | config, domain, security |
| `internal/storage/postgres` | Durable repository implementations, transactions, migrations, legacy import | config, domain, security |
| `internal/storage/memory` | Isolated test adapters, never a production fallback | config, domain, security |

The table shows direct package relationships, not every allowed edge. The machine-readable policy in [check-imports.go](../scripts/architecture/check-imports.go) is authoritative for allowed imports. The CI and local architecture entry point is [check-package-boundaries.sh](../scripts/architecture/check-package-boundaries.sh); it parses Go source (including build-tagged files), distinguishes production from tests, rejects internal dot imports and direct canonical re-exports in production application/storage packages, and retains the SQL and Compose checks. The architecture gate also requires the Docker builder Go version to match the explicit go.mod toolchain directive. The Go compiler rejects package cycles. Cross-group edges must not be added without an explicit policy decision. Nested capability groups are resolved by the most specific package prefix; Capability packages may not import their parent application package or each other. Server composes them through explicit ports and callbacks. The private keylock primitive is shared only by delivery and eventprocessor. Test-only memory imports are allowed in application, eventinbox, eventprocessor, delivery, settingssync, twitchoauth, PostgreSQL contract tests and the backend command's tests.

Production construction is `application.New(application.Dependencies{...})` with concrete repositories supplied by the caller. Focused application tests use `newTestServer` in a `_test.go` file. The application must never open or select a concrete repository. In-memory test fixtures are constructed with `New*Store` and do not accept filesystem paths. Compile-time assertions on all repository implementations supplement the package dependency checks.

## Application capabilities and state ownership

| Capability / state | Authority | Application entry points and lifetime |
| --- | --- | --- |
| OAuth credentials, pending state, handoffs, sessions, device/account revocation | domain auth models and ports; PostgreSQL auth tables | `auth_handlers.go` coordinates mobile sessions and revocation; `application/twitchoauth` owns external token lifecycle and process-local refresh serialization |
| Registration and per-channel notification rules/mutes | `domain/notification_preferences.go`, `domain/notification_rules.go`; PostgreSQL registrations | HTTP registration adapter and both EventSub subscription planners use the domain policy |
| EventSub inbox and local scheduling | PostgreSQL `EventSubInboxRepository`; domain retry policy | `application/eventinbox`: queue, in-flight reservations, workers, durable completion/failure; webhook and user chat ingress share Accept |
| EventSub notification routing and channel state | domain routing policy; PostgreSQL `ChannelNotificationStateRepository` | `application/eventprocessor` observes channel state, fans out durable notifications and commits state only after successful fanout; user-chat manager owns its transport sessions |
| Notification delivery and acknowledgements | PostgreSQL `NotificationDeliveryRepository`; domain retry policy | `application/delivery` owns enqueue/flush/ACK and ref-counted installation locks; existing shared retention cleanup runs with delivery worker |
| Embedded WebSocket protocol and active connections | `application/pushsocket` | connection registry, framing, pre-auth slots and heartbeat; HTTP adapter supplies registration authentication and rate-limit policy |
| External push transport | push sender implementations | FCM, APNs, UnifiedPush; provider clients and APNs provider token cache live in process |
| Settings snapshots and revision history | domain revision plan and PostgreSQL settings repository | `application/settingssync` validates backups and owns use cases; `sync_handlers.go` maps authenticated HTTP requests/responses |
| Audit events | PostgreSQL audit repository; domain text normalization | Application emits structured audit records; distinct from process logs |
| Rate limits | config defaults; process-local limiter | `rate_limit.go`; token buckets and trusted proxy interpretation |
| Twitch metadata | Twitch API; process-local client/cache | `twitch_metadata.go` |
| Deployment config and secrets | `internal/config`, with documented environment interface | Loaded at startup; example file and Compose are deployment inputs, not alternate business-rule implementations |

The memory adapters simulate repository behavior for tests; they are not another authority for durable state. The shared [repository contract tests](../internal/storage/postgres/repository_contract_test.go) exercise both implementations through the same domain interfaces, covering registration and settings as well as delivery/EventSub retry, auth sessions and device revocation, channel state, and audit. Coverage is not exhaustive. Registration snapshots are detached from stored mutable state and redact secrets. A settings put with the current content hash is idempotent after revision validation; restore creates a new revision, even if the restored content is already current. The legacy JSON import is a real compatibility contract, not an active storage backend. Its versioned file envelopes are private to `legacy_import.go`; runtime memory state has no file version or persistence API. Historical JSON key fixtures verify the decoding boundary.

## Notification policy and EventSub lifecycle

Notification preferences are normalized before authorization/persistence. Unknown rule names and legacy empty global configuration remain supported; an explicitly present empty per-channel override disables notifications. Subscription planning checks configured rules, whereas delivery evaluates mute expiry at an explicit instant. Webhook and WebSocket ingress converge on the same inbox; notification mapping is pure domain logic.

The inbox owns the bounded queue and local reservations, accepts an explicit repository port, and invokes the eventprocessor. The processor serializes updates per channel using the private keylock, does not mutate the stored event envelope, and advances channel state only when every matched notification has been durably enqueued. A failed fanout or registration read retains the previous state for retry. This does not resolve out-of-order channel updates across events. It acknowledges successful persistence independently of local queue capacity, honors persisted availability/expiry, and retains reservations through completion/failure writes. This is process-local coordination, not distributed claiming or an exactly-once guarantee. The canonical `Registration.AuthorizedEventSubChannel` gate is shared by the webhook planner and routing. A recipient must track the channel; restricted moderation events require a bound user and verified moderator membership, and restricted reward/subscription webhook events require broadcaster identity. The public chat-notification behavior remains unchanged. This gate relies on the persisted role snapshot; live role freshness, queued notification revalidation and multi-moderator deduplication are separate problems.

## Delivery and socket capabilities

The delivery dispatcher persists before sending, owns the existing notification TTL and retry orchestration, and serializes flushes by installation. Idle lock entries are reclaimed. The socket adapter handles the wire protocol and active connections but depends on a small delivery lifecycle interface rather than a database or dispatcher package. Server injects the shared registration authentication/rate-limit and audit policies. Acknowledged/dead records are not reopened by late transport completion or failure; late ACK remains accepted. The existing embedded-socket protocol version and JSON messages are unchanged.

## OAuth client boundary

The twitchoauth client consumes only `CredentialRefreshRepository` for the external token lifecycle. Creation and handoff remain separate auth use cases. Refresh and revalidation update an existing credential with matching ID, client ID and user ID; missing or changed identity returns the existing not-found sentinel. A refresh completing after local revocation cannot recreate that row. This does not guarantee atomic Twitch-side revocation or protect all concurrent cross-process refresh/revoke races. The existing per-credential serialization and moderator lookup/cache policy are retained.

## Settings use cases and failure semantics

Settings sync validates the backup envelope in the capability module and returns typed client validation errors. The domain revision planner runs inside each adapter's existing user lock/transaction. Conflict checks precede idempotency; restore always creates a revision; PostgreSQL PUT and restore share one live insert/retention path. Returned snapshots detach mutable payloads. History exposes metadata only; the established backup format and successful HTTP responses are preserved.

Registration listing and settings reads explicitly return errors. An unreadable registration snapshot must not be used as an empty desired subscription set, successful event fanout, or a partial destructive account-revocation plan. Webhook reconciliation returns 503 for registration-read failure; background reconciliation skips the cycle; inbox processing retries. A settings read failure returns 500 rather than 204/empty history. This does not make cross-store revocation atomic. Inbox, seen-state, delivery and audit reads also propagate infrastructure errors. Admin inbox/delivery/audit routes return 503 for unreadable storage instead of empty success. Background scans log failures and skip rather than treat them as empty; manual retry remains accepted once its durable reset succeeds, even if immediate scheduling fails. Delivery logs failed send-state, acknowledgement and cleanup writes. Provider ACK success audit requires the durable ACK to succeed. A provider may accept a notification before a database failure, so this is not an exactly-once guarantee.

## PostgreSQL and external contracts

SQL migrations live in `internal/storage/postgres/migrations` and are embedded into the binary. With `DATABASE_MIGRATE=true`, startup applies unapplied `.up.sql` files in lexical order while holding a PostgreSQL advisory lock. Applied filenames are recorded in `schema_migrations`. Never modify a migration that may have been deployed; add a new numbered migration.

PostgreSQL owns durable OAuth state, push registrations, EventSub inbox/deduplication, deliveries, audit records and settings snapshots. Domain retry policy is bound as an array to atomic SQL updates instead of recomputing backoff in SQL. Registration and session conflicts enforce device binding in the write statement, including concurrent first inserts; pre-existing binding checks retain constant-time comparison. Successful database operations return nil and real errors remain wrapped. Cross-artifact/global auth coordination and cross-store revocation still need dedicated review.

The HTTP API is versioned under `/v1`. Service semantic versions do not renumber the API route automatically. `/healthz` is process liveness; `/readyz` includes PostgreSQL readiness. Android and iOS release independently; breaking changes require a versioned route or coordinated client/server release. Preserve JSON field names, status codes, auth and revocation semantics, websocket protocol, retry behavior, environment keys and legacy import format during mechanical refactors.

## Scaling and operations

Database uniqueness constraints protect durable deduplication and settings revisions, but rate limiting and reconciliation coordination remain process-local. Use one replica during the beta. Horizontal scaling, auth-key rotation and breaking data migrations are separate product/operational decisions. See [operations.md](operations.md).

For governance history, reviewed deviations and the next work packages, see [architecture-convergence.md](architecture-convergence.md). Decisions are recorded in [ADR 0001](adr/0001-explicit-adapters-and-canonical-primitives.md), [ADR 0002](adr/0002-canonical-domain-and-repository-contracts.md), [ADR 0003](adr/0003-atomic-repository-policy-and-legacy-boundary.md), [ADR 0004](adr/0004-notification-policy-and-eventinbox.md), [ADR 0005](adr/0005-delivery-socket-and-recipient-authorization.md), [ADR 0006](adr/0006-settings-and-event-processor-contracts.md), and [ADR 0007](adr/0007-oauth-and-durable-error-contracts.md).
