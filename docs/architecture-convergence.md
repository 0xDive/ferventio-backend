# Architecture convergence — progress and task pool

Baseline: `49396807fa7a5df8fc76cee0309e93c277893d7e` on main. The recent history includes settings sync v2 (#14), trust-boundary hardening, Firebase update (#23), and per-channel notification rules/mutes (#20). PostgreSQL and the one-time JSON migration are established constraints, not candidates for casual deletion.

This is an initial source-based inventory and a set of bounded, behavior-preserving proposals, not a claim that the entire system has been audited or converged. The [architecture map](architecture.md) is the place to maintain current module and state ownership. Keep this file as the execution ledger; do not copy business rules into it.

## Completed changes (implemented on the PR branch)

| Batch | Change | Evidence / verification |
| --- | --- | --- |
| A01 | Explicit production adapter injection, delete application memory forwarding layer and empty repositories file; migrate 15 constructor calls | `0ea2ff0`; original production command already supplied all adapters |
| A02 | Memory uses canonical security and config primitives; remove duplicate hashing, encryption, token generation and shallow methods | `a1f45c3`, formatting correction `41b01c3`; security primitive contract tests added |
| A03 | PostgreSQL directly references config/security/domain errors; delete unused and forwarding helpers | `8f3251e`; existing error identity and SQL unchanged |
| A04 | Application directly calls security and built-in min; delete unused auth-key and security helper files | `120e62b`; migrated production and test callers |
| A05 | Rate limiter uses config capacity/idle defaults exactly once; remove redundant fallback helpers | `8b4a148`; fallback and explicit-value regression test added |
| A06 | Replace textual Go import checks with an AST-based package graph policy; preserve SQL and Compose checks | `e3e515a`; two local fixture tests passed on Go 1.23.2; published blob hashes matched local tested sources |
| A07 | Run existing behavioral checks before mandatory vulnerability scan so a known security failure does not hide test results | `ad215cf`; no security gate disabled or made optional |
| A08 | Align CI and Docker Go toolchain; update vulnerable x/net and OpenTelemetry families | `3757568`, `678b18b`; x/net graph from Dependabot #29, Docker tag from #27, exact go mod tidy diff applied from Actions run 46426697892 |
| A09 | Migrate application production/test call sites and command wiring to explicit domain/config ownership; delete both alias files | `d9e3738` |
| A10 | Migrate all memory adapter domain aliases and remove the compatibility namespace | `07d7eba` |
| A11 | Replace PostgreSQL dot imports with explicit domain references | `3d8ba01`; method name correction `df6af11` |
| A12 | Extend AST policy to reject internal dot imports and direct canonical re-exports in production application/storage files | `a87edad`; fixture tests added |
| A13 | Shared registration/settings contract tests; detach memory registration state, validate JSON and preserve production restore semantics; consolidate PostgreSQL test setup | `5199f6c`, `df6af11`, `439ca31` |
| A14 | Add a fail-closed Go toolchain pin consistency check for go.mod and Dockerfile | `a75cca7`; four standalone shell fixtures passed (matching, mismatched, unpinned Docker tag, missing toolchain directive) |
| A15 | Upgrade Go patch release from 1.27.3 to 1.27.4 to address the last reported standard-library vulnerability | `cc9a513`; upstream Go tag and official Docker image tag verified; full CI 46429612948 succeeded |
| A16 | Share domain retry schedule and failure threshold across memory and SQL; saturate before indexing and test both adapters | `f106acd`, `95fc057`; delivery and EventSub retry contracts |
| A17 | Preserve nil and wrapped database errors; explicitly type retry timestamps; verify state save, dedup release and manual retry | `95fc057`; fixes exposed by PostgreSQL integration |
| A18 | Guard registration first-write conflict atomically; preserve binding hash and constant-time existing-binding check | `8355769`; deterministic concurrent same/different-secret tests |
| A19 | Rotate sessions with guarded atomic upsert rather than delete/insert; account for replacement in capacity | `14fbecd`; shared session contract and deterministic concurrent binding tests |
| A20 | Canonical AES-GCM construction and reject malformed stored nonces before Open | `014cef2`, `e6e2ca0`; malformed ciphertext/nonce tests |
| A21 | Remove ignored Open*Store paths and duplicate list methods; use explicit New*Store test fixtures | `aeb349d`; migrate callers and delete dummy file paths |
| A22 | Remove no-op persistence methods, dead rollbacks and flags; assert repository implementations at compile time | `e07f801` |
| A23 | Validate every memory device-revocation artifact before deleting any; preserve unrelated state | `cc32d63`; mixed-binding and valid-revoke contract tests |
| A24 | Canonical Unicode-aware audit normalization; memory ordering, retention and duplicate handling match PostgreSQL | `7a55e6a`; shared audit contract; full CI run 46435706742 succeeded |
| A25 | Move legacy file envelopes out of domain; memory owns runtime state without disk version fields; test historical JSON keys | `52f2cba`; real importer reads four fixture files, no SQL or wire format changes |

These batches are implemented on the PR branch. The latest fully verified code checkpoint before the legacy-envelope change is `7a55e6a`; final head CI and independent review are still required. Intentional behavior fixes are called out explicitly, rather than treated as mechanical moves. No deployed migration or HTTP route was changed. No production service was restarted or modified.

## Technology and deviation inventory

- Runtime/build: Go module and toolchain pin in go.mod, Dockerfile, Compose, Makefile, GitHub Actions. PostgreSQL via pgx; embedded SQL migrations and advisory locks. Keep one supported production database.
- Interfaces: net/http and JSON, native mobile OAuth, Twitch webhook and user WebSocket EventSub, FOSS socket delivery, optional FCM/APNs/UnifiedPush. These distinct external protocols are legitimate, not interchangeable duplicates.
- Concurrency: goroutines, channels, sync primitives, singleflight, SQL transactions and advisory locks. Classify state by durability before changing concurrency.
- Security: canonical internal/security helpers and internal/config auth-key decoding; admin token, device secrets, OAuth encryption, EventSub HMAC, outbound HTTPS restrictions. Do not equate different token types or change purpose-bound encryption.
- Observability: slog JSON, process health/readiness, audit repository. Audit history has different durability/privacy semantics from logs.
- Test/tooling: Go unit/race tests, PostgreSQL integration tests, gofmt/vet, module verification, secret scanning, govulncheck, Docker and Compose checks. UI/design-system review is not applicable in this backend; mobile contracts still require preservation.
- Remaining known deviations: broad application.Server orchestration and mixed repository interfaces; notification rule/routing ownership still requires caller and behavior inventory; read ports that can hide storage failures; global auth/cross-artifact coordination and process-local state limiting multi-replica operation. These are candidates, not automatic deletion mandates.

## Next independent work packages

Each package starts with a caller inventory and a behavior baseline. Migrate every real caller in the same commit, remove the replaced implementation, and add or strengthen regression checks. Mark done only after CI and independent review. Prefer focused commits over a repo-wide rename.

| ID / priority | Owner / scope | Work and acceptance |
| --- | --- | --- |
| G00 / P0 | Build/security | Verified: Go 1.27.4 (CI/Docker aligned), x/net 0.62.0 and OpenTelemetry 1.47.0. All functional checks and mandatory govulncheck passed at `4ff54bd` (46429612948), `cc32d63` (46435127732) and `7a55e6a` (46435706742). Existing Dependabot #27/#29 overlap these pins; coordinate rather than merge conflicting changes blindly. |
| G01 / P1 | application, domain, memory, postgres | Implemented: explicit domain/config/security references, deleted aliases and dot imports, AST regression rule, compile-time repository assertions. Verified by green checkpoints; independent review remains required. |
| G02 / P1 | domain, postgres, memory | Expanded: shared registration/settings, delivery retry, EventSub inbox/dedup, channel state, auth session and device-revocation, and audit contracts across both adapters. Remaining: exhaustive TTL/capacity edges, account revocation and cross-artifact concurrency, full legacy-import integration scenarios. Do not equate the current suite with exhaustive parity. |
| G03 / P1 | delivery repository | Implemented: domain owns bounded retry schedule and failure threshold; SQL indexes a bound array atomically, memory calls the same policy. Contracts cover high attempt counts, failure and manual retry; PostgreSQL timestamps are explicitly typed. Verified in green checkpoints. |
| G04 / P1 | application auth, security | Partially implemented: deterministic concurrent registration/session binding protection, canonical AES-GCM construction and malformed nonce rejection, validation-before-mutation for memory device revocation. Remaining: inventory account-wide revocation and global credential/orphan cleanup under concurrency, optional credential lookup capabilities and cross-store transactional boundaries. These require dedicated review; do not broaden semantics casually. |
| G05 / P1 | registration / EventSub / delivery | Map notification routing, per-channel rule precedence and mute expiry across webhook, user EventSub and transport paths; use characterization tests for real client payloads before unifying. |
| G06 / P1 | application / HTTP | Isolate stable use-case boundaries around auth, settings, EventSub and delivery, starting with tests. Keep HTTP parsing and response mapping outside domain logic. Split Server only when a deep capability can own its state and expose a smaller interface; no directory-only moves. |
| G07 / P2 | memory / legacy import | Implemented: removed ignored file arguments, duplicate methods and no-op persistence; test stores own runtime state; legacy import owns private envelopes with unchanged JSON tags and historical-key fixture tests. Keep the legacy command and real import format. Full import transaction/idempotency fixtures remain part of G02. |
| G08 / P2 | config / deployment | Partially implemented: Go toolchain/Docker pin guard. Inventory environment keys and defaults across config, example env, Dockerfile, Makefile and Compose. Add remaining drift checks; distinguish runtime defaults from deliberate deployment overrides. |
| G09 / P2 | errors / observability | Partially implemented: nil-preserving canonical PostgreSQL error wrapper and regression coverage. Remaining: inventory repository reads and error mapping, log/audit fields, retries and cancellation. Introduce explicit error propagation only with API and operation contracts; no indiscriminate error or logger wrapper. |
| G10 / decision | operations | Multi-replica coordination and auth encryption-key rotation require production and compatibility decisions; keep one replica and existing key format until a migration plan is approved. |

## Validation and stopping point

- Local clone/worktree was blocked by DNS; local Go 1.23.2 is below the project's toolchain. Changes are isolated in a remote Git branch with atomic commits instead. Local full-repository build and tests were not run.
- First-stage head `d892946` (run 46424340031) passed all functional steps, including unit/race, PostgreSQL integration, binaries, Docker and Compose; only govulncheck failed on existing dependency pins. No gate was disabled.
- Dependency update `678b18b` (run 46426949260) passed tidy/checksums, formatting, vet, unit/race, PostgreSQL integration, builds, Docker and Compose; its vulnerability scan was cancelled by the next branch update. The later green security checkpoints supersede this cancelled scan.
- The AST check caught a mechanical method-name qualification error (run 46427748189), fixed in `df6af11`. The formatting check reported one alignment issue in the new contract test (run 46428352131), fixed in `439ca31`. Both failures are recorded rather than treated as passing verification.
- Code head `439ca31` (run 46428566903) passed secret scan, architecture, tidy/verify, gofmt, vet, unit/race, PostgreSQL integration, binaries, Docker and Compose. The mandatory scanner reported one remaining reachable vulnerability (GO-2026-6859); Go 1.27.4 and its official alpine3.23 builder were verified upstream and pinned in `cc9a513`. Run 46429612948 at `4ff54bd` confirmed the fix: all CI steps including the mandatory scanner passed.
- New AST policy and its fixtures were run locally as a standalone standard-library Go package. The published blob IDs are `f8ec413b5e705f7eb4429d0d7a975a6faa180a87` and `f54e28538a35afe7155f27382b27f5beb69998b4`.
- Retry contract integration initially failed at `f106acd` (46432616277): ambiguous SQL timestamp types and nil wrapped as an error. Fixed by `95fc057`; run 46433223316 passed through the build steps before cancellation. The AES-GCM test formatting failure (46433965464) was corrected in `e6e2ca0`.
- Full CI at `cc32d63` (46435127732) passed including unit/race, PostgreSQL, binaries, Docker, Compose and govulncheck. Full CI at `7a55e6a` (46435706742) also passed after audit normalization. Legacy-envelope commit `52f2cba` has CI run 46436405371; final branch head must be checked separately.
- Diff self-review and CI are not independent human review. Keep the PR draft until the current head has complete CI and independent review. Further high-risk refactoring is blocked on a verified green baseline, especially SQL/API/auth semantics. A full file-by-file audit, call graph and contract coverage inventory remain open.
