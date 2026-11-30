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
| A15 | Upgrade Go patch release from 1.27.3 to 1.27.4 to address the last reported standard-library vulnerability | `cc9a513`; upstream Go tag and official Docker image tag verified; final scan pending |

These are implementation-complete batches, pending final CI and independent review. No deployed migration or HTTP route was changed. No production service was restarted or modified.

## Technology and deviation inventory

- Runtime/build: Go module and toolchain pin in go.mod, Dockerfile, Compose, Makefile, GitHub Actions. PostgreSQL via pgx; embedded SQL migrations and advisory locks. Keep one supported production database.
- Interfaces: net/http and JSON, native mobile OAuth, Twitch webhook and user WebSocket EventSub, FOSS socket delivery, optional FCM/APNs/UnifiedPush. These distinct external protocols are legitimate, not interchangeable duplicates.
- Concurrency: goroutines, channels, sync primitives, singleflight, SQL transactions and advisory locks. Classify state by durability before changing concurrency.
- Security: canonical internal/security helpers and internal/config auth-key decoding; admin token, device secrets, OAuth encryption, EventSub HMAC, outbound HTTPS restrictions. Do not equate different token types or change purpose-bound encryption.
- Observability: slog JSON, process health/readiness, audit repository. Audit history has different durability/privacy semantics from logs.
- Test/tooling: Go unit/race tests, PostgreSQL integration tests, gofmt/vet, module verification, secret scanning, govulncheck, Docker and Compose checks. UI/design-system review is not applicable in this backend; mobile contracts still require preservation.
- Remaining known deviations: old memory Open* path arguments and disk-state names; domain contains legacy persistence shapes; retry policy appears in Go and SQL; broad application.Server orchestration and mixed repository interfaces; read ports that can hide storage failures; process-local coordination limiting multi-replica operation. These are candidates, not automatic deletion mandates.

## Next independent work packages

Each package starts with a caller inventory and a behavior baseline. Migrate every real caller in the same commit, remove the replaced implementation, and add or strengthen regression checks. Mark done only after CI and independent review. Prefer focused commits over a repo-wide rename.

| ID / priority | Owner / scope | Work and acceptance |
| --- | --- | --- |
| G00 / P0 | Build/security | Implemented candidate: Go 1.27.4 (CI/Docker aligned), x/net 0.62.0 and OpenTelemetry 1.47.0. Actions generated go.sum and verified tidy/checksums. Run 46428566903 passed all functional steps and reduced 14 reachable vulnerabilities to one (GO-2026-6859 in Go 1.27.3; fixed in 1.27.4). Both Go pins updated to the verified release; final scan must be green. Existing Dependabot #27/#29 overlap this work; do not merge conflicting dependency versions blindly. |
| G01 / P1 | application, domain, memory, postgres | Implemented: domain/config alias layers deleted; all inspected caller references migrated; PostgreSQL dot imports removed and a narrow AST regression rule added. Functional CI at 439ca31 passed; final head CI and independent review remain required. |
| G02 / P1 | domain, postgres, memory | Partially implemented: shared registration and settings contract tests now cover snapshots, secret binding, revision conflicts, idempotency, invalid JSON, restore and history ordering. Memory registration and restore semantics aligned with existing PostgreSQL behavior; integration and race checks at 439ca31 passed. Extend shared tests to auth, deliveries, EventSub, audit, expiry, concurrency and capacity. |
| G03 / P1 | delivery repository | Compare SQL backoff in postgres_delivery.go with retryDelay in memory/delivery_store.go. The SQL currently caps after exponentiation/casting, whereas Go caps the exponent before calculation; review overflow at high sent-attempt counts. Compare nil failure handling, attempt indexing, expiry and separate delivery/EventSub limits. Preserve atomic SQL updates; introduce one policy source or a contract test proving equivalent semantics. Do not replace a transaction with an unsafe read-modify-write. |
| G04 / P1 | application auth, security | Inventory authorization and revocation paths and optional repository capabilities (including per-user credential lookup). Characterize errors, token binding, malformed encrypted input and concurrency before reducing interfaces. Review concurrent first-write registration binding with a deterministic regression test; the current SELECT-then-upsert path deserves a dedicated transaction/security review. Security behavior changes get separate tests and review. |
| G05 / P1 | registration / EventSub / delivery | Map notification routing, per-channel rule precedence and mute expiry across webhook, user EventSub and transport paths; use characterization tests for real client payloads before unifying. |
| G06 / P1 | application / HTTP | Isolate stable use-case boundaries around auth, settings, EventSub and delivery, starting with tests. Keep HTTP parsing and response mapping outside domain logic. Split Server only when a deep capability can own its state and expose a smaller interface; no directory-only moves. |
| G07 / P2 | memory / legacy import | Replace ignored test-only path arguments and unnecessary persist wrappers after contract coverage; separate import serialization from domain models where safe. Keep deployed import format and command until real users/contract are confirmed absent. |
| G08 / P2 | config / deployment | Partially implemented: Go toolchain/Docker pin guard. Inventory environment keys and defaults across config, example env, Dockerfile, Makefile and Compose. Add remaining drift checks; distinguish runtime defaults from deliberate deployment overrides. |
| G09 / P2 | errors / observability | Inventory repository reads and error mapping, log/audit fields, retries and cancellation. Introduce explicit error propagation only with API and operation contracts; no indiscriminate error or logger wrapper. |
| G10 / decision | operations | Multi-replica coordination and auth encryption-key rotation require production and compatibility decisions; keep one replica and existing key format until a migration plan is approved. |

## Validation and stopping point

- Local clone/worktree was blocked by DNS; local Go 1.23.2 is below the project's toolchain. Changes are isolated in a remote Git branch with atomic commits instead. Local full-repository build and tests were not run.
- First-stage head `d892946` (run 46424340031) passed all functional steps, including unit/race, PostgreSQL integration, binaries, Docker and Compose; only govulncheck failed on existing dependency pins. No gate was disabled.
- Dependency update `678b18b` (run 46426949260) passed tidy/checksums, formatting, vet, unit/race, PostgreSQL integration, builds, Docker and Compose; its vulnerability scan was cancelled by the next branch update. Final security status remains unverified.
- The AST check caught a mechanical method-name qualification error (run 46427748189), fixed in `df6af11`. The formatting check reported one alignment issue in the new contract test (run 46428352131), fixed in `439ca31`. Both failures are recorded rather than treated as passing verification.
- Code head `439ca31` (run 46428566903) passed secret scan, architecture, tidy/verify, gofmt, vet, unit/race, PostgreSQL integration, binaries, Docker and Compose. The mandatory scanner reported one remaining reachable vulnerability (GO-2026-6859); Go 1.27.4 and its official alpine3.23 builder were verified upstream and pinned in `cc9a513`. Final CI must confirm the fix.
- New AST policy and its fixtures were run locally as a standalone standard-library Go package. The published blob IDs are `f8ec413b5e705f7eb4429d0d7a975a6faa180a87` and `f54e28538a35afe7155f27382b27f5beb69998b4`.
- Diff self-review and CI are not independent human review. Keep the PR draft until the current head has complete CI and independent review. Further high-risk refactoring is blocked on a verified green baseline, especially SQL/API/auth semantics. A full file-by-file audit, call graph and contract coverage inventory remain open.
