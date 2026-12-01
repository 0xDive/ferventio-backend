# ADR 0001 — Explicit production adapters and canonical primitives

Status: proposed in the architecture-convergence PR, pending CI and review.

## Context

The service already uses PostgreSQL in production and has domain repository ports. Application construction nevertheless selected memory stores when delivery, audit or settings ports were omitted, and two test constructors and forwarding aliases lived in production code. Memory also had independent crypto implementations; application and PostgreSQL retained forwarding helpers. A rate limiter duplicated config defaults. Text-based boundary checks recognized package-path strings rather than actual import syntax.

## Alternatives considered

1. Keep all compatibility wrappers and defaults. Lowest immediate migration cost, but obscures production state ownership and keeps multiple places to change.
2. Introduce a new container or generic repository framework. Adds another abstraction and migration burden without solving the underlying ownership problem.
3. Use existing explicit ports and existing canonical config/security packages; migrate callers, delete wrappers, and enforce the package graph mechanically. This is the chosen bounded change.

## Decision

- Production composition explicitly supplies repository adapters. The test-only fixture selects isolated memory stores. Test adapter imports are prohibited in production packages.
- Security primitives are owned by `internal/security`; auth-key decoding and rate-limit configuration defaults are owned by `internal/config`. Call them directly. A wrapper is justified only if it hides real additional complexity.
- Go package dependency policy is defined in one AST import checker, invoked through the existing architecture script in CI/local checks. The Go compiler continues to catch actual import cycles. The checker retains test-only exceptions and does not impose a new framework.
- Existing HTTP, database, legacy import, deployment and encryption contracts are preserved. Distinct transport protocols and atomic SQL operations are not merged for cosmetic uniformity.
- The CI vulnerability scan stays mandatory. Behavior tests run before the scan so a vulnerability failure does not suppress all regression evidence.

## Consequences

The application no longer silently selects ephemeral repositories. New production wiring must supply delivery, audit and settings adapters; tests that need defaults must use the test fixture. Security and config changes no longer require synchronizing the deleted forwarding and duplicate implementations. Future package groups or cross-group imports require a deliberate change to the executable policy. The checker groups subpackages by capability; Go's build still enforces the actual graph within a group.

Go formatting, race/unit tests, PostgreSQL integration and full CI remain required. Independent review and security baseline remediation are required before merge. If a batch regresses behavior, revert its commit, rather than reintroducing a long-lived parallel implementation.
