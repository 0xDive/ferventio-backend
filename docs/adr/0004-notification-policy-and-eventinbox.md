# ADR 0004 — Notification policy and EventSub inbox capability

Status: implemented on PR #31, pending final head CI and independent review.

## Context

Webhook and user-token WebSocket events already shared notification routing, but rule evaluation, channel preferences, subscription decisions and the queue lifecycle were spread across the HTTP Server and transport code. Rule checks used wall-clock time internally. The worker released its process-local reservation before the durable completion/failure update, and duplicate ingress could bypass persisted backoff. User-chat transport held a reference to the entire Server.

## Decision

- Domain owns notification preference normalization, configured-rule evaluation, mute-aware delivery evaluation and pure EventSub notification mapping. The caller supplies the evaluation time. Preserve legacy empty global rules, explicit empty channel overrides, unknown rule names, original string matching and chat notification priority. A mute must not churn subscriptions; only delivery checks the expiration.
- Both transports call one independently owned eventinbox capability. Its narrow domain repository port owns durable inbox operations. The module owns a bounded queue, in-flight reservations, worker/drainer lifecycle, manual retry and existing audit transitions. Persist before scheduling; a full queue does not turn a durable ingestion into a transport error. Check persisted availability and expiry before scheduling. Hold the local reservation through durable completion/failure.
- Keep HTTP parsing, signature verification, response status mapping, Twitch subscription protocols and existing event IDs in their adapters. WebSocket manager receives specific credential lookup, lease, inbox, logger and endpoint dependencies instead of a Server reference.
- Enforce a separate nested package boundary for eventinbox using the longest matching package-group prefix. It may depend on domain but not its parent application package. Memory adapter use is test-only.
- Keep the existing transport payloads, HTTP routes, schema migrations, queue capacities and retry policy. This is a local modular-monolith refactor, not a distributed queue replacement.

## Alternatives

Keeping the worker as Server methods hides state ownership and permits direct queue mutation by unrelated capabilities. A pure rename or file move does not enforce a dependency boundary. Replacing durable inbox storage with an in-memory queue or another service changes recovery semantics and is unnecessary. The extracted capability retains the existing PostgreSQL authority and uses one processor callback.

## Verification and remaining decisions

Moved existing routing/preference characterization tests to domain and added exact mute-boundary and priority tests. Inbox tests exercise queue-full durable recovery, backoff, duplicate transport ingress, persistence errors, panic recovery, local reservation through completion, and manual retry. Existing transport subscription and dedup tests remain. Full CI at `ac56df3` (46614591045) and `24d40d9` (46615484642) passed, including mandatory govulncheck.

The module's local reservation is not a distributed claim and does not prove exactly-once delivery; stale pending snapshots and cross-replica races remain to be reviewed. Moderator/broadcaster subscription eligibility and recipient authorization for privileged notifications require dedicated contract/security review before changing behavior. Broad Server orchestration, channel-state side effects, auth and socket delivery remain candidates for subsequent capability extraction.
