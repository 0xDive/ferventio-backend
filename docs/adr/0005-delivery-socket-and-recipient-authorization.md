# ADR 0005 — Delivery, socket and recipient authorization boundaries

Status: implemented on PR #31, pending final head CI and independent review.

## Context

Server owned notification queue operations, periodic flush, socket framing, active connections, pre-auth capacity and per-installation locks. The locks never expired. Delivery and the transport reader could race: a successful ACK or expiry could be overwritten by a late MarkSent/MarkFailed. The webhook subscription planner checked moderator/broadcaster roles, while recipient routing checked only channel preferences.

## Decision

- Extract delivery as a capability that accepts a narrow registration reader, notification queue port, provider sender, socket notification function and audit callback. It owns enqueue, flush, acknowledgement, reconnect resume and periodic delivery/retention. Ref-counted keyed locks serialize a device's flush and reclaim idle entries.
- Extract pushsocket as a transport adapter that owns frame parsing/writing, protocol DTOs, active connections and pre-auth capacity. It receives the shared HTTP response and installation-auth/rate-limit policies and a small delivery lifecycle interface; it does not import the dispatcher or parent application. Server wires the hub and dispatcher explicitly.
- Preserve the existing queue-before-send contract, TTLs, heartbeat and authentication defaults, reconnect ACK behavior and mobile wire fields. A failed transport still leaves the durable record for retry.
- Make late MarkSent/MarkFailed on terminal acked/dead deliveries idempotent no-ops; an absent record retains the not-found error. PostgreSQL uses a conditional atomic update, memory the same guard under its lock. Preserve delayed ACK semantics (a late ACK may acknowledge a dead record).
- Use one domain channel/role gate for EventSub subscription planning and recipient routing. Fail closed if the channel is absent or unregistered. AutoMod, ban/timeout and moderation-action events require a bound user with verified moderator membership; reward and broadcaster subscription webhook events require the broadcaster. Ordinary chat, chat notifications, stream metadata and raids retain the prior tracked-channel rule behavior. Keep the existing per-channel override and mute rules separate from authorization.
- Add machine-enforced sibling package boundaries. Neither delivery nor pushsocket may import the parent or each other.

## Alternatives and scope

A directory-only move or passing Server into the new modules would preserve hidden coupling. A shared generic repository framework or external broker would add complexity without solving the relevant local ownership problem. Rechecking role via Twitch on every notification would change latency, availability and scope semantics; the shared persisted registration gate follows the established server-side registration verification policy.

This is an intentional least-privilege behavior fix for privileged webhook events, not a pure rename. Existing recipient behavior for those events is narrowed. It is not a guarantee of current Twitch authorization at delivery time: stored moderator-role freshness, historical imports, previously queued records and duplicates across per-moderator subscriptions still require review. Local locks and a terminal-state guard do not provide distributed exactly-once delivery.

## Verification

Existing retry and frame/authentication tests moved to their owning packages. New tests cover deduplication and TTL preservation, lock reclamation, immediate socket ACK, late terminal transitions in both adapters, role authorization and actual HTTP WebSocket wire compatibility (legacy protocol version omission, rejected secret, notification, ACK and disconnect). Functional CI checkpoints for dispatcher, socket, terminal-state and role-gate changes are recorded in the convergence ledger. No SQL migration, HTTP route, or mobile JSON format changed. Independent review remains required.
