# ADR 0007 — OAuth ownership and durable error contracts

Status: implemented on PR #31, pending final head CI and independent review.

## Context

The Twitch OAuth client depended on the whole auth repository and lived in the HTTP application package. Refresh/validation saved credentials through the same upsert used for creation. A late refresh could recreate a credential after local revocation. Inbox, deduplication, delivery and audit reads returned empty values on database failures. The dispatcher ignored failed persistence of send/ACK transitions and could record an ACK success audit without a successful ACK write.

## Decision

- Separate existing-credential updates from creation. The domain refresh port has only GetCredential and UpdateCredential. PostgreSQL updates only the row matching the existing credential, client and user IDs; memory applies the same check under its lock. Both return the established auth-not-found sentinel on missing/mismatched identity. PostgreSQL creation and update share encrypted write argument preparation. A late refresh cannot insert a removed credential.
- Extract the twitchoauth capability and migrate all callers, preserving exchange, refresh, validation, revoke and moderated-channel behavior. Keep the existing transport settings and per-credential refresh serialization. The architecture gate prevents dependence on the parent application or concrete stores.
- Return explicit errors from inbox list/pending, seen-state lookup, delivery list/pending and audit reads. Migrate every caller and test. Failed admin reads return 503 with a stable non-sensitive error, rather than successful empty data. Failed worker scans are logged and skipped. A persisted manual retry remains accepted if its immediate scheduling read fails; the next successful drainer scan recovers it.
- Delivery logs failed pending reads, registration reads, ACK/resume writes, send/failure transitions and retention maintenance. Keep the durable enqueue success contract. A provider-accepted notification is still acknowledged even if recording the send fails, but ACK success audit is emitted only after the ACK write succeeds. Stop the current flush on failed provider ACK persistence; retry policy and socket wire messages remain intact.

## Limits

Local credential non-resurrection does not make external Twitch revocation and concurrent refresh atomic. Multi-replica refresh coordination, remote token rotation, live role freshness, existing queued privileged deliveries, and cross-store revocation require separate analysis. A provider acceptance and the subsequent database ACK are separate operations; duplicates are still possible on failure. No deployed SQL migration, HTTP route, backup format or successful response shape changes. Infrastructure error status changes are intentional.

## Verification

A deterministic blocked-refresh test revokes the local installation during the network request and verifies that the credential cannot reappear. Shared memory/PostgreSQL credential-update contracts exercise creation rejection, correct rotation, wrong owner and late update. Closed-pool tests check actual storage failures; HTTP fixtures verify admin 503 without leaking internal errors. Inbox fault injection verifies persisted reset recovery. Delivery fault injection verifies durable enqueue recovery and absence of false ACK success audit. OAuth and inbox/audit full CI checkpoints 46650603611 and 46651141161 passed. Final delivery/head CI and independent review remain required.
