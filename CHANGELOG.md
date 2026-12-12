# Changelog

Notable operator-facing and API changes are recorded here.

## [Unreleased]

## [0.0.2] - 2026-12-12

- Filter moderation and AutoMod notifications by the recipient’s role in each channel. Recheck permissions before sending queued notifications.
- Keep authorized chat subscriptions connected when Twitch denies access to a different channel.
- Support per-channel notification preferences, temporary mutes and version 3 settings backups while retaining formats 1 and 2.
- Preserve pending deliveries and retry failed EventSub processing across restarts.
- Serve the Russian and English privacy policy at `/privacy` and `/privacy/en`.
- Upgrade Go and PostgreSQL client dependencies.

Back up PostgreSQL before upgrading. Migrations 000003 and 000004 add two JSONB columns with empty defaults. Compose now publishes the backend on loopback by default. Check the reverse proxy configuration before rollout.

## [0.0.1] - 2026-08-03

Initial public beta.

- Twitch OAuth broker and token refresh
- EventSub webhook inbox and deduplication
- FOSS WebSocket and optional FCM delivery
- Device registration, audit records and settings sync
- PostgreSQL persistence with embedded migrations
- Docker Compose and Makefile workflows

[Unreleased]: https://github.com/0xDive/ferventio-backend/compare/backend-v0.0.2...HEAD
[0.0.2]: https://github.com/0xDive/ferventio-backend/releases/tag/backend-v0.0.2
[0.0.1]: https://github.com/0xDive/ferventio-backend/releases/tag/backend-v0.0.1
