#!/bin/sh
set -eu

root="$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)"
cd "$root"

failed=0
fail() {
  printf 'architecture error: %s\n' "$1" >&2
  failed=1
}

if ! go run ./scripts/architecture; then
  failed=1
fi

if find internal/application -type f -name '*.sql' -print | grep -q .; then
  fail "SQL migrations belong in internal/storage/postgres/migrations"
fi

if ! grep -F 'FIREBASE_ENABLED: "false"' compose.yaml >/dev/null 2>&1; then
  fail "base compose stack must explicitly disable Firebase"
fi

if ! grep -F 'FIREBASE_ENABLED: "true"' compose.fcm.yaml >/dev/null 2>&1; then
  fail "FCM compose overlay must explicitly enable Firebase"
fi

if ! grep -F 'target: firebase-service-account.json' compose.fcm.yaml >/dev/null 2>&1; then
  fail "FCM secret target must match GOOGLE_APPLICATION_CREDENTIALS"
fi

if ! grep -F 'GOOGLE_APPLICATION_CREDENTIALS: /run/secrets/firebase-service-account.json' compose.fcm.yaml >/dev/null 2>&1; then
  fail "FCM credential path must match the mounted secret target"
fi

# go.mod owns the toolchain pin; the container builder must use the same release.
toolchain="$(awk '$1 == "toolchain" { print $2 }' go.mod)"
docker_toolchain="$(sed -n 's/^FROM golang:\([0-9][0-9.]*\)-[^ ]* AS build$/go\1/p' Dockerfile)"
if [ -z "$toolchain" ] || [ "$toolchain" != "$docker_toolchain" ]; then
  fail "Docker build Go version must match the go.mod toolchain directive"
fi

if [ "$failed" -ne 0 ]; then
  exit 1
fi

printf '%s\n' 'Backend package boundaries OK'
