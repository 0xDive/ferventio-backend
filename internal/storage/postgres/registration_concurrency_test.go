//go:build integration

package postgres

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/0xDive/ferventio-backend/internal/domain"
	"github.com/0xDive/ferventio-backend/internal/security"
)

// Hold the first insert uncommitted so the other transaction cannot see it
// during the preliminary lookup. PostgreSQL must still enforce the binding
// when the concurrent insert reaches the unique index.
func TestPostgresRegistrationConcurrentFirstWrite(t *testing.T) {
	store := openIntegrationStorage(t, "")
	for _, tc := range []struct {
		name       string
		sameSecret bool
	}{
		{name: "different secret is rejected"},
		{name: "same secret can update", sameSecret: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			id := fmt.Sprintf("registration-first-write-%d", time.Now().UnixNano())
			const originalSecret = "original-device-secret"
			t.Cleanup(func() {
				cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cleanupCancel()
				if _, err := store.pool.Exec(cleanupCtx, "DELETE FROM push_registrations WHERE installation_id = $1", id); err != nil {
					t.Errorf("clean registration: %v", err)
				}
			})
			tx, err := store.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(context.Background()) }()
			var pid int32
			if err := tx.QueryRow(ctx, "SELECT pg_backend_pid()").Scan(&pid); err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(ctx, `
				INSERT INTO push_registrations(installation_id, device_secret_hash, provider, app_version, updated_at)
				VALUES ($1,$2,'embedded_socket','first', $3)`, id, security.HashSecret(originalSecret), time.Now().UTC()); err != nil {
				t.Fatal(err)
			}
			contenderSecret := "different-device-secret"
			if tc.sameSecret {
				contenderSecret = originalSecret
			}
			result := make(chan error, 1)
			go func() {
				result <- store.Upsert(domain.Registration{
					InstallationID: id,
					DeviceSecret:   contenderSecret,
					Provider:       "embedded_socket",
					Platform:       "android",
					AppVersion:     "second",
					UpdatedAt:      time.Now().UTC(),
				})
			}()
			waitCtx, waitCancel := context.WithTimeout(ctx, 5*time.Second)
			waitErr := waitForBlockedWriter(waitCtx, store, pid)
			waitCancel()
			if waitErr != nil {
				_ = tx.Rollback(ctx)
				<-result
				t.Fatalf("concurrent write did not reach conflict: %v", waitErr)
			}
			if err := tx.Commit(ctx); err != nil {
				_ = tx.Rollback(ctx)
				<-result
				t.Fatal(err)
			}
			err = <-result
			wantVersion := "first"
			if tc.sameSecret {
				if err != nil {
					t.Fatalf("same binding cannot update: %v", err)
				}
				wantVersion = "second"
			} else if !errors.Is(err, domain.ErrDeviceSecretMismatch) {
				t.Fatalf("different binding: got %v, want device secret mismatch", err)
			}
			got, err := store.Authenticate(id, originalSecret)
			if err != nil || got.AppVersion != wantVersion {
				t.Fatalf("original binding changed: version=%q err=%v", got.AppVersion, err)
			}
			if !tc.sameSecret {
				if _, err := store.Authenticate(id, contenderSecret); !errors.Is(err, domain.ErrDeviceSecretMismatch) {
					t.Fatalf("different secret authenticated: %v", err)
				}
			}
		})
	}
}

func waitForBlockedWriter(ctx context.Context, store *PostgresStorage, blockingPID int32) error {
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		var blocked bool
		err := store.pool.QueryRow(ctx, `
			SELECT EXISTS (
				SELECT 1 FROM pg_stat_activity
				WHERE datname = current_database() AND $1 = ANY(pg_blocking_pids(pid))
			)`, blockingPID).Scan(&blocked)
		if err != nil {
			return err
		}
		if blocked {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}
