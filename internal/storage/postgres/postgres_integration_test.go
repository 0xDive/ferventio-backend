//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/0xDive/ferventio-backend/internal/config"
	"github.com/0xDive/ferventio-backend/internal/domain"
)

func TestPostgresStorageRegistrationRoundTrip(t *testing.T) {
	databaseURL := os.Getenv("TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("TEST_DATABASE_URL is not configured")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	storage, err := OpenPostgresStorage(ctx, config.Config{
		DatabaseURL:             databaseURL,
		DatabaseMaxConns:        4,
		DatabaseMinConns:        1,
		DatabaseMaxConnLifetime: 10 * time.Minute,
		DatabaseMaxConnIdleTime: time.Minute,
		DatabaseConnectTimeout:  10 * time.Second,
		DatabaseMigrate:         true,
	})
	if err != nil {
		t.Fatalf("open PostgreSQL storage: %v", err)
	}
	t.Cleanup(func() { storage.Close() })

	installationID := "integration-" + time.Now().UTC().Format("20060102150405.000000000")
	secret := "integration-device-secret"
	registration := domain.Registration{
		InstallationID: installationID,
		DeviceSecret:   secret,
		Provider:       "embedded_socket",
		AppVersion:     "integration-test",
		Platform:       "android",
		ChannelIDs:     []string{"123"},
		NotificationChannelRules: map[string][]string{
			"123": {"reply", "automod_hold"},
		},
		NotificationChannelMutedUntilEpochMillis: map[string]int64{
			"123": 12345,
		},
		UpdatedAt: time.Now().UTC(),
	}
	if err := storage.Upsert(registration); err != nil {
		t.Fatalf("upsert registration: %v", err)
	}
	t.Cleanup(func() {
		if err := storage.Delete(installationID, secret); err != nil && !errors.Is(err, domain.ErrRegistrationNotFound) {
			t.Errorf("clean registration: %v", err)
		}
	})

	loaded, err := storage.Authenticate(installationID, secret)
	if err != nil {
		t.Fatalf("authenticate registration: %v", err)
	}
	if loaded.InstallationID != installationID || loaded.DeviceSecret != "" || loaded.DeviceSecretHash != "" {
		t.Fatalf("unexpected public registration: %#v", loaded)
	}
	if len(loaded.ChannelIDs) != 1 || loaded.ChannelIDs[0] != "123" {
		t.Fatalf("unexpected channels: %#v", loaded.ChannelIDs)
	}
	if got := loaded.NotificationChannelRules["123"]; len(got) != 2 ||
		got[0] != "reply" || got[1] != "automod_hold" {
		t.Fatalf("unexpected notification channel rules: %#v", loaded.NotificationChannelRules)
	}
	if got := loaded.NotificationChannelMutedUntilEpochMillis["123"]; got != 12345 {
		t.Fatalf("unexpected notification channel mute: %#v", loaded.NotificationChannelMutedUntilEpochMillis)
	}
	if _, err := storage.Authenticate(installationID, "wrong-secret"); !errors.Is(err, domain.ErrDeviceSecretMismatch) {
		t.Fatalf("wrong secret error = %v, want ErrDeviceSecretMismatch", err)
	}
	if err := storage.Ping(ctx); err != nil {
		t.Fatalf("ping PostgreSQL: %v", err)
	}
}

func TestPostgresSettingsFirstWriteSerializes(t *testing.T) {
	databaseURL := os.Getenv("TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("TEST_DATABASE_URL is not configured")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	storage, err := OpenPostgresStorage(ctx, config.Config{
		DatabaseURL:             databaseURL,
		DatabaseMaxConns:        4,
		DatabaseMinConns:        1,
		DatabaseMaxConnLifetime: 10 * time.Minute,
		DatabaseMaxConnIdleTime: time.Minute,
		DatabaseConnectTimeout:  10 * time.Second,
		DatabaseMigrate:         true,
	})
	if err != nil {
		t.Fatalf("open PostgreSQL storage: %v", err)
	}
	t.Cleanup(func() { storage.Close() })

	userID := "settings-concurrency-" + time.Now().UTC().Format("20060102150405.000000000")
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cleanupCancel()
		if _, err := storage.pool.Exec(cleanupCtx, "DELETE FROM settings_sync_snapshots WHERE user_id = $1", userID); err != nil {
			t.Errorf("clean settings snapshots: %v", err)
		}
	})

	start := make(chan struct{})
	results := make(chan error, 2)
	for index := 0; index < 2; index++ {
		index := index
		go func() {
			<-start
			_, err := storage.Put(
				userID,
				"installation-"+string(rune('a'+index)),
				0,
				false,
				"integration-test",
				"hash-"+string(rune('a'+index)),
				[]byte(`{"theme":"dark"}`),
			)
			results <- err
		}()
	}
	close(start)

	successes := 0
	conflicts := 0
	for range 2 {
		err := <-results
		switch {
		case err == nil:
			successes++
		case errors.Is(err, domain.ErrSettingsSyncConflict):
			conflicts++
		default:
			t.Fatalf("unexpected concurrent write error: %v", err)
		}
	}
	if successes != 1 || conflicts != 1 {
		t.Fatalf("successes=%d conflicts=%d, want one of each", successes, conflicts)
	}
}

func TestPostgresCreateSessionRejectsSecretReplacement(t *testing.T) {
	databaseURL := os.Getenv("TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("TEST_DATABASE_URL is not configured")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	storage, err := OpenPostgresStorage(ctx, config.Config{
		DatabaseURL:             databaseURL,
		DatabaseMaxConns:        4,
		DatabaseMinConns:        1,
		DatabaseMaxConnLifetime: 10 * time.Minute,
		DatabaseMaxConnIdleTime: time.Minute,
		DatabaseConnectTimeout:  10 * time.Second,
		DatabaseMigrate:         true,
		AuthEncryptionKey:       base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef")),
	})
	if err != nil {
		t.Fatalf("open PostgreSQL storage: %v", err)
	}
	t.Cleanup(func() { storage.Close() })

	suffix := time.Now().UTC().Format("20060102150405.000000000")
	installationID := "auth-binding-" + suffix
	now := time.Now().UTC()
	credential := func(id string) domain.AuthCredential {
		return domain.AuthCredential{
			ID:              id + "-" + suffix,
			ClientID:        "client",
			UserID:          "user-" + suffix,
			Login:           "tester",
			Scopes:          []string{"user:read:chat"},
			AccessToken:     "access-" + id,
			RefreshToken:    "refresh-" + id,
			AccessExpiresAt: now.Add(time.Hour),
			LastValidatedAt: now,
			UpdatedAt:       now,
		}
	}
	original := credential("original")
	attacker := credential("attacker")
	if err := storage.PutCredential(original); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cleanupCancel()
		_, _ = storage.pool.Exec(cleanupCtx, "DELETE FROM auth_sessions WHERE installation_id = $1", installationID)
		_, _ = storage.pool.Exec(cleanupCtx, "DELETE FROM auth_credentials WHERE id = ANY($1::text[])", []string{original.ID, attacker.ID})
	})

	originalSecret := "original-device-secret-that-is-long-enough"
	originalToken, _, err := storage.CreateSession(original.ID, installationID, originalSecret, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := storage.PutCredential(attacker); err != nil {
		t.Fatal(err)
	}
	if _, _, err := storage.CreateSession(
		attacker.ID,
		installationID,
		"attacker-device-secret-that-is-long-enough",
		time.Hour,
	); !errors.Is(err, domain.ErrAuthDeviceMismatch) {
		t.Fatalf("secret replacement error=%v, want ErrAuthDeviceMismatch", err)
	}
	if _, err := storage.ResolveSession(originalToken, installationID, originalSecret, 0); err != nil {
		t.Fatalf("original session must remain valid after rejected replacement: %v", err)
	}
}
