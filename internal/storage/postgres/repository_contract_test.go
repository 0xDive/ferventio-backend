//go:build integration

package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/0xDive/ferventio-backend/internal/domain"
	"github.com/0xDive/ferventio-backend/internal/storage/memory"
)

func TestRegistrationRepositoryContract(t *testing.T) {
	t.Run("memory", func(t *testing.T) {
		store := memory.NewRegistrationStore()
		checkRegistrationContract(t, store)
	})
	t.Run("postgres", func(t *testing.T) {
		checkRegistrationContract(t, openIntegrationStorage(t, ""))
	})
}

func checkRegistrationContract(t *testing.T, store domain.RegistrationRepository) {
	t.Helper()
	id := fmt.Sprintf("contract-registration-%d", time.Now().UnixNano())
	const secret = "contract-device-secret"
	registration := domain.Registration{
		InstallationID: id,
		DeviceSecret:   secret,
		Provider:       "embedded_socket",
		AppVersion:     "test",
		Platform:       "android",
		ChannelIDs:     []string{"123"},
		NotificationChannelRules: map[string][]string{
			"123": {"reply"},
		},
		NotificationChannelMutedUntilEpochMillis: map[string]int64{"123": 12345},
		UpdatedAt:                                time.Now().UTC(),
	}
	if err := store.Upsert(registration); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Delete(id, secret); err != nil && !errors.Is(err, domain.ErrRegistrationNotFound) {
			t.Errorf("clean registration: %v", err)
		}
	})
	// Neither mutation of the input nor mutation of a returned snapshot may
	// change stored notification configuration.
	registration.ChannelIDs[0] = "changed"
	registration.NotificationChannelRules["123"][0] = "changed"
	registration.NotificationChannelMutedUntilEpochMillis["123"] = 0

	checkSnapshot := func(got domain.Registration) {
		t.Helper()
		if got.InstallationID != id || got.DeviceSecret != "" || got.DeviceSecretHash != "" {
			t.Fatal("registration identity or secret redaction contract violated")
		}
		if len(got.ChannelIDs) != 1 || got.ChannelIDs[0] != "123" ||
			len(got.NotificationChannelRules["123"]) != 1 || got.NotificationChannelRules["123"][0] != "reply" ||
			got.NotificationChannelMutedUntilEpochMillis["123"] != 12345 {
			t.Fatalf("registration snapshot was modified: %+v", got)
		}
	}
	loaded, err := store.Get(id)
	if err != nil {
		t.Fatal(err)
	}
	checkSnapshot(loaded)
	loaded.ChannelIDs[0] = "changed"
	loaded.NotificationChannelRules["123"][0] = "changed"
	loaded.NotificationChannelMutedUntilEpochMillis["123"] = 0
	loaded, err = store.Authenticate(id, secret)
	if err != nil {
		t.Fatal(err)
	}
	checkSnapshot(loaded)
	loaded.ChannelIDs[0] = "changed"
	found := false
	registrations, err := store.List()
	if err != nil {
		t.Fatal(err)
	}
	for _, listed := range registrations {
		if listed.InstallationID == id {
			checkSnapshot(listed)
			listed.ChannelIDs[0] = "changed"
			found = true
			break
		}
	}
	if !found {
		t.Fatal("registration missing from List")
	}
	loaded, err = store.Get(id)
	if err != nil {
		t.Fatal(err)
	}
	checkSnapshot(loaded)

	registration.DeviceSecret = "wrong-secret"
	if err := store.Upsert(registration); !errors.Is(err, domain.ErrDeviceSecretMismatch) {
		t.Fatalf("secret replacement: got %v", err)
	}
	if _, err := store.Authenticate(id, "wrong-secret"); !errors.Is(err, domain.ErrDeviceSecretMismatch) {
		t.Fatalf("wrong secret: got %v", err)
	}
	if err := store.Delete(id, "wrong-secret"); !errors.Is(err, domain.ErrDeviceSecretMismatch) {
		t.Fatalf("delete with wrong secret: got %v", err)
	}
	loaded, err = store.Authenticate(id, secret)
	if err != nil {
		t.Fatal(err)
	}
	checkSnapshot(loaded)
	if err := store.Delete(id, secret); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Get(id); !errors.Is(err, domain.ErrRegistrationNotFound) {
		t.Fatalf("deleted registration: got %v", err)
	}
}

func TestSettingsSyncRepositoryContract(t *testing.T) {
	t.Run("memory", func(t *testing.T) {
		checkSettingsContract(t, memory.NewSettingsSyncStore(), "contract-user")
	})
	t.Run("postgres", func(t *testing.T) {
		store := openIntegrationStorage(t, "")
		userID := fmt.Sprintf("contract-settings-%d", time.Now().UnixNano())
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if _, err := store.pool.Exec(ctx, "DELETE FROM settings_sync_snapshots WHERE user_id = $1", userID); err != nil {
				t.Errorf("clean settings snapshots: %v", err)
			}
		})
		checkSettingsContract(t, store, userID)
	})
}

func checkSettingsContract(t *testing.T, store domain.SettingsSyncRepository, userID string) {
	t.Helper()
	if _, ok, err := store.Current(userID); ok || err != nil {
		t.Fatalf("new user: found=%v err=%v", ok, err)
	}
	if history, err := store.History(userID); err != nil || len(history) != 0 {
		t.Fatalf("new user history: %v err=%v", history, err)
	}
	first, err := store.Put(userID, "a", 0, false, "test", "hash-a", json.RawMessage(`{"value":1}`))
	if err != nil || first.Revision != 1 {
		t.Fatalf("first write: revision=%d err=%v", first.Revision, err)
	}
	duplicate, err := store.Put(userID, "b", 1, false, "test", "hash-a", json.RawMessage(`{"value":1}`))
	if err != nil || duplicate.Revision != 1 {
		t.Fatalf("duplicate write: revision=%d err=%v", duplicate.Revision, err)
	}
	conflict, err := store.Put(userID, "b", 0, false, "test", "hash-b", json.RawMessage(`{"value":2}`))
	if !errors.Is(err, domain.ErrSettingsSyncConflict) || conflict.Revision != 1 {
		t.Fatalf("stale write: revision=%d err=%v", conflict.Revision, err)
	}
	if _, err := store.Put(userID, "b", 1, false, "test", "invalid", json.RawMessage(`{`)); err == nil {
		t.Fatal("invalid JSON was accepted")
	}
	second, err := store.Put(userID, "b", 1, false, "test", "hash-b", json.RawMessage(`{"value":2}`))
	if err != nil || second.Revision != 2 {
		t.Fatalf("second write: revision=%d err=%v", second.Revision, err)
	}
	restored, err := store.Restore(userID, "a", 1)
	if err != nil || restored.Revision != 3 || restored.ContentHash != "hash-a" {
		t.Fatalf("restore: revision=%d hash=%s err=%v", restored.Revision, restored.ContentHash, err)
	}
	restoredAgain, err := store.Restore(userID, "b", 3)
	if err != nil || restoredAgain.Revision != 4 || restoredAgain.ContentHash != "hash-a" {
		t.Fatalf("restore current revision: revision=%d hash=%s err=%v", restoredAgain.Revision, restoredAgain.ContentHash, err)
	}
	if _, err := store.Restore(userID, "a", 99); !errors.Is(err, domain.ErrSettingsSyncRevisionNotFound) {
		t.Fatalf("missing revision: %v", err)
	}
	if current, ok, err := store.Current(userID); err != nil || !ok || current.Revision != 4 {
		t.Fatalf("current revision: %d found=%v err=%v", current.Revision, ok, err)
	}
	history, err := store.History(userID)
	if err != nil {
		t.Fatal(err)
	}
	if len(history) != 4 {
		t.Fatalf("history length=%d, want 4", len(history))
	}
	for i, snapshot := range history {
		if snapshot.Revision != int64(4-i) {
			t.Fatalf("history order: index=%d revision=%d", i, snapshot.Revision)
		}
	}

	// Force still appends changed content, and retention is one current plus
	// MaxSettingsSyncHistory previous revisions, including after restore.
	latest := int64(4)
	for index := range domain.MaxSettingsSyncHistory + 2 {
		snapshot, err := store.Put(userID, "a", 0, true, "test", fmt.Sprintf("retention-%d", index), json.RawMessage(`{"value":3}`))
		latest++
		if err != nil || snapshot.Revision != latest {
			t.Fatalf("forced revision: got=%d want=%d err=%v", snapshot.Revision, latest, err)
		}
	}
	history, err = store.History(userID)
	if err != nil || len(history) != domain.MaxSettingsSyncHistory+1 || history[0].Revision != latest ||
		history[len(history)-1].Revision != latest-int64(domain.MaxSettingsSyncHistory) {
		t.Fatalf("retention mismatch: count=%d latest=%d err=%v", len(history), latest, err)
	}
	if _, err := store.Restore(userID, "a", 1); !errors.Is(err, domain.ErrSettingsSyncRevisionNotFound) {
		t.Fatalf("pruned revision restored: %v", err)
	}
}
