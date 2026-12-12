package settingssync

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/0xDive/ferventio-backend/internal/domain"
	"github.com/0xDive/ferventio-backend/internal/storage/memory"
)

func TestValidateSettingsSyncPayloadVersions(t *testing.T) {
	tests := []struct {
		name        string
		version     int
		wantVersion int
		wantError   bool
	}{
		{name: "legacy v1", version: 1, wantVersion: 1},
		{name: "portable v2", version: 2, wantVersion: 2},
		{name: "notification preferences v3", version: 3, wantVersion: 3},
		{name: "future v4", version: 4, wantError: true},
		{name: "zero", version: 0, wantError: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			payload := backupPayload(t, test.version)
			header, err := validateSettingsSyncPayload(payload)
			if (err != nil) != test.wantError {
				t.Fatalf("validateSettingsSyncPayload() error = %v, wantError = %v", err, test.wantError)
			}
			if err == nil && header.FormatVersion != test.wantVersion {
				t.Fatalf("FormatVersion = %d, want %d", header.FormatVersion, test.wantVersion)
			}
		})
	}
}

func backupPayload(t *testing.T, version int) json.RawMessage {
	t.Helper()
	payload, err := json.Marshal(map[string]any{
		"format":        "ferventio-settings-backup",
		"formatVersion": version,
		"appVersion":    "0.1.0",
		"contentHash":   strings.Repeat("a", 64),
		"content":       map[string]string{"theme": "DARK"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return payload
}

func TestSettingsUseCaseValidationHistoryAndAudit(t *testing.T) {
	store := memory.NewSettingsSyncStore()
	var records []domain.AuditRecord
	service := New(store, func(record domain.AuditRecord) { records = append(records, record) })
	if _, err := service.Put("user", "device", 0, false, backupPayload(t, 4)); err == nil {
		t.Fatal("unsupported backup was accepted")
	} else {
		var invalid *InvalidPayloadError
		if !errors.As(err, &invalid) {
			t.Fatalf("validation error identity lost: %v", err)
		}
	}
	if _, found, err := service.Current("user"); found || err != nil || len(records) != 0 {
		t.Fatal("invalid backup mutated state or emitted a success audit")
	}
	first, err := service.Put("user", "device", 0, false, backupPayload(t, 2))
	if err != nil || first.Revision != 1 {
		t.Fatalf("put revision: %+v err=%v", first, err)
	}
	if _, err := service.Put("user", "device", 0, false, backupPayload(t, 2)); !errors.Is(err, domain.ErrSettingsSyncConflict) {
		t.Fatalf("conflict lost: %v", err)
	}
	restored, err := service.Restore("user", "device", 1)
	if err != nil || restored.Revision != 2 {
		t.Fatalf("restore revision: %+v err=%v", restored, err)
	}
	history, err := service.History("user")
	if err != nil || len(history) != 2 || history[0].Revision != 2 {
		t.Fatalf("history: %+v err=%v", history, err)
	}
	raw, err := json.Marshal(history)
	if err != nil || strings.Contains(string(raw), "payload") || strings.Contains(string(raw), "theme") {
		t.Fatalf("history leaked payload: %s err=%v", raw, err)
	}
	if len(records) != 2 || records[0].Action != "settings.sync.put" || records[1].Action != "settings.sync.restore" {
		t.Fatalf("unexpected success audit: %+v", records)
	}
}
