package domain

import (
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func TestSettingsRevisionPlan(t *testing.T) {
	now := time.Unix(100, 0)
	current := SettingsSyncSnapshot{Revision: 7, ContentHash: "same", Payload: json.RawMessage(`{"old":1}`)}
	proposed := SettingsSyncSnapshot{ContentHash: "new", Payload: json.RawMessage(`{"new":2}`), UpdatedByInstallationID: "device"}
	got, appendRevision, err := PlanSettingsPut(nil, 0, false, proposed, now)
	if err != nil || !appendRevision || got.Revision != 1 || !got.UpdatedAt.Equal(now) {
		t.Fatalf("first revision: %+v append=%v err=%v", got, appendRevision, err)
	}
	got, appendRevision, err = PlanSettingsPut(&current, 6, false, proposed, now)
	if !errors.Is(err, ErrSettingsSyncConflict) || appendRevision || got.Revision != 7 {
		t.Fatalf("conflict: %+v append=%v err=%v", got, appendRevision, err)
	}
	got.Payload[0] = 'x'
	if current.Payload[0] != '{' {
		t.Fatal("conflict snapshot shared mutable current payload")
	}
	got, appendRevision, err = PlanSettingsPut(&current, 6, true, proposed, now)
	if err != nil || !appendRevision || got.Revision != 8 || got.UpdatedByInstallationID != "device" {
		t.Fatalf("forced revision: %+v append=%v err=%v", got, appendRevision, err)
	}
	got.Payload[0] = 'x'
	if proposed.Payload[0] != '{' {
		t.Fatal("new revision shared mutable proposed payload")
	}
	proposed.ContentHash = current.ContentHash
	got, appendRevision, err = PlanSettingsPut(&current, 7, false, proposed, now)
	if err != nil || appendRevision || got.Revision != 7 {
		t.Fatalf("idempotent revision: %+v append=%v err=%v", got, appendRevision, err)
	}
	proposed.ContentHash = "invalid"
	proposed.Payload = json.RawMessage(`{`)
	if _, appendRevision, err = PlanSettingsPut(&current, 7, false, proposed, now); err == nil || appendRevision {
		t.Fatal("invalid payload planned a write")
	}
	restored := NextSettingsRevision(&current, current, now)
	if restored.Revision != 8 || restored.ContentHash != current.ContentHash {
		t.Fatalf("restoring same content must create a new revision: %+v", restored)
	}
}
