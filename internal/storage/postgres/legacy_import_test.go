package postgres

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLegacyStateEnvelopeCompatibility(t *testing.T) {
	dir := t.TempDir()
	read := func(name, fixture string, target any) {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(fixture), 0600); err != nil {
			t.Fatal(err)
		}
		found, err := readLegacyJSON(path, target)
		if err != nil || !found {
			t.Fatalf("read %s: found=%v err=%v", name, found, err)
		}
	}

	var auth legacyAuthState
	read("auth.json", `{"version":1,"credentials":{"c":{"id":"c","accessToken":{"nonce":"n","ciphertext":"v"}}},"sessions":{"s":{"credentialId":"c"}},"pending":{"p":{"installationId":"i"}},"handoffs":{"h":{"stateHash":"hash"}}}`, &auth)
	if auth.Version != 1 || auth.Credentials["c"].AccessToken.Ciphertext != "v" || auth.Sessions["s"].CredentialID != "c" || auth.Pending["p"].InstallationID != "i" || auth.Handoffs["h"].StateHash != "hash" {
		t.Fatalf("legacy auth fields not decoded: %+v", auth)
	}

	var delivery legacyDeliveryState
	read("deliveries.json", `{"version":1,"records":{"d":{"id":"d","attemptCount":3}},"seenEventSubMessages":{"m":"2026-01-01T00:00:00Z"},"eventSubInbox":{"m":{"messageId":"m"}},"channelStates":{"c":{"title":"title"}}}`, &delivery)
	if delivery.Version != 1 || delivery.Records["d"].AttemptCount != 3 || delivery.Seen["m"].IsZero() || delivery.EventSubInbox["m"].MessageID != "m" || delivery.ChannelStates["c"].Title != "title" {
		t.Fatalf("legacy delivery fields not decoded: %+v", delivery)
	}

	var audit legacyAuditState
	read("audit.json", `{"version":1,"records":[{"id":"a","action":"test"}]}`, &audit)
	if audit.Version != 1 || len(audit.Records) != 1 || audit.Records[0].Action != "test" {
		t.Fatalf("legacy audit fields not decoded: %+v", audit)
	}

	var settings legacySettingsState
	read("settings-sync.json", `{"version":1,"users":{"u":{"current":{"revision":2,"payload":{"a":1}},"history":[{"revision":1}]}}}`, &settings)
	user := settings.Users["u"]
	if settings.Version != 1 || user.Current == nil || user.Current.Revision != 2 || string(user.Current.Payload) != `{"a":1}` || len(user.History) != 1 || user.History[0].Revision != 1 {
		t.Fatalf("legacy settings fields not decoded: %+v", settings)
	}
}
