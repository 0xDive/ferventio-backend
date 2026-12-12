package application

import (
	"context"
	"github.com/0xDive/ferventio-backend/internal/application/eventprocessor"
	"github.com/0xDive/ferventio-backend/internal/domain"
	"github.com/0xDive/ferventio-backend/internal/storage/memory"
	"log/slog"
	"testing"
)

type routingTestSender struct{ calls int }

func (s *routingTestSender) Send(context.Context, domain.Registration, domain.Notification) error {
	s.calls++
	return nil
}

func TestEventSubRoutesModerationAndChatInSameChannel(t *testing.T) {
	store := memory.NewRegistrationStore()
	for _, r := range []domain.Registration{
		{InstallationID: "ios", DeviceSecret: "a", Platform: "ios", Provider: "apns", UserID: "m", UserLogin: "mod", ChannelIDs: []string{"a"}, ModeratorChannelIDs: []string{"a"}},
		{InstallationID: "android", DeviceSecret: "b", Platform: "android", Provider: "fcm", UserID: "v", UserLogin: "viewer", ChannelIDs: []string{"a"}, ModeratorChannelIDs: []string{"b"}},
	} {
		if err := store.Upsert(r); err != nil {
			t.Fatal(err)
		}
	}
	deliveries := memory.NewDeliveryStore()
	sender := &routingTestSender{}
	server := newTestServer(Dependencies{Registrations: store, Deliveries: deliveries, Sender: sender})
	processor := eventprocessor.New(store, deliveries, server.dispatcher.Enqueue, server.auditRecord, slog.Default())
	process := func(id, kind string, event map[string]any) {
		t.Helper()
		event["broadcaster_user_id"] = "a"
		envelope := domain.EventSubEnvelope{Event: event}
		envelope.Subscription.Type = kind
		if err := processor.Process(id, envelope); err != nil {
			t.Fatal(err)
		}
	}
	process("delete", "channel.moderate", map[string]any{"action": "delete"})
	process("mention", "channel.chat.message", map[string]any{"chatter_user_id": "c", "message": map[string]any{"text": "@viewer hello"}})
	process("reply", "channel.chat.message", map[string]any{"chatter_user_id": "c", "message": map[string]any{"text": "hello"}, "reply": map[string]any{"parent_user_id": "v"}})
	want := map[string]string{"moderation_action": "ios", "mention": "android", "reply": "android"}
	records, err := deliveries.ListDeliveries(10)
	if err != nil {
		t.Fatal(err)
	}
	for _, record := range records {
		kind := record.Notification.Type
		if record.Status != domain.DeliveryStatusAcked || record.InstallationID != want[kind] {
			t.Errorf("unexpected %s delivery to %s with status %s", kind, record.InstallationID, record.Status)
		}
		delete(want, kind)
	}
	if len(want) != 0 || sender.calls != 3 {
		t.Fatalf("missing deliveries %v, sender called %d times", want, sender.calls)
	}
}
