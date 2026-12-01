package eventprocessor

import (
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/0xDive/ferventio-backend/internal/domain"
	"github.com/0xDive/ferventio-backend/internal/storage/memory"
)

type registrationListFunc func() ([]domain.Registration, error)

func (f registrationListFunc) List() ([]domain.Registration, error) {
	return f()
}

func newTestProcessor(registrations domain.RegistrationLister, state domain.ChannelNotificationStateRepository, enqueue func(domain.Registration, domain.Notification) error) *Processor {
	return New(registrations, state, enqueue, func(domain.AuditRecord) {}, slog.New(slog.NewTextHandler(io.Discard, nil)))
}

func TestChannelStateCommitsAfterDurableFanout(t *testing.T) {
	state := memory.NewDeliveryStore()
	registrations := registrationListFunc(func() ([]domain.Registration, error) {
		return []domain.Registration{
			{InstallationID: "one", ChannelIDs: []string{"channel"}, NotificationRules: []string{"title_change"}},
			{InstallationID: "two", ChannelIDs: []string{"channel"}, NotificationRules: []string{"title_change"}},
		}, nil
	})
	cause := errors.New("delivery queue unavailable")
	fail := true
	enqueues := 0
	processor := newTestProcessor(registrations, state, func(registration domain.Registration, notification domain.Notification) error {
		enqueues++
		if fail && registration.InstallationID == "two" {
			return cause
		}
		_, _, err := state.Enqueue(domain.DeliveryRecord{
			ID:             registration.InstallationID + "-" + notification.EventID,
			InstallationID: registration.InstallationID,
			EventID:        notification.EventID,
			Notification:   notification,
		})
		return err
	})
	event := func(title string) domain.EventSubEnvelope {
		envelope := domain.EventSubEnvelope{Event: map[string]any{
			"broadcaster_user_id": "channel",
			"title":               title,
			"category_name":       "game",
		}}
		envelope.Subscription.Type = "channel.update"
		return envelope
	}
	if err := processor.Process("initial", event("old")); err != nil {
		t.Fatal(err)
	}
	if err := processor.Process("unchanged", event("old")); err != nil {
		t.Fatal(err)
	}
	if enqueues != 0 {
		t.Fatal("initial/unchanged channel state produced notifications")
	}
	changed := event("new")
	if err := processor.Process("changed", changed); !errors.Is(err, cause) {
		t.Fatalf("partial fanout error lost: %v", err)
	}
	if title, _, initialized, err := state.ChannelStateChanges("channel", "old", "game"); err != nil || initialized || title {
		t.Fatalf("failed fanout changed previous state: title=%v initialized=%v err=%v", title, initialized, err)
	}
	if _, mutated := changed.Event["_ferventio_title_changed"]; mutated {
		t.Fatal("processor mutated the persisted event payload")
	}
	fail = false
	if err := processor.Process("changed", changed); err != nil {
		t.Fatal(err)
	}
	if title, _, initialized, err := state.ChannelStateChanges("channel", "new", "game"); err != nil || initialized || title {
		t.Fatalf("successful retry did not commit new state: title=%v initialized=%v err=%v", title, initialized, err)
	}
	records, err := state.ListDeliveries(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 2 || enqueues != 4 {
		t.Fatalf("retry fanout: records=%d enqueues=%d", len(records), enqueues)
	}
	for _, record := range records {
		if record.EventID != "changed" || record.Notification.Body != "new" {
			t.Fatalf("retry changed notification identity or payload: %+v", record)
		}
	}
}

func TestRegistrationReadFailurePreservesChannelState(t *testing.T) {
	state := memory.NewDeliveryStore()
	if err := state.SaveChannelState("channel", "old", "game", time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	cause := errors.New("registration read failed")
	processor := newTestProcessor(registrationListFunc(func() ([]domain.Registration, error) {
		return nil, cause
	}), state, func(domain.Registration, domain.Notification) error {
		t.Fatal("unreadable registration snapshot produced a delivery")
		return nil
	})
	envelope := domain.EventSubEnvelope{Event: map[string]any{
		"broadcaster_user_id": "channel",
		"title":               "new",
		"category_name":       "game",
	}}
	envelope.Subscription.Type = "channel.update"
	if err := processor.Process("event", envelope); !errors.Is(err, cause) {
		t.Fatalf("processor lost read error: %v", err)
	}
	if title, _, initialized, err := state.ChannelStateChanges("channel", "old", "game"); err != nil || initialized || title {
		t.Fatalf("failed read changed channel state: title=%v initialized=%v err=%v", title, initialized, err)
	}
}
