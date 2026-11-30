package application

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/0xDive/ferventio-backend/internal/config"
	"github.com/0xDive/ferventio-backend/internal/domain"
	"github.com/0xDive/ferventio-backend/internal/storage/memory"
)

type retryTestSender struct {
	mu       sync.Mutex
	failures int
	calls    int
}

func (s *retryTestSender) Send(context.Context, domain.Registration, domain.Notification) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	if s.failures > 0 {
		s.failures--
		return errors.New("temporary sender failure")
	}
	return nil
}

func TestDeliveryQueueRetriesNonSocketTransport(t *testing.T) {
	store, err := memory.OpenStore("")
	if err != nil {
		t.Fatal(err)
	}
	registration := domain.Registration{InstallationID: "device-1", DeviceSecret: "secret", Provider: "fcm", Platform: "android"}
	if err := store.Upsert(registration); err != nil {
		t.Fatal(err)
	}
	stored, err := store.Authenticate("device-1", "secret")
	if err != nil {
		t.Fatal(err)
	}
	deliveries := memory.NewDeliveryStore()
	sender := &retryTestSender{failures: 1}
	server := newTestServer(Dependencies{
		Config:        config.Config{},
		Registrations: store,
		Sender:        sender,
		Logger:        newDiscardLogger(),
		Deliveries:    deliveries,
		Audit:         memory.NewAuditStore(),
	})
	if err := server.deliverToRegistration(context.Background(), stored, domain.Notification{
		EventID: "event-1", Type: "mention", Title: "title", Body: "body",
	}); err != nil {
		t.Fatal(err)
	}
	records := deliveries.List(10)
	if len(records) != 1 || records[0].Status != domain.DeliveryStatusPending || records[0].AttemptCount != 1 {
		t.Fatalf("after failure = %#v", records)
	}

	time.Sleep(1100 * time.Millisecond)
	server.flushPending("device-1")

	records = deliveries.List(10)
	if len(records) != 1 || records[0].Status != domain.DeliveryStatusAcked {
		t.Fatalf("after retry = %#v", records)
	}
	if sender.calls != 2 {
		t.Fatalf("sender calls = %d, want 2", sender.calls)
	}
}

func TestFlushPendingStopsAfterFirstTransportFailure(t *testing.T) {
	store, err := memory.OpenStore("")
	if err != nil {
		t.Fatal(err)
	}
	registration := domain.Registration{
		InstallationID: "device-failure-isolation",
		DeviceSecret:   "secret",
		Provider:       "fcm",
		Platform:       "android",
	}
	if err := store.Upsert(registration); err != nil {
		t.Fatal(err)
	}
	deliveries := memory.NewDeliveryStore()
	now := time.Now().UTC()
	for index, eventID := range []string{"event-1", "event-2"} {
		if _, _, err := deliveries.Enqueue(domain.DeliveryRecord{
			ID:             "delivery-" + eventID,
			EventID:        eventID,
			InstallationID: registration.InstallationID,
			Notification: domain.Notification{
				EventID: eventID,
				Type:    "mention",
				Title:   "title",
				Body:    "body",
			},
			Status:      domain.DeliveryStatusPending,
			AvailableAt: now,
			ExpiresAt:   now.Add(time.Hour),
			CreatedAt:   now.Add(time.Duration(index) * time.Millisecond),
		}); err != nil {
			t.Fatal(err)
		}
	}
	sender := &retryTestSender{failures: 2}
	server := newTestServer(Dependencies{
		Config:        config.Config{},
		Registrations: store,
		Sender:        sender,
		Logger:        newDiscardLogger(),
		Deliveries:    deliveries,
		Audit:         memory.NewAuditStore(),
	})
	server.flushPending(registration.InstallationID)
	if sender.calls != 1 {
		t.Fatalf("sender calls = %d, want 1 after first transport failure", sender.calls)
	}
	records := deliveries.List(10)
	attempted := 0
	for _, record := range records {
		if record.AttemptCount > 0 {
			attempted++
		}
	}
	if attempted != 1 {
		t.Fatalf("attempted deliveries = %d, want 1", attempted)
	}
}
