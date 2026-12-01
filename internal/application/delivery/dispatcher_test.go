package delivery

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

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
	store := memory.NewRegistrationStore()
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
	dispatcher := New(store, deliveries, sender, nil, func(domain.AuditRecord) {})
	if err := dispatcher.Enqueue(stored, domain.Notification{
		EventID: "event-1", Type: "mention", Title: "title", Body: "body",
	}); err != nil {
		t.Fatal(err)
	}
	records := deliveries.ListDeliveries(10)
	if len(records) != 1 || records[0].Status != domain.DeliveryStatusPending || records[0].AttemptCount != 1 {
		t.Fatalf("after failure = %#v", records)
	}

	time.Sleep(1100 * time.Millisecond)
	dispatcher.Flush("device-1")

	records = deliveries.ListDeliveries(10)
	if len(records) != 1 || records[0].Status != domain.DeliveryStatusAcked {
		t.Fatalf("after retry = %#v", records)
	}
	if sender.calls != 2 {
		t.Fatalf("sender calls = %d, want 2", sender.calls)
	}
}

func TestFlushPendingStopsAfterFirstTransportFailure(t *testing.T) {
	store := memory.NewRegistrationStore()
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
	dispatcher := New(store, deliveries, sender, nil, func(domain.AuditRecord) {})
	dispatcher.Flush(registration.InstallationID)
	if sender.calls != 1 {
		t.Fatalf("sender calls = %d, want 1 after first transport failure", sender.calls)
	}
	records := deliveries.ListDeliveries(10)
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

func TestEnqueueDeduplicatesAndPreservesNotification(t *testing.T) {
	store := memory.NewRegistrationStore()
	registration := domain.Registration{InstallationID: "device", DeviceSecret: "secret", Provider: "fcm"}
	if err := store.Upsert(registration); err != nil {
		t.Fatal(err)
	}
	queue := memory.NewDeliveryStore()
	sender := &retryTestSender{}
	dispatcher := New(store, queue, sender, nil, func(domain.AuditRecord) {})
	notification := domain.Notification{EventID: "event", Type: "stream_online", Title: "title", Body: "first"}
	if err := dispatcher.Enqueue(registration, notification); err != nil {
		t.Fatal(err)
	}
	notification.Body = "duplicate"
	if err := dispatcher.Enqueue(registration, notification); err != nil {
		t.Fatal(err)
	}
	records := queue.ListDeliveries(10)
	if len(records) != 1 || records[0].Notification.Body != "first" || records[0].Status != domain.DeliveryStatusAcked || sender.calls != 1 {
		t.Fatalf("duplicate changed durable delivery: records=%+v sends=%d", records, sender.calls)
	}
	if got := records[0].ExpiresAt.Sub(records[0].CreatedAt); got != 2*time.Hour {
		t.Fatalf("stream TTL=%v", got)
	}
}

func TestInstallationLocksAreReclaimed(t *testing.T) {
	dispatcher := New(nil, nil, nil, nil, nil)
	unlock := dispatcher.lockInstallation("device")
	other := dispatcher.lockInstallation("other")
	other()
	started := make(chan struct{})
	done := make(chan struct{})
	go func() {
		close(started)
		release := dispatcher.lockInstallation("device")
		release()
		close(done)
	}()
	<-started
	unlock()
	<-done
	dispatcher.mu.Lock()
	defer dispatcher.mu.Unlock()
	if len(dispatcher.locks) != 0 {
		t.Fatalf("idle installation locks leaked: %v", dispatcher.locks)
	}
}

func TestImmediateSocketAckRemainsTerminal(t *testing.T) {
	registrations := memory.NewRegistrationStore()
	registration := domain.Registration{
		InstallationID: "device",
		DeviceSecret:   "secret",
		Provider:       "embedded_socket",
	}
	if err := registrations.Upsert(registration); err != nil {
		t.Fatal(err)
	}
	queue := memory.NewDeliveryStore()
	var dispatcher *Dispatcher
	var calls int
	dispatcher = New(registrations, queue, nil, func(installationID string, notification domain.Notification) error {
		calls++
		dispatcher.Acknowledge(installationID, notification.EventID)
		return nil
	}, func(domain.AuditRecord) {})
	if err := dispatcher.Enqueue(registration, domain.Notification{EventID: "event", Body: "test"}); err != nil {
		t.Fatal(err)
	}
	records := queue.ListDeliveries(10)
	if len(records) != 1 || records[0].Status != domain.DeliveryStatusAcked || records[0].AckedAt.IsZero() {
		t.Fatalf("immediate ACK was overwritten: %+v", records)
	}
	dispatcher.Flush(registration.InstallationID)
	if calls != 1 {
		t.Fatalf("acknowledged notification sent %d times", calls)
	}
}
