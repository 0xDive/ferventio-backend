package delivery

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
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
	dispatcher := New(store, deliveries, sender, nil, func(domain.AuditRecord) {}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := dispatcher.Enqueue(stored, domain.Notification{
		EventID: "event-1", Type: "mention", Title: "title", Body: "body",
	}); err != nil {
		t.Fatal(err)
	}
	records, err := deliveries.ListDeliveries(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 || records[0].Status != domain.DeliveryStatusPending || records[0].AttemptCount != 1 {
		t.Fatalf("after failure = %#v", records)
	}

	time.Sleep(1100 * time.Millisecond)
	dispatcher.Flush("device-1")

	records, err = deliveries.ListDeliveries(10)
	if err != nil {
		t.Fatal(err)
	}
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
	dispatcher := New(store, deliveries, sender, nil, func(domain.AuditRecord) {}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	dispatcher.Flush(registration.InstallationID)
	if sender.calls != 1 {
		t.Fatalf("sender calls = %d, want 1 after first transport failure", sender.calls)
	}
	records, err := deliveries.ListDeliveries(10)
	if err != nil {
		t.Fatal(err)
	}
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
	dispatcher := New(store, queue, sender, nil, func(domain.AuditRecord) {}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	notification := domain.Notification{EventID: "event", Type: "stream_online", Title: "title", Body: "first"}
	if err := dispatcher.Enqueue(registration, notification); err != nil {
		t.Fatal(err)
	}
	notification.Body = "duplicate"
	if err := dispatcher.Enqueue(registration, notification); err != nil {
		t.Fatal(err)
	}
	records, err := queue.ListDeliveries(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 || records[0].Notification.Body != "first" || records[0].Status != domain.DeliveryStatusAcked || sender.calls != 1 {
		t.Fatalf("duplicate changed durable delivery: records=%+v sends=%d", records, sender.calls)
	}
	if got := records[0].ExpiresAt.Sub(records[0].CreatedAt); got != 2*time.Hour {
		t.Fatalf("stream TTL=%v", got)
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
	}, func(domain.AuditRecord) {}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := dispatcher.Enqueue(registration, domain.Notification{EventID: "event", Body: "test"}); err != nil {
		t.Fatal(err)
	}
	records, err := queue.ListDeliveries(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 || records[0].Status != domain.DeliveryStatusAcked || records[0].AckedAt.IsZero() {
		t.Fatalf("immediate ACK was overwritten: %+v", records)
	}
	dispatcher.Flush(registration.InstallationID)
	if calls != 1 {
		t.Fatalf("acknowledged notification sent %d times", calls)
	}
}

type failingDeliveryStore struct {
	domain.NotificationDeliveryRepository
	readErr error
	ackErr  error
}

func (s *failingDeliveryStore) PendingForInstallation(installationID string, limit int, now time.Time) ([]domain.DeliveryRecord, error) {
	if s.readErr != nil {
		return nil, s.readErr
	}
	return s.NotificationDeliveryRepository.PendingForInstallation(installationID, limit, now)
}

func (s *failingDeliveryStore) Ack(installationID, eventID string, at time.Time) error {
	if s.ackErr != nil {
		return s.ackErr
	}
	return s.NotificationDeliveryRepository.Ack(installationID, eventID, at)
}

func TestDeliveryReadFailurePreservesDurableEnqueue(t *testing.T) {
	registrations := memory.NewRegistrationStore()
	registration := domain.Registration{InstallationID: "device", DeviceSecret: "secret", Provider: "fcm"}
	if err := registrations.Upsert(registration); err != nil {
		t.Fatal(err)
	}
	durable := memory.NewDeliveryStore()
	queue := &failingDeliveryStore{NotificationDeliveryRepository: durable, readErr: errors.New("read unavailable")}
	sender := &retryTestSender{}
	var logs bytes.Buffer
	dispatcher := New(registrations, queue, sender, nil, func(domain.AuditRecord) {}, slog.New(slog.NewTextHandler(&logs, nil)))
	if err := dispatcher.Enqueue(registration, domain.Notification{EventID: "event", Body: "test"}); err != nil {
		t.Fatalf("durable enqueue incorrectly failed: %v", err)
	}
	if sender.calls != 0 || !strings.Contains(logs.String(), "load pending notifications") {
		t.Fatalf("read failure was not observable or attempted transport: %s", logs.String())
	}
	queue.readErr = nil
	dispatcher.Flush(registration.InstallationID)
	records, err := durable.ListDeliveries(10)
	if err != nil || len(records) != 1 || records[0].Status != domain.DeliveryStatusAcked || sender.calls != 1 {
		t.Fatalf("recovered delivery: %+v calls=%d err=%v", records, sender.calls, err)
	}
}

func TestProviderAckWriteFailureDoesNotClaimSuccess(t *testing.T) {
	registrations := memory.NewRegistrationStore()
	registration := domain.Registration{InstallationID: "device", DeviceSecret: "secret", Provider: "fcm"}
	if err := registrations.Upsert(registration); err != nil {
		t.Fatal(err)
	}
	durable := memory.NewDeliveryStore()
	queue := &failingDeliveryStore{NotificationDeliveryRepository: durable, ackErr: errors.New("ack unavailable")}
	sender := &retryTestSender{}
	var logs bytes.Buffer
	var audit []domain.AuditRecord
	dispatcher := New(registrations, queue, sender, nil, func(record domain.AuditRecord) {
		audit = append(audit, record)
	}, slog.New(slog.NewTextHandler(&logs, nil)))
	if err := dispatcher.Enqueue(registration, domain.Notification{EventID: "event", Body: "test"}); err != nil {
		t.Fatal(err)
	}
	for _, record := range audit {
		if record.Status == "acked" {
			t.Fatal("failed acknowledgement emitted successful audit")
		}
	}
	records, err := durable.ListDeliveries(10)
	if err != nil || len(records) != 1 || records[0].Status != domain.DeliveryStatusSent ||
		!strings.Contains(logs.String(), "persist provider acknowledgement") {
		t.Fatalf("failed ACK not preserved or logged: %+v err=%v logs=%s", records, err, logs.String())
	}
}

func TestQueuedModerationChecksLatestRegistration(t *testing.T) {
	for _, tc := range []struct {
		name      string
		update    func(*domain.Registration)
		wantCalls int
	}{
		{"retained", func(r *domain.Registration) {}, 2},
		{"revoked", func(r *domain.Registration) { r.ModeratorChannelIDs = []string{"b"} }, 1},
		{"left", func(r *domain.Registration) { r.ChannelIDs = nil }, 1},
		{"disabled", func(r *domain.Registration) { r.NotificationRules = []string{"reply"} }, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := memory.NewRegistrationStore()
			r := domain.Registration{InstallationID: "device", DeviceSecret: "secret", Provider: "apns", Platform: "ios", UserID: "m", ChannelIDs: []string{"a"}, ModeratorChannelIDs: []string{"a"}}
			if err := store.Upsert(r); err != nil {
				t.Fatal(err)
			}
			d := memory.NewDeliveryStore()
			sender := &retryTestSender{}
			dispatcher := New(store, d, sender, nil, func(domain.AuditRecord) {}, slog.New(slog.NewTextHandler(io.Discard, nil)))
			now := time.Now().UTC()
			for i, kind := range []string{"moderation_action", "reply"} {
				_, _, err := d.Enqueue(domain.DeliveryRecord{ID: kind, EventID: kind, InstallationID: r.InstallationID, Status: domain.DeliveryStatusPending,
					Notification: domain.Notification{Type: kind, ChannelID: "a", Body: "example"}, CreatedAt: now.Add(time.Duration(i) * time.Millisecond), AvailableAt: now, ExpiresAt: now.Add(time.Hour)})
				if err != nil {
					t.Fatal(err)
				}
			}
			tc.update(&r)
			if err := store.Upsert(r); err != nil {
				t.Fatal(err)
			}
			dispatcher.Flush(r.InstallationID)
			dispatcher.Flush(r.InstallationID)
			if sender.calls != tc.wantCalls {
				t.Fatalf("got %d sends, want %d", sender.calls, tc.wantCalls)
			}
			if pending, err := d.PendingForInstallation(r.InstallationID, 10, time.Now().UTC()); err != nil || len(pending) != 0 {
				t.Fatal("queue still contains suppressed records")
			}
		})
	}
}
