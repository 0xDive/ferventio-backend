// Package delivery owns notification enqueue, transport dispatch and local
// installation serialization. It does not depend on HTTP or WebSocket framing.
package delivery

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/0xDive/ferventio-backend/internal/domain"
	"github.com/0xDive/ferventio-backend/internal/security"
)

const deliveryWorkerConcurrency = 8

type Sender interface {
	Send(context.Context, domain.Registration, domain.Notification) error
}

type RegistrationReader interface {
	Get(installationID string) (domain.Registration, error)
	List() ([]domain.Registration, error)
}

type Dispatcher struct {
	registrations RegistrationReader
	queue         domain.NotificationDeliveryRepository
	sender        Sender
	sendSocket    func(string, domain.Notification) error
	audit         func(domain.AuditRecord)

	mu    sync.Mutex
	locks map[string]*installationLock
}

type installationLock struct {
	mu   sync.Mutex
	refs int
}

func New(
	registrations RegistrationReader,
	queue domain.NotificationDeliveryRepository,
	sender Sender,
	sendSocket func(string, domain.Notification) error,
	audit func(domain.AuditRecord),
) *Dispatcher {
	return &Dispatcher{
		registrations: registrations,
		queue:         queue,
		sender:        sender,
		sendSocket:    sendSocket,
		audit:         audit,
		locks:         make(map[string]*installationLock),
	}
}

// lockInstallation keeps a lock alive while any caller is using or waiting
// for it; the final release removes idle keys rather than growing forever.
func (d *Dispatcher) lockInstallation(installationID string) func() {
	d.mu.Lock()
	lock := d.locks[installationID]
	if lock == nil {
		lock = &installationLock{}
		d.locks[installationID] = lock
	}
	lock.refs++
	d.mu.Unlock()
	lock.mu.Lock()
	return func() {
		lock.mu.Unlock()
		d.mu.Lock()
		lock.refs--
		if lock.refs == 0 {
			delete(d.locks, installationID)
		}
		d.mu.Unlock()
	}
}

// Enqueue persists a notification before attempting delivery. A transport
// failure does not invalidate the durable enqueue.
func (d *Dispatcher) Enqueue(
	registration domain.Registration,
	notification domain.Notification,
) error {
	now := time.Now().UTC()
	if notification.EventID == "" {
		eventID, err := security.RandomToken("pe_", 18)
		if err != nil {
			return fmt.Errorf("create event id: %w", err)
		}
		notification.EventID = eventID
	}
	if notification.Type == "" {
		notification.Type = "generic"
	}
	if notification.CreatedAtEpochMillis == 0 {
		notification.CreatedAtEpochMillis = now.UnixMilli()
	}
	deliveryID, err := security.RandomToken("pd_", 18)
	if err != nil {
		return fmt.Errorf("create delivery id: %w", err)
	}
	_, created, err := d.queue.Enqueue(domain.DeliveryRecord{
		ID:             deliveryID,
		EventID:        notification.EventID,
		InstallationID: registration.InstallationID,
		Notification:   notification,
		Status:         domain.DeliveryStatusPending,
		AvailableAt:    now,
		ExpiresAt:      now.Add(notificationTTL(notification.Type)),
		CreatedAt:      now,
	})
	if err != nil {
		return fmt.Errorf("enqueue notification: %w", err)
	}
	if created {
		d.audit(domain.AuditRecord{
			Action:         "push.delivery.enqueue",
			Status:         "pending",
			InstallationID: registration.InstallationID,
			UserID:         registration.UserID,
			ChannelID:      notification.ChannelID,
			EventID:        notification.EventID,
			Detail:         notification.Type,
		})
	}
	d.Flush(registration.InstallationID)
	return nil
}

// Acknowledge records a client acknowledgement and its audit entry.
func (d *Dispatcher) Acknowledge(installationID, eventID string) {
	if err := d.queue.Ack(installationID, eventID, time.Now().UTC()); err == nil {
		d.audit(domain.AuditRecord{
			Action:         "push.delivery.ack",
			Status:         "acked",
			InstallationID: installationID,
			EventID:        eventID,
		})
	}
}

// Resume applies the client's last acknowledged event when reconnecting.
func (d *Dispatcher) Resume(installationID, lastEventID string) {
	_ = d.queue.AckThrough(installationID, lastEventID, time.Now().UTC())
}

// Flush serializes delivery for one installation without blocking unrelated devices.
func (d *Dispatcher) Flush(installationID string) {
	unlock := d.lockInstallation(installationID)
	defer unlock()

	registration, err := d.registrations.Get(installationID)
	if err != nil {
		return
	}
	for _, record := range d.queue.PendingForInstallation(installationID, 100, time.Now().UTC()) {
		payload := record.Notification
		payload.EventID = record.EventID
		if registration.Provider == "embedded_socket" {
			err = d.sendSocket(installationID, payload)
			if err != nil {
				if !errors.Is(err, domain.ErrRegistrationNotFound) {
					_ = d.queue.MarkFailed(record.ID, err, time.Now().UTC())
				}
				return
			}
			_ = d.queue.MarkSent(record.ID, time.Now().UTC())
			continue
		}

		if d.sender == nil {
			err = errors.New("push sender is not configured")
		} else {
			sendContext, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			err = d.sender.Send(sendContext, registration, payload)
			cancel()
		}
		if err != nil {
			_ = d.queue.MarkFailed(record.ID, err, time.Now().UTC())
			d.audit(domain.AuditRecord{
				Action:         "push.delivery.send",
				Status:         "failed",
				InstallationID: registration.InstallationID,
				UserID:         registration.UserID,
				ChannelID:      payload.ChannelID,
				EventID:        payload.EventID,
				Detail:         err.Error(),
			})
			// A failed transport is likely to fail every queued item for the same
			// installation. Stop after one attempt so one slow/broken endpoint cannot
			// monopolize this flush for up to the whole pending batch.
			return
		}
		sentAt := time.Now().UTC()
		_ = d.queue.MarkSent(record.ID, sentAt)
		_ = d.queue.Ack(registration.InstallationID, record.EventID, sentAt)
		d.audit(domain.AuditRecord{
			Action:         "push.delivery.send",
			Status:         "acked",
			InstallationID: registration.InstallationID,
			UserID:         registration.UserID,
			ChannelID:      payload.ChannelID,
			EventID:        payload.EventID,
			Detail:         payload.Type,
		})
	}
}

func (d *Dispatcher) flushPendingInstallations(ctx context.Context) {
	registrations, err := d.registrations.List()
	if err != nil {
		d.audit(domain.AuditRecord{Action: "push.delivery.scan", Status: "failed", Detail: err.Error()})
		return
	}
	workerCount := min(deliveryWorkerConcurrency, len(registrations))
	if workerCount == 0 {
		return
	}
	jobs := make(chan string)
	var workers sync.WaitGroup
	for index := 0; index < workerCount; index++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for installationID := range jobs {
				if ctx.Err() != nil {
					return
				}
				d.Flush(installationID)
			}
		}()
	}
	for _, registration := range registrations {
		select {
		case <-ctx.Done():
			close(jobs)
			workers.Wait()
			return
		case jobs <- registration.InstallationID:
		}
	}
	close(jobs)
	workers.Wait()
}

// Run performs periodic flushes and existing retention maintenance.
func (d *Dispatcher) Run(ctx context.Context) {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			d.flushPendingInstallations(ctx)
			_ = d.queue.Cleanup(time.Now().UTC())
		}
	}
}

func notificationTTL(eventType string) time.Duration {
	switch eventType {
	case "title_change", "game_change":
		return 30 * time.Minute
	case "stream_online":
		return 2 * time.Hour
	default:
		return 24 * time.Hour
	}
}
