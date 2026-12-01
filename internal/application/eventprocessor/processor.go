// Package eventprocessor owns channel-state coordination and notification fanout.
// It is independent of ingress transport, HTTP, worker scheduling and concrete storage.
package eventprocessor

import (
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"time"

	"github.com/0xDive/ferventio-backend/internal/application/internal/keylock"
	"github.com/0xDive/ferventio-backend/internal/domain"
)

type Processor struct {
	registrations domain.RegistrationLister
	state         domain.ChannelNotificationStateRepository
	enqueue       func(domain.Registration, domain.Notification) error
	audit         func(domain.AuditRecord)
	log           *slog.Logger
	locks         keylock.Locker
}

func New(
	registrations domain.RegistrationLister,
	state domain.ChannelNotificationStateRepository,
	enqueue func(domain.Registration, domain.Notification) error,
	audit func(domain.AuditRecord),
	log *slog.Logger,
) *Processor {
	return &Processor{
		registrations: registrations,
		state:         state,
		enqueue:       enqueue,
		audit:         audit,
		log:           log,
	}
}

// Process routes an event and commits channel state only after every matching
// installation has a durable delivery. Retrying preserves the event ID.
func (p *Processor) Process(messageID string, envelope domain.EventSubEnvelope) error {
	var (
		channelID        string
		channelTitle     string
		channelCategory  string
		saveChannelState bool
	)
	if envelope.Subscription.Type == "channel.update" {
		channelID = envelope.BroadcasterID()
		channelTitle, channelCategory = envelope.ChannelUpdate()
		unlock := p.locks.Lock(channelID)
		defer unlock()

		titleChanged, gameChanged, initialized, err := p.state.ChannelStateChanges(
			channelID,
			channelTitle,
			channelCategory,
		)
		if err != nil {
			return fmt.Errorf("inspect channel notification state: %w", err)
		}
		if initialized {
			if err := p.state.SaveChannelState(channelID, channelTitle, channelCategory, time.Now().UTC()); err != nil {
				return fmt.Errorf("initialize channel notification state: %w", err)
			}
			p.audit(domain.AuditRecord{
				Action:    "eventsub.process",
				Status:    "state_initialized",
				EventID:   messageID,
				ChannelID: channelID,
				Detail:    envelope.Subscription.Type,
			})
			return nil
		}
		if !titleChanged && !gameChanged {
			p.audit(domain.AuditRecord{
				Action:    "eventsub.process",
				Status:    "unchanged",
				EventID:   messageID,
				ChannelID: channelID,
				Detail:    envelope.Subscription.Type,
			})
			return nil
		}
		// Computed state flags are transient routing input, not a mutation of
		// the persisted EventSub payload (memory adapters may share the map).
		envelope.Event = maps.Clone(envelope.Event)
		envelope.Event["_ferventio_title_changed"] = titleChanged
		envelope.Event["_ferventio_game_changed"] = gameChanged
		saveChannelState = true
	}

	matched := 0
	var deliveryErrors []error
	registrations, err := p.registrations.List()
	if err != nil {
		return fmt.Errorf("list registrations for EventSub: %w", err)
	}
	now := time.Now().UTC()
	for _, registration := range registrations {
		notification, ok := domain.RouteEventSubNotification(
			messageID,
			envelope,
			registration,
			now,
		)
		if !ok {
			continue
		}
		matched++
		if err := p.enqueue(registration, notification); err != nil {
			deliveryErrors = append(deliveryErrors, fmt.Errorf("%s: %w", registration.InstallationID, err))
			p.log.Warn(
				"EventSub push delivery failed",
				"event_id", messageID,
				"installation", registration.InstallationID,
				"error", err,
			)
		}
	}
	if len(deliveryErrors) > 0 {
		p.audit(domain.AuditRecord{
			Action:  "eventsub.process",
			Status:  "retry_pending",
			EventID: messageID,
			Detail:  fmt.Sprintf("type=%s matched=%d failed=%d", envelope.Subscription.Type, matched, len(deliveryErrors)),
		})
		return errors.Join(deliveryErrors...)
	}
	if saveChannelState {
		if err := p.state.SaveChannelState(channelID, channelTitle, channelCategory, time.Now().UTC()); err != nil {
			return fmt.Errorf("save channel notification state: %w", err)
		}
	}
	p.audit(domain.AuditRecord{
		Action:  "eventsub.process",
		Status:  "processed",
		EventID: messageID,
		Detail:  fmt.Sprintf("type=%s matched=%d", envelope.Subscription.Type, matched),
	})
	return nil
}
