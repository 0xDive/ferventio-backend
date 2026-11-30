package memory

import (
	"sort"
	"strings"
	"sync"

	"github.com/0xDive/ferventio-backend/internal/domain"
	"github.com/0xDive/ferventio-backend/internal/security"
)

type RegistrationStore struct {
	mu            sync.RWMutex
	registrations map[string]domain.Registration
}

// NewRegistrationStore creates an isolated in-memory registration repository.
func NewRegistrationStore() *RegistrationStore {
	return &RegistrationStore{registrations: make(map[string]domain.Registration)}
}

func (s *RegistrationStore) Upsert(registration domain.Registration) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	providedSecret := registration.DeviceSecret
	if strings.TrimSpace(registration.InstallationID) == "" || providedSecret == "" {
		return domain.ErrDeviceSecretMismatch
	}
	if existing, ok := s.registrations[registration.InstallationID]; ok &&
		!registrationSecretMatches(existing, providedSecret) {
		return domain.ErrDeviceSecretMismatch
	}
	registration.DeviceSecretHash = security.HashSecret(providedSecret)
	registration.DeviceSecret = ""
	registration = cloneRegistration(registration)
	s.registrations[registration.InstallationID] = registration
	return s.persistLocked()
}

func (s *RegistrationStore) List() []domain.Registration {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make([]domain.Registration, 0, len(s.registrations))
	for _, registration := range s.registrations {
		result = append(result, publicRegistration(registration))
	}
	return result
}

func (s *RegistrationStore) Get(installationID string) (domain.Registration, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	registration, ok := s.registrations[installationID]
	if !ok {
		return domain.Registration{}, domain.ErrRegistrationNotFound
	}
	return publicRegistration(registration), nil
}

func (s *RegistrationStore) Authenticate(installationID, deviceSecret string) (domain.Registration, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	registration, ok := s.registrations[installationID]
	if !ok {
		return domain.Registration{}, domain.ErrRegistrationNotFound
	}
	if !registrationSecretMatches(registration, deviceSecret) {
		return domain.Registration{}, domain.ErrDeviceSecretMismatch
	}
	return publicRegistration(registration), nil
}

func (s *RegistrationStore) Delete(installationID, deviceSecret string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	registration, ok := s.registrations[installationID]
	if !ok {
		return domain.ErrRegistrationNotFound
	}
	if !registrationSecretMatches(registration, deviceSecret) {
		return domain.ErrDeviceSecretMismatch
	}
	delete(s.registrations, installationID)
	return s.persistLocked()
}

// DeleteForAccount removes push registrations bound to one Twitch user or explicitly
// identified by the account auth store. It is an internal destructive operation and
// therefore does not accept device secrets.
func (s *RegistrationStore) DeleteForAccount(userID string, installationIDs []string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	userID = strings.TrimSpace(userID)
	targets := make(map[string]struct{}, len(installationIDs))
	for _, installationID := range installationIDs {
		if installationID = strings.TrimSpace(installationID); installationID != "" {
			targets[installationID] = struct{}{}
		}
	}
	removed := make([]string, 0)
	for installationID, registration := range s.registrations {
		_, explicitTarget := targets[installationID]
		if !explicitTarget && (userID == "" || registration.UserID != userID) {
			continue
		}
		removed = append(removed, installationID)
		delete(s.registrations, installationID)
	}
	if len(removed) == 0 {
		return nil, nil
	}
	sort.Strings(removed)
	if err := s.persistLocked(); err != nil {
		return nil, err
	}
	return removed, nil
}

// Registration snapshots must not share mutable slices or maps with callers.
// PostgreSQL returns detached values; the in-memory adapter must do the same.
func cloneRegistration(registration domain.Registration) domain.Registration {
	registration.ChannelIDs = append([]string(nil), registration.ChannelIDs...)
	registration.ModeratorChannelIDs = append([]string(nil), registration.ModeratorChannelIDs...)
	registration.NotificationRules = append([]string(nil), registration.NotificationRules...)
	registration.NotificationChannelRules = cloneNotificationChannelRules(registration.NotificationChannelRules)
	registration.NotificationChannelMutedUntilEpochMillis =
		cloneNotificationChannelMutedUntilEpochMillis(
			registration.NotificationChannelMutedUntilEpochMillis,
		)
	registration.HighlightPhrases = append([]string(nil), registration.HighlightPhrases...)
	registration.SelectedUserLogins = append([]string(nil), registration.SelectedUserLogins...)
	return registration
}

func publicRegistration(registration domain.Registration) domain.Registration {
	registration.DeviceSecret = ""
	registration.DeviceSecretHash = ""
	return cloneRegistration(registration)
}

func cloneNotificationChannelMutedUntilEpochMillis(value map[string]int64) map[string]int64 {
	if len(value) == 0 {
		return nil
	}
	result := make(map[string]int64, len(value))
	for channelID, mutedUntilEpochMillis := range value {
		result[channelID] = mutedUntilEpochMillis
	}
	return result
}

func cloneNotificationChannelRules(value map[string][]string) map[string][]string {
	if len(value) == 0 {
		return nil
	}
	result := make(map[string][]string, len(value))
	for channelID, rules := range value {
		result[channelID] = append([]string(nil), rules...)
	}
	return result
}

func registrationSecretMatches(registration domain.Registration, provided string) bool {
	if provided == "" {
		return false
	}
	if registration.DeviceSecretHash != "" {
		return security.EqualHash(registration.DeviceSecretHash, security.HashSecret(provided))
	}
	return security.EqualSecret(registration.DeviceSecret, provided)
}

func (s *RegistrationStore) persistLocked() error {
	return nil
}
