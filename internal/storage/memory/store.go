package memory

import (
	"sort"
	"strings"
	"sync"

	"github.com/0xDive/ferventio-backend/internal/domain"
	"github.com/0xDive/ferventio-backend/internal/security"
)

type Store struct {
	mu            sync.RWMutex
	registrations map[string]domain.Registration
}

// OpenStore returns an isolated in-memory repository. Production uses PostgresStorage.
// The path argument is retained for source compatibility with the unit-test suite.
func OpenStore(_ string) (*Store, error) {
	return &Store{registrations: make(map[string]domain.Registration)}, nil
}

func (s *Store) Upsert(registration domain.Registration) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	providedSecret := registration.DeviceSecret
	if providedSecret == "" {
		return domain.ErrDeviceSecretMismatch
	}
	if existing, ok := s.registrations[registration.InstallationID]; ok &&
		!registrationSecretMatches(existing, providedSecret) {
		return domain.ErrDeviceSecretMismatch
	}
	registration.DeviceSecretHash = security.HashSecret(providedSecret)
	registration.DeviceSecret = ""
	registration.NotificationChannelRules = cloneNotificationChannelRules(registration.NotificationChannelRules)
	registration.NotificationChannelMutedUntilEpochMillis =
		cloneNotificationChannelMutedUntilEpochMillis(
			registration.NotificationChannelMutedUntilEpochMillis,
		)
	s.registrations[registration.InstallationID] = registration
	return s.persistLocked()
}

func (s *Store) List() []domain.Registration {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make([]domain.Registration, 0, len(s.registrations))
	for _, registration := range s.registrations {
		registration.DeviceSecret = ""
		registration.DeviceSecretHash = ""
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
		result = append(result, registration)
	}
	return result
}

func (s *Store) Get(installationID string) (domain.Registration, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	registration, ok := s.registrations[installationID]
	if !ok {
		return domain.Registration{}, domain.ErrRegistrationNotFound
	}
	registration.DeviceSecret = ""
	registration.DeviceSecretHash = ""
	registration.NotificationChannelRules = cloneNotificationChannelRules(registration.NotificationChannelRules)
	registration.NotificationChannelMutedUntilEpochMillis =
		cloneNotificationChannelMutedUntilEpochMillis(
			registration.NotificationChannelMutedUntilEpochMillis,
		)
	return registration, nil
}

func (s *Store) Authenticate(installationID, deviceSecret string) (domain.Registration, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	registration, ok := s.registrations[installationID]
	if !ok {
		return domain.Registration{}, domain.ErrRegistrationNotFound
	}
	if !registrationSecretMatches(registration, deviceSecret) {
		return domain.Registration{}, domain.ErrDeviceSecretMismatch
	}
	registration.DeviceSecret = ""
	registration.DeviceSecretHash = ""
	registration.NotificationChannelRules = cloneNotificationChannelRules(registration.NotificationChannelRules)
	registration.NotificationChannelMutedUntilEpochMillis =
		cloneNotificationChannelMutedUntilEpochMillis(
			registration.NotificationChannelMutedUntilEpochMillis,
		)
	return registration, nil
}

func (s *Store) Delete(installationID, deviceSecret string) error {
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
func (s *Store) DeleteForAccount(userID string, installationIDs []string) ([]string, error) {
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

func (s *Store) persistLocked() error {
	return nil
}
