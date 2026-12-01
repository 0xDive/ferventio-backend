package memory

import (
	"encoding/json"
	"sort"
	"sync"
	"time"

	"github.com/0xDive/ferventio-backend/internal/domain"
)

type settingsSyncUserState struct {
	Current *domain.SettingsSyncSnapshot
	History []domain.SettingsSyncSnapshot
}

type SettingsSyncStore struct {
	mu    sync.RWMutex
	users map[string]settingsSyncUserState
}

var _ domain.SettingsSyncRepository = (*SettingsSyncStore)(nil)

// NewSettingsSyncStore creates an isolated in-memory settings repository.
func NewSettingsSyncStore() *SettingsSyncStore {
	return &SettingsSyncStore{
		users: make(map[string]settingsSyncUserState),
	}
}

func (s *SettingsSyncStore) Current(userID string) (domain.SettingsSyncSnapshot, bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	state, ok := s.users[userID]
	if !ok || state.Current == nil {
		return domain.SettingsSyncSnapshot{}, false, nil
	}
	return state.Current.Clone(), true, nil
}

func (s *SettingsSyncStore) Put(
	userID string,
	installationID string,
	baseRevision int64,
	force bool,
	appVersion string,
	contentHash string,
	payload json.RawMessage,
) (domain.SettingsSyncSnapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.putLocked(userID, installationID, baseRevision, force, appVersion, contentHash, payload)
}

func (s *SettingsSyncStore) putLocked(
	userID string,
	installationID string,
	baseRevision int64,
	force bool,
	appVersion string,
	contentHash string,
	payload json.RawMessage,
) (domain.SettingsSyncSnapshot, error) {
	next, appendRevision, err := domain.PlanSettingsPut(s.users[userID].Current, baseRevision, force, domain.SettingsSyncSnapshot{
		UpdatedByInstallationID: installationID,
		AppVersion:              appVersion,
		ContentHash:             contentHash,
		Payload:                 payload,
	}, time.Now().UTC())
	if err != nil || !appendRevision {
		return next, err
	}
	return s.appendRevisionLocked(userID, next), nil
}

// appendRevisionLocked commits a planned snapshot and retains bounded history.
func (s *SettingsSyncStore) appendRevisionLocked(userID string, next domain.SettingsSyncSnapshot) domain.SettingsSyncSnapshot {
	userState := s.users[userID]
	if userState.Current != nil {
		userState.History = append([]domain.SettingsSyncSnapshot{userState.Current.Clone()}, userState.History...)
		if len(userState.History) > domain.MaxSettingsSyncHistory {
			userState.History = userState.History[:domain.MaxSettingsSyncHistory]
		}
	}
	userState.Current = &next
	s.users[userID] = userState
	return next.Clone()
}

func (s *SettingsSyncStore) History(userID string) ([]domain.SettingsSyncSnapshot, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	userState, ok := s.users[userID]
	if !ok {
		return nil, nil
	}
	result := make([]domain.SettingsSyncSnapshot, 0, len(userState.History)+1)
	if userState.Current != nil {
		result = append(result, userState.Current.Clone())
	}
	for _, snapshot := range userState.History {
		result = append(result, snapshot.Clone())
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Revision > result[j].Revision })
	return result, nil
}

func (s *SettingsSyncStore) Restore(
	userID string,
	installationID string,
	revision int64,
) (domain.SettingsSyncSnapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	userState, ok := s.users[userID]
	if !ok {
		return domain.SettingsSyncSnapshot{}, domain.ErrSettingsSyncRevisionNotFound
	}
	var source *domain.SettingsSyncSnapshot
	if userState.Current != nil && userState.Current.Revision == revision {
		copy := userState.Current.Clone()
		source = &copy
	} else {
		for _, candidate := range userState.History {
			if candidate.Revision == revision {
				copy := candidate.Clone()
				source = &copy
				break
			}
		}
	}
	if source == nil {
		return domain.SettingsSyncSnapshot{}, domain.ErrSettingsSyncRevisionNotFound
	}
	source.UpdatedByInstallationID = installationID
	next := domain.NextSettingsRevision(userState.Current, *source, time.Now().UTC())
	return s.appendRevisionLocked(userID, next), nil
}
