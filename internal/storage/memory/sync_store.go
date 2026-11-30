package memory

import (
	"encoding/json"
	"errors"
	"sort"
	"sync"
	"time"

	"github.com/0xDive/ferventio-backend/internal/domain"
)

type SettingsSyncStore struct {
	mu    sync.RWMutex
	state domain.SettingsSyncDiskState
}

func OpenSettingsSyncStore(_ string) (*SettingsSyncStore, error) {
	return newMemorySettingsSyncStore(), nil
}
func newMemorySettingsSyncStore() *SettingsSyncStore {
	return &SettingsSyncStore{
		state: domain.SettingsSyncDiskState{
			Version: 1,
			Users:   map[string]domain.SettingsSyncUserState{},
		},
	}
}

func (s *SettingsSyncStore) Current(userID string) (domain.SettingsSyncSnapshot, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	state, ok := s.state.Users[userID]
	if !ok || state.Current == nil {
		return domain.SettingsSyncSnapshot{}, false
	}
	return cloneSettingsSyncSnapshot(*state.Current), true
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
	userState := s.state.Users[userID]
	currentRevision := int64(0)
	if userState.Current != nil {
		currentRevision = userState.Current.Revision
	}
	if !force && baseRevision != currentRevision {
		if userState.Current == nil {
			return domain.SettingsSyncSnapshot{}, domain.ErrSettingsSyncConflict
		}
		return cloneSettingsSyncSnapshot(*userState.Current), domain.ErrSettingsSyncConflict
	}
	if userState.Current != nil && userState.Current.ContentHash == contentHash {
		return cloneSettingsSyncSnapshot(*userState.Current), nil
	}

	if !json.Valid(payload) {
		return domain.SettingsSyncSnapshot{}, errors.New("settings payload must contain valid JSON")
	}
	return s.appendRevisionLocked(userID, installationID, appVersion, contentHash, payload), nil
}

// appendRevisionLocked is the common revision write path. Restore deliberately
// calls it directly because a restore creates a new revision even when the
// restored content is identical to the current snapshot.
func (s *SettingsSyncStore) appendRevisionLocked(
	userID, installationID, appVersion, contentHash string,
	payload json.RawMessage,
) domain.SettingsSyncSnapshot {
	userState := s.state.Users[userID]
	currentRevision := int64(0)
	if userState.Current != nil {
		currentRevision = userState.Current.Revision
	}

	next := domain.SettingsSyncSnapshot{
		Revision:                currentRevision + 1,
		UpdatedAt:               time.Now().UTC(),
		UpdatedByInstallationID: installationID,
		AppVersion:              appVersion,
		ContentHash:             contentHash,
		Payload:                 append(json.RawMessage(nil), payload...),
	}
	if userState.Current != nil {
		userState.History = append([]domain.SettingsSyncSnapshot{cloneSettingsSyncSnapshot(*userState.Current)}, userState.History...)
		if len(userState.History) > domain.MaxSettingsSyncHistory {
			userState.History = userState.History[:domain.MaxSettingsSyncHistory]
		}
	}
	userState.Current = &next
	s.state.Users[userID] = userState
	return cloneSettingsSyncSnapshot(next)
}

func (s *SettingsSyncStore) History(userID string) []domain.SettingsSyncSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	userState, ok := s.state.Users[userID]
	if !ok {
		return nil
	}
	result := make([]domain.SettingsSyncSnapshot, 0, len(userState.History)+1)
	if userState.Current != nil {
		result = append(result, cloneSettingsSyncSnapshot(*userState.Current))
	}
	for _, snapshot := range userState.History {
		result = append(result, cloneSettingsSyncSnapshot(snapshot))
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Revision > result[j].Revision })
	return result
}

func (s *SettingsSyncStore) Restore(
	userID string,
	installationID string,
	revision int64,
) (domain.SettingsSyncSnapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	userState, ok := s.state.Users[userID]
	if !ok {
		return domain.SettingsSyncSnapshot{}, domain.ErrSettingsSyncRevisionNotFound
	}
	var source *domain.SettingsSyncSnapshot
	if userState.Current != nil && userState.Current.Revision == revision {
		copy := cloneSettingsSyncSnapshot(*userState.Current)
		source = &copy
	} else {
		for _, candidate := range userState.History {
			if candidate.Revision == revision {
				copy := cloneSettingsSyncSnapshot(candidate)
				source = &copy
				break
			}
		}
	}
	if source == nil {
		return domain.SettingsSyncSnapshot{}, domain.ErrSettingsSyncRevisionNotFound
	}
	return s.appendRevisionLocked(userID, installationID, source.AppVersion, source.ContentHash, source.Payload), nil
}

func cloneSettingsSyncSnapshot(snapshot domain.SettingsSyncSnapshot) domain.SettingsSyncSnapshot {
	snapshot.Payload = append(json.RawMessage(nil), snapshot.Payload...)
	return snapshot
}

// NewSettingsSyncStore creates an isolated in-memory settings repository.
func NewSettingsSyncStore() *SettingsSyncStore { return newMemorySettingsSyncStore() }
