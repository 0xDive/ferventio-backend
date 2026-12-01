// Package settingssync owns the settings backup use cases. HTTP and session
// authentication remain outside; the caller provides an authenticated identity.
package settingssync

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/0xDive/ferventio-backend/internal/domain"
)

type Service struct {
	store domain.SettingsSyncRepository
	audit func(domain.AuditRecord)
}

func New(store domain.SettingsSyncRepository, audit func(domain.AuditRecord)) *Service {
	return &Service{store: store, audit: audit}
}

// InvalidPayloadError is a client-facing backup validation error. Storage
// failures retain their separate error identities and must not be sent verbatim.
type InvalidPayloadError struct {
	message string
}

func (e *InvalidPayloadError) Error() string { return e.message }

type settingsBackupHeader struct {
	Format        string `json:"format"`
	FormatVersion int    `json:"formatVersion"`
	AppVersion    string `json:"appVersion"`
	ContentHash   string `json:"contentHash"`
}


func (s *Service) Current(userID string) (domain.SettingsSyncSnapshot, bool, error) {
	return s.store.Current(userID)
}

// Put validates the original client backup before persisting a revision.
func (s *Service) Put(userID, installationID string, baseRevision int64, force bool, payload json.RawMessage) (domain.SettingsSyncSnapshot, error) {
	header, err := validateSettingsSyncPayload(payload)
	if err != nil {
		return domain.SettingsSyncSnapshot{}, err
	}
	snapshot, err := s.store.Put(userID, installationID, baseRevision, force, header.AppVersion, header.ContentHash, payload)
	if err != nil {
		return snapshot, err
	}
	s.audit(domain.AuditRecord{
		Action:         "settings.sync.put",
		Status:         "ok",
		InstallationID: installationID,
		UserID:         userID,
		Detail:         fmt.Sprintf("revision=%d force=%t", snapshot.Revision, force),
	})
	return snapshot, nil
}

// HistoryEntry intentionally has no settings payload.
type HistoryEntry struct {
	Revision                int64     `json:"revision"`
	UpdatedAt               time.Time `json:"updatedAt"`
	UpdatedByInstallationID string    `json:"updatedByInstallationId"`
	AppVersion              string    `json:"appVersion,omitempty"`
	ContentHash             string    `json:"contentHash"`
}

func (s *Service) History(userID string) ([]HistoryEntry, error) {
	history, err := s.store.History(userID)
	if err != nil {
		return nil, err
	}
	result := make([]HistoryEntry, 0, len(history))
	for _, snapshot := range history {
		result = append(result, HistoryEntry{
			Revision:                snapshot.Revision,
			UpdatedAt:               snapshot.UpdatedAt,
			UpdatedByInstallationID: snapshot.UpdatedByInstallationID,
			AppVersion:              snapshot.AppVersion,
			ContentHash:             snapshot.ContentHash,
		})
	}
	return result, nil
}

func (s *Service) Restore(userID, installationID string, revision int64) (domain.SettingsSyncSnapshot, error) {
	snapshot, err := s.store.Restore(userID, installationID, revision)
	if err != nil {
		return snapshot, err
	}
	s.audit(domain.AuditRecord{
		Action:         "settings.sync.restore",
		Status:         "ok",
		InstallationID: installationID,
		UserID:         userID,
		Detail:         fmt.Sprintf("source_revision=%d new_revision=%d", revision, snapshot.Revision),
	})
	return snapshot, nil
}

func validateSettingsSyncPayload(payload json.RawMessage) (settingsBackupHeader, error) {
	if len(payload) == 0 || len(payload) > maxSettingsSyncPayloadBytes || !json.Valid(payload) {
		return settingsBackupHeader{}, &InvalidPayloadError{message: "invalid settings payload"}
	}
	var header settingsBackupHeader
	if err := json.Unmarshal(payload, &header); err != nil {
		return settingsBackupHeader{}, &InvalidPayloadError{message: "invalid settings backup envelope"}
	}
	if header.Format != settingsBackupFormat || !isSupportedSettingsBackupVersion(header.FormatVersion) {
		return settingsBackupHeader{}, &InvalidPayloadError{message: "unsupported settings backup format"}
	}
	if len(header.AppVersion) == 0 || len(header.AppVersion) > 40 {
		return settingsBackupHeader{}, &InvalidPayloadError{message: "invalid settings app version"}
	}
	if len(header.ContentHash) != 64 {
		return settingsBackupHeader{}, &InvalidPayloadError{message: "invalid settings content hash"}
	}
	for _, character := range header.ContentHash {
		if !((character >= '0' && character <= '9') || (character >= 'a' && character <= 'f')) {
			return settingsBackupHeader{}, &InvalidPayloadError{message: "invalid settings content hash"}
		}
	}
	return header, nil
}

func isSupportedSettingsBackupVersion(version int) bool {
	return version >= minimumSettingsBackupVersion && version <= maximumSettingsBackupVersion
}

const settingsBackupFormat = "ferventio-settings-backup"
const minimumSettingsBackupVersion = 1
const maximumSettingsBackupVersion = 2
const maxSettingsSyncPayloadBytes = 1 << 20
const MaxRequestBytes = maxSettingsSyncPayloadBytes + 32_768
