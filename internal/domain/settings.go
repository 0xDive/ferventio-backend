package domain

import (
	"encoding/json"
	"errors"
	"time"
)

var (
	ErrSettingsSyncConflict         = errors.New("settings sync revision conflict")
	ErrSettingsSyncRevisionNotFound = errors.New("settings sync revision not found")
)

const MaxSettingsSyncHistory = 20

type SettingsSyncSnapshot struct {
	Revision                int64           `json:"revision"`
	UpdatedAt               time.Time       `json:"updatedAt"`
	UpdatedByInstallationID string          `json:"updatedByInstallationId"`
	AppVersion              string          `json:"appVersion,omitempty"`
	ContentHash             string          `json:"contentHash"`
	Payload                 json.RawMessage `json:"payload"`
}

// Clone detaches the mutable payload from repository and caller state.
func (s SettingsSyncSnapshot) Clone() SettingsSyncSnapshot {
	s.Payload = append(json.RawMessage(nil), s.Payload...)
	return s
}

// NextSettingsRevision builds a new revision from proposed content. Restore
// deliberately uses this even when the content hash matches the current revision.
func NextSettingsRevision(current *SettingsSyncSnapshot, proposed SettingsSyncSnapshot, now time.Time) SettingsSyncSnapshot {
	proposed.Revision = 1
	if current != nil {
		proposed.Revision = current.Revision + 1
	}
	proposed.UpdatedAt = now
	return proposed.Clone()
}

// PlanSettingsPut is evaluated under the adapter's user lock or transaction.
// Conflict detection precedes idempotency; invalid new payloads cannot append.
// The returned snapshot is detached even on a conflict or unchanged write.
func PlanSettingsPut(current *SettingsSyncSnapshot, baseRevision int64, force bool, proposed SettingsSyncSnapshot, now time.Time) (SettingsSyncSnapshot, bool, error) {
	currentRevision := int64(0)
	if current != nil {
		currentRevision = current.Revision
	}
	if !force && baseRevision != currentRevision {
		if current == nil {
			return SettingsSyncSnapshot{}, false, ErrSettingsSyncConflict
		}
		return current.Clone(), false, ErrSettingsSyncConflict
	}
	if current != nil && current.ContentHash == proposed.ContentHash {
		return current.Clone(), false, nil
	}
	if !json.Valid(proposed.Payload) {
		return SettingsSyncSnapshot{}, false, errors.New("settings payload must contain valid JSON")
	}
	return NextSettingsRevision(current, proposed, now), true, nil
}
