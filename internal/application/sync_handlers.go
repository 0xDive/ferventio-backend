package application

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/0xDive/ferventio-backend/internal/application/settingssync"
	"github.com/0xDive/ferventio-backend/internal/domain"
)

type settingsSyncPutRequest struct {
	BaseRevision int64           `json:"baseRevision"`
	Force        bool            `json:"force,omitempty"`
	Payload      json.RawMessage `json:"payload"`
}

func (s *Server) getSettingsSync(w http.ResponseWriter, r *http.Request) {
	credential, _, ok := s.authorizeSettingsSync(w, r)
	if !ok {
		return
	}
	snapshot, exists, err := s.settingsSync.Current(credential.UserID)
	if err != nil {
		s.log.Error("load current settings snapshot", "error", err)
		writeError(w, http.StatusInternalServerError, "failed to load settings snapshot")
		return
	}
	if !exists {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	noStore(w)
	writeJSON(w, http.StatusOK, snapshot)
}

func (s *Server) putSettingsSync(w http.ResponseWriter, r *http.Request) {
	credential, session, ok := s.authorizeSettingsSync(w, r)
	if !ok {
		return
	}
	var request settingsSyncPutRequest
	if err := decodeSettingsSyncJSON(w, r, &request); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	snapshot, err := s.settingsSync.Put(
		credential.UserID,
		session.InstallationID,
		request.BaseRevision,
		request.Force,
		request.Payload,
	)
	var invalid *settingssync.InvalidPayloadError
	if errors.As(err, &invalid) {
		writeError(w, http.StatusBadRequest, invalid.Error())
		return
	}
	if errors.Is(err, domain.ErrSettingsSyncConflict) {
		noStore(w)
		writeJSON(w, http.StatusConflict, map[string]any{
			"error":    "settings revision conflict",
			"snapshot": snapshot,
		})
		return
	}
	if err != nil {
		s.log.Error("save settings sync snapshot", "error", err)
		writeError(w, http.StatusInternalServerError, "failed to save settings snapshot")
		return
	}
	noStore(w)
	writeJSON(w, http.StatusOK, snapshot)
}

func (s *Server) getSettingsSyncHistory(w http.ResponseWriter, r *http.Request) {
	credential, _, ok := s.authorizeSettingsSync(w, r)
	if !ok {
		return
	}
	history, err := s.settingsSync.History(credential.UserID)
	if err != nil {
		s.log.Error("list settings snapshots", "error", err)
		writeError(w, http.StatusInternalServerError, "failed to load settings history")
		return
	}
	noStore(w)
	writeJSON(w, http.StatusOK, map[string]any{"data": history})
}

func (s *Server) restoreSettingsSyncRevision(w http.ResponseWriter, r *http.Request) {
	credential, session, ok := s.authorizeSettingsSync(w, r)
	if !ok {
		return
	}
	revision, err := strconv.ParseInt(strings.TrimSpace(r.PathValue("revision")), 10, 64)
	if err != nil || revision <= 0 {
		writeError(w, http.StatusBadRequest, "invalid settings revision")
		return
	}
	snapshot, err := s.settingsSync.Restore(credential.UserID, session.InstallationID, revision)
	switch {
	case errors.Is(err, domain.ErrSettingsSyncRevisionNotFound):
		writeError(w, http.StatusNotFound, "settings revision not found")
		return
	case err != nil:
		s.log.Error("restore settings sync revision", "error", err)
		writeError(w, http.StatusInternalServerError, "failed to restore settings revision")
		return
	}
	noStore(w)
	writeJSON(w, http.StatusOK, snapshot)
}

func (s *Server) authorizeSettingsSync(
	w http.ResponseWriter,
	r *http.Request,
) (domain.AuthCredential, domain.AuthSessionRecord, bool) {
	if s.authStore == nil || s.settingsSync == nil {
		writeError(w, http.StatusServiceUnavailable, "settings sync is not configured")
		return domain.AuthCredential{}, domain.AuthSessionRecord{}, false
	}
	session, ok := s.authorizeMobileSession(w, r)
	if !ok {
		return domain.AuthCredential{}, domain.AuthSessionRecord{}, false
	}
	credential, err := s.authStore.GetCredential(session.CredentialID)
	if err != nil && !errors.Is(err, domain.ErrAuthNotFound) {
		s.log.Error("load settings sync authorization", "error", err)
		writeError(w, http.StatusInternalServerError, "authentication storage failed")
		return domain.AuthCredential{}, domain.AuthSessionRecord{}, false
	}
	if err != nil || credential.UserID == "" {
		writeError(w, http.StatusUnauthorized, "Twitch authorization is missing")
		return domain.AuthCredential{}, domain.AuthSessionRecord{}, false
	}
	return credential, session, true
}

func decodeSettingsSyncJSON(w http.ResponseWriter, r *http.Request, target any) error {
	r.Body = http.MaxBytesReader(w, r.Body, settingssync.MaxRequestBytes)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return fmt.Errorf("invalid JSON: %w", err)
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("invalid JSON: multiple values are not allowed")
	}
	return nil
}
