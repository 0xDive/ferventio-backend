package memory

import (
	"crypto/cipher"
	"errors"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/0xDive/ferventio-backend/internal/config"
	"github.com/0xDive/ferventio-backend/internal/domain"
	"github.com/0xDive/ferventio-backend/internal/security"
)

type authState struct {
	Credentials map[string]domain.AuthCredentialRecord
	Sessions    map[string]domain.AuthSessionRecord
	Pending     map[string]domain.PendingAuthRecord
	Handoffs    map[string]domain.AuthHandoffRecord
}

type AuthStore struct {
	mu    sync.RWMutex
	aead  cipher.AEAD
	state authState
}

var _ domain.AuthRepository = (*AuthStore)(nil)

// NewAuthStore constructs an isolated auth repository with the configured encryption key.
func NewAuthStore(base64Key string) (*AuthStore, error) {
	key, err := config.DecodeAuthKey(base64Key)
	if err != nil {
		return nil, err
	}
	aead, err := security.NewAESGCM(key)
	if err != nil {
		return nil, err
	}
	return &AuthStore{
		aead: aead,
		state: authState{
			Credentials: map[string]domain.AuthCredentialRecord{},
			Sessions:    map[string]domain.AuthSessionRecord{},
			Pending:     map[string]domain.PendingAuthRecord{},
			Handoffs:    map[string]domain.AuthHandoffRecord{},
		},
	}, nil
}
func (s *AuthStore) PutPending(state string, record domain.PendingAuthRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cleanupExpiredLocked(time.Now().UTC())
	for key, existing := range s.state.Pending {
		if existing.InstallationID == record.InstallationID && security.EqualHash(existing.DeviceHash, record.DeviceHash) {
			delete(s.state.Pending, key)
		}
	}
	if len(s.state.Pending) >= domain.MaxPendingAuthRecords {
		return domain.ErrAuthCapacity
	}
	s.state.Pending[security.HashSecret(state)] = record
	return nil
}

func (s *AuthStore) GetPending(state string) (domain.PendingAuthRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	record, ok := s.state.Pending[security.HashSecret(state)]
	if !ok {
		return domain.PendingAuthRecord{}, domain.ErrAuthNotFound
	}
	if time.Now().UTC().After(record.ExpiresAt) {
		return domain.PendingAuthRecord{}, domain.ErrAuthExpired
	}
	return record, nil
}

func (s *AuthStore) ConsumePending(state string) (domain.PendingAuthRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := security.HashSecret(state)
	record, ok := s.state.Pending[key]
	if !ok {
		return domain.PendingAuthRecord{}, domain.ErrAuthNotFound
	}
	delete(s.state.Pending, key)
	if time.Now().UTC().After(record.ExpiresAt) {
		return domain.PendingAuthRecord{}, domain.ErrAuthExpired
	}
	return record, nil
}

func (s *AuthStore) PutHandoff(code string, record domain.AuthHandoffRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for key, existing := range s.state.Handoffs {
		if existing.InstallationID == record.InstallationID && security.EqualHash(existing.DeviceHash, record.DeviceHash) {
			delete(s.state.Handoffs, key)
		}
	}
	s.state.Handoffs[security.HashSecret(code)] = record
	s.cleanupExpiredLocked(time.Now().UTC())
	if len(s.state.Handoffs) > domain.MaxAuthHandoffs {
		delete(s.state.Handoffs, security.HashSecret(code))
		s.cleanupExpiredLocked(time.Now().UTC())
		return domain.ErrAuthCapacity
	}
	return nil
}

func (s *AuthStore) ConsumeHandoff(code, installationID, deviceSecret, state string) (domain.AuthHandoffRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := security.HashSecret(code)
	record, ok := s.state.Handoffs[key]
	if !ok {
		return domain.AuthHandoffRecord{}, domain.ErrAuthNotFound
	}
	if time.Now().UTC().After(record.ExpiresAt) {
		delete(s.state.Handoffs, key)
		return domain.AuthHandoffRecord{}, domain.ErrAuthExpired
	}
	if record.InstallationID != installationID || !security.EqualHash(record.DeviceHash, security.HashSecret(deviceSecret)) {
		return domain.AuthHandoffRecord{}, domain.ErrAuthDeviceMismatch
	}
	if !security.EqualHash(record.StateHash, security.HashSecret(state)) {
		return domain.AuthHandoffRecord{}, domain.ErrAuthStateMismatch
	}
	delete(s.state.Handoffs, key)
	return record, nil
}

func (s *AuthStore) PutCredential(credential domain.AuthCredential) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.setCredentialLocked(credential)
}

// UpdateCredential preserves the existing credential identity and cannot
// resurrect an authorization deleted while a refresh was in flight.
func (s *AuthStore) UpdateCredential(credential domain.AuthCredential) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	existing, ok := s.state.Credentials[credential.ID]
	if !ok || existing.ClientID != credential.ClientID || existing.UserID != credential.UserID {
		return domain.ErrAuthNotFound
	}
	return s.setCredentialLocked(credential)
}

func (s *AuthStore) PutCredentialAndHandoff(
	credential domain.AuthCredential,
	code string,
	record domain.AuthHandoffRecord,
) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if credential.ID == "" || record.CredentialID != credential.ID {
		return errors.New("credential and handoff do not match")
	}
	if err := s.setCredentialLocked(credential); err != nil {
		return err
	}
	for key, existing := range s.state.Handoffs {
		if existing.InstallationID == record.InstallationID && security.EqualHash(existing.DeviceHash, record.DeviceHash) {
			delete(s.state.Handoffs, key)
		}
	}
	handoffKey := security.HashSecret(code)
	s.state.Handoffs[handoffKey] = record
	s.cleanupExpiredLocked(time.Now().UTC())
	if len(s.state.Handoffs) > domain.MaxAuthHandoffs {
		delete(s.state.Handoffs, handoffKey)
		s.cleanupExpiredLocked(time.Now().UTC())
		return domain.ErrAuthCapacity
	}
	return nil
}

func (s *AuthStore) setCredentialLocked(credential domain.AuthCredential) error {
	access, err := security.Seal(s.aead, credential.ID+":access", credential.AccessToken)
	if err != nil {
		return err
	}
	refresh, err := security.Seal(s.aead, credential.ID+":refresh", credential.RefreshToken)
	if err != nil {
		return err
	}
	s.state.Credentials[credential.ID] = domain.AuthCredentialRecord{
		ID:              credential.ID,
		ClientID:        credential.ClientID,
		UserID:          credential.UserID,
		Login:           credential.Login,
		Scopes:          append([]string(nil), credential.Scopes...),
		AccessToken:     access,
		RefreshToken:    refresh,
		AccessExpiresAt: credential.AccessExpiresAt,
		LastValidatedAt: credential.LastValidatedAt,
		UpdatedAt:       credential.UpdatedAt,
	}
	return nil
}

func (s *AuthStore) GetCredential(id string) (domain.AuthCredential, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	record, ok := s.state.Credentials[id]
	if !ok {
		return domain.AuthCredential{}, domain.ErrAuthNotFound
	}
	access, err := security.Open(s.aead, id+":access", record.AccessToken)
	if err != nil {
		return domain.AuthCredential{}, err
	}
	refresh, err := security.Open(s.aead, id+":refresh", record.RefreshToken)
	if err != nil {
		return domain.AuthCredential{}, err
	}
	return domain.AuthCredential{
		ID:              record.ID,
		ClientID:        record.ClientID,
		UserID:          record.UserID,
		Login:           record.Login,
		Scopes:          append([]string(nil), record.Scopes...),
		AccessToken:     access,
		RefreshToken:    refresh,
		AccessExpiresAt: record.AccessExpiresAt,
		LastValidatedAt: record.LastValidatedAt,
		UpdatedAt:       record.UpdatedAt,
	}, nil
}

func (s *AuthStore) CredentialForInstallation(installationID, deviceSecret string) (domain.AuthCredential, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	now := time.Now().UTC()
	deviceHash := security.HashSecret(deviceSecret)
	for _, session := range s.state.Sessions {
		if session.InstallationID != installationID || now.After(session.ExpiresAt) ||
			!security.EqualHash(session.DeviceHash, deviceHash) {
			continue
		}
		record, ok := s.state.Credentials[session.CredentialID]
		if !ok {
			return domain.AuthCredential{}, domain.ErrAuthNotFound
		}
		access, err := security.Open(s.aead, record.ID+":access", record.AccessToken)
		if err != nil {
			return domain.AuthCredential{}, err
		}
		refresh, err := security.Open(s.aead, record.ID+":refresh", record.RefreshToken)
		if err != nil {
			return domain.AuthCredential{}, err
		}
		return domain.AuthCredential{
			ID:              record.ID,
			ClientID:        record.ClientID,
			UserID:          record.UserID,
			Login:           record.Login,
			Scopes:          append([]string(nil), record.Scopes...),
			AccessToken:     access,
			RefreshToken:    refresh,
			AccessExpiresAt: record.AccessExpiresAt,
			LastValidatedAt: record.LastValidatedAt,
			UpdatedAt:       record.UpdatedAt,
		}, nil
	}
	return domain.AuthCredential{}, domain.ErrAuthNotFound
}

func (s *AuthStore) CheckSessionBinding(installationID, deviceSecret string) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	now := time.Now().UTC()
	for _, session := range s.state.Sessions {
		if session.InstallationID == installationID && session.ExpiresAt.After(now) &&
			!security.EqualHash(session.DeviceHash, security.HashSecret(deviceSecret)) {
			return domain.ErrAuthDeviceMismatch
		}
	}
	return nil
}

func (s *AuthStore) CreateSession(credentialID, installationID, deviceSecret string, ttl time.Duration) (string, time.Time, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.state.Credentials[credentialID]; !ok {
		return "", time.Time{}, domain.ErrAuthNotFound
	}
	now := time.Now().UTC()
	expectedDeviceHash := security.HashSecret(deviceSecret)
	for _, existing := range s.state.Sessions {
		if existing.InstallationID == installationID && !now.After(existing.ExpiresAt) &&
			!security.EqualHash(existing.DeviceHash, expectedDeviceHash) {
			return "", time.Time{}, domain.ErrAuthDeviceMismatch
		}
	}
	for key, existing := range s.state.Sessions {
		if now.After(existing.ExpiresAt) || existing.InstallationID == installationID {
			delete(s.state.Sessions, key)
		}
	}
	if len(s.state.Sessions) >= domain.MaxAuthSessions {
		return "", time.Time{}, domain.ErrAuthCapacity
	}
	token, err := security.RandomToken("fsv1_", 32)
	if err != nil {
		return "", time.Time{}, err
	}
	expiresAt := now.Add(ttl)
	s.state.Sessions[security.HashSecret(token)] = domain.AuthSessionRecord{
		CredentialID:   credentialID,
		InstallationID: installationID,
		DeviceHash:     expectedDeviceHash,
		CreatedAt:      now,
		ExpiresAt:      expiresAt,
	}
	s.cleanupExpiredLocked(now)
	return token, expiresAt, nil
}

func (s *AuthStore) ResolveSession(token, installationID, deviceSecret string, renewTTL time.Duration) (domain.AuthSessionRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := security.HashSecret(token)
	record, ok := s.state.Sessions[key]
	if !ok {
		return domain.AuthSessionRecord{}, domain.ErrAuthNotFound
	}
	now := time.Now().UTC()
	if now.After(record.ExpiresAt) {
		delete(s.state.Sessions, key)
		if !s.credentialInUseLocked(record.CredentialID) {
			delete(s.state.Credentials, record.CredentialID)
		}
		return domain.AuthSessionRecord{}, domain.ErrAuthExpired
	}
	if record.InstallationID != installationID || !security.EqualHash(record.DeviceHash, security.HashSecret(deviceSecret)) {
		return domain.AuthSessionRecord{}, domain.ErrAuthDeviceMismatch
	}
	if renewTTL > 0 && record.ExpiresAt.Before(now.Add(renewTTL/2)) {
		record.ExpiresAt = now.Add(renewTTL)
		s.state.Sessions[key] = record
	}
	return record, nil
}

// SessionAccount resolves the Twitch user bound to a backend session without renewing or
// deleting an expired record. Destructive account revocation may therefore still be
// authorized by a genuine stale token, while wrong tokens remain indistinguishable from
// missing records.
func (s *AuthStore) SessionAccount(token, installationID, deviceSecret string) (string, bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	record, ok := s.state.Sessions[security.HashSecret(token)]
	if !ok {
		return "", false, domain.ErrAuthNotFound
	}
	if record.InstallationID != installationID || !security.EqualHash(record.DeviceHash, security.HashSecret(deviceSecret)) {
		return "", false, domain.ErrAuthDeviceMismatch
	}
	credential, ok := s.state.Credentials[record.CredentialID]
	if !ok || strings.TrimSpace(credential.UserID) == "" {
		return "", false, domain.ErrAuthNotFound
	}
	return credential.UserID, time.Now().UTC().After(record.ExpiresAt), nil
}

func (s *AuthStore) DeleteSession(token, installationID, deviceSecret string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := security.HashSecret(token)
	record, ok := s.state.Sessions[key]
	if !ok {
		return domain.ErrAuthNotFound
	}
	if record.InstallationID != installationID || !security.EqualHash(record.DeviceHash, security.HashSecret(deviceSecret)) {
		return domain.ErrAuthDeviceMismatch
	}
	delete(s.state.Sessions, key)
	if !s.credentialInUseLocked(record.CredentialID) {
		delete(s.state.Credentials, record.CredentialID)
	}
	return nil
}

// InstallationBinding reports whether any auth artifact belongs to this installation and
// device secret. A record for the installation with another secret is rejected explicitly.
func (s *AuthStore) InstallationBinding(installationID, deviceSecret string) (bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	deviceHash := security.HashSecret(deviceSecret)
	foundInstallation := false
	for _, session := range s.state.Sessions {
		if session.InstallationID != installationID {
			continue
		}
		foundInstallation = true
		if security.EqualHash(session.DeviceHash, deviceHash) {
			return true, nil
		}
	}
	for _, pending := range s.state.Pending {
		if pending.InstallationID != installationID {
			continue
		}
		foundInstallation = true
		if security.EqualHash(pending.DeviceHash, deviceHash) {
			return true, nil
		}
	}
	for _, handoff := range s.state.Handoffs {
		if handoff.InstallationID != installationID {
			continue
		}
		foundInstallation = true
		if security.EqualHash(handoff.DeviceHash, deviceHash) {
			return true, nil
		}
	}
	if foundInstallation {
		return false, domain.ErrAuthDeviceMismatch
	}
	return false, domain.ErrAuthNotFound
}

// RevokeInstallation removes every authentication artifact bound to one app installation.
// Sessions and OAuth handoffs on other installations remain valid. The operation is
// idempotent after the caller has authenticated the device binding.
func (s *AuthStore) RevokeInstallation(installationID, deviceSecret string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	deviceHash := security.HashSecret(deviceSecret)

	// Validate the entire target set before making any change. An incompatible
	// pending authorization or handoff must not partially revoke a valid session.
	var sessions, pendingRecords, handoffs []string
	for key, session := range s.state.Sessions {
		if session.InstallationID != installationID {
			continue
		}
		if !security.EqualHash(session.DeviceHash, deviceHash) {
			return 0, domain.ErrAuthDeviceMismatch
		}
		sessions = append(sessions, key)
	}
	for key, pending := range s.state.Pending {
		if pending.InstallationID != installationID {
			continue
		}
		if !security.EqualHash(pending.DeviceHash, deviceHash) {
			return 0, domain.ErrAuthDeviceMismatch
		}
		pendingRecords = append(pendingRecords, key)
	}
	for key, handoff := range s.state.Handoffs {
		if handoff.InstallationID != installationID {
			continue
		}
		if !security.EqualHash(handoff.DeviceHash, deviceHash) {
			return 0, domain.ErrAuthDeviceMismatch
		}
		handoffs = append(handoffs, key)
	}
	if len(sessions)+len(pendingRecords)+len(handoffs) == 0 {
		return 0, nil
	}
	for _, key := range sessions {
		delete(s.state.Sessions, key)
	}
	for _, key := range pendingRecords {
		delete(s.state.Pending, key)
	}
	for _, key := range handoffs {
		delete(s.state.Handoffs, key)
	}
	for id := range s.state.Credentials {
		if !s.credentialInUseLocked(id) {
			delete(s.state.Credentials, id)
		}
	}
	return len(sessions), nil
}

// AccountRevocationTargets returns active-session installations and decrypted Twitch
// credentials currently associated with one Twitch user. The snapshot is used to remove external
// delivery surfaces and best-effort revoke access tokens before deleting the auth records.
func (s *AuthStore) AccountRevocationTargets(userID string) (domain.AccountRevocationTargets, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return domain.AccountRevocationTargets{}, domain.ErrAuthNotFound
	}
	credentialIDs := make(map[string]struct{})
	credentials := make([]domain.AuthCredential, 0)
	for id, record := range s.state.Credentials {
		if record.UserID != userID {
			continue
		}
		access, err := security.Open(s.aead, id+":access", record.AccessToken)
		if err != nil {
			return domain.AccountRevocationTargets{}, err
		}
		refresh, err := security.Open(s.aead, id+":refresh", record.RefreshToken)
		if err != nil {
			return domain.AccountRevocationTargets{}, err
		}
		credentialIDs[id] = struct{}{}
		credentials = append(credentials, domain.AuthCredential{
			ID:              record.ID,
			ClientID:        record.ClientID,
			UserID:          record.UserID,
			Login:           record.Login,
			Scopes:          append([]string(nil), record.Scopes...),
			AccessToken:     access,
			RefreshToken:    refresh,
			AccessExpiresAt: record.AccessExpiresAt,
			LastValidatedAt: record.LastValidatedAt,
			UpdatedAt:       record.UpdatedAt,
		})
	}
	installations := make(map[string]struct{})
	for _, session := range s.state.Sessions {
		if _, ok := credentialIDs[session.CredentialID]; ok {
			installations[session.InstallationID] = struct{}{}
		}
	}
	installationIDs := make([]string, 0, len(installations))
	for installationID := range installations {
		installationIDs = append(installationIDs, installationID)
	}
	sort.Strings(installationIDs)
	sort.Slice(credentials, func(i, j int) bool { return credentials[i].ID < credentials[j].ID })
	return domain.AccountRevocationTargets{
		InstallationIDs: installationIDs,
		Credentials:     credentials,
	}, nil
}

// RevokeAccount removes every Ferventio auth session and OAuth artifact associated with
// one Twitch user. Extra installation IDs come from the push-registration store so stale
// pending OAuth records on already signed-out devices are also cleared.
func (s *AuthStore) RevokeAccount(userID string, extraInstallationIDs []string) (domain.AccountRevocationResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return domain.AccountRevocationResult{}, domain.ErrAuthNotFound
	}
	credentialIDs := make(map[string]struct{})
	for id, credential := range s.state.Credentials {
		if credential.UserID == userID {
			credentialIDs[id] = struct{}{}
		}
	}
	installations := make(map[string]struct{}, len(extraInstallationIDs))
	for _, installationID := range extraInstallationIDs {
		if installationID = strings.TrimSpace(installationID); installationID != "" {
			installations[installationID] = struct{}{}
		}
	}
	result := domain.AccountRevocationResult{}
	for key, session := range s.state.Sessions {
		if _, ok := credentialIDs[session.CredentialID]; !ok {
			continue
		}
		installations[session.InstallationID] = struct{}{}
		delete(s.state.Sessions, key)
		result.RemovedSessions++
	}
	for key, handoff := range s.state.Handoffs {
		_, credentialMatches := credentialIDs[handoff.CredentialID]
		_, installationMatches := installations[handoff.InstallationID]
		if !credentialMatches && !installationMatches {
			continue
		}
		installations[handoff.InstallationID] = struct{}{}
		delete(s.state.Handoffs, key)
	}
	for key, pending := range s.state.Pending {
		if _, ok := installations[pending.InstallationID]; ok {
			delete(s.state.Pending, key)
		}
	}
	for credentialID := range credentialIDs {
		if _, ok := s.state.Credentials[credentialID]; ok {
			delete(s.state.Credentials, credentialID)
			result.RemovedCredentials++
		}
	}
	for credentialID := range s.state.Credentials {
		if !s.credentialInUseLocked(credentialID) {
			delete(s.state.Credentials, credentialID)
		}
	}
	return result, nil
}

// DeleteCredentialIfUnused removes an OAuth credential left behind by a consumed handoff
// when mobile-session completion fails. Credentials referenced by another session or handoff
// are deliberately preserved.
func (s *AuthStore) DeleteCredentialIfUnused(credentialID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.credentialInUseLocked(credentialID) {
		return nil
	}
	if _, ok := s.state.Credentials[credentialID]; !ok {
		return nil
	}
	delete(s.state.Credentials, credentialID)
	return nil
}

func (s *AuthStore) credentialInUseLocked(credentialID string) bool {
	for _, session := range s.state.Sessions {
		if session.CredentialID == credentialID {
			return true
		}
	}
	for _, handoff := range s.state.Handoffs {
		if handoff.CredentialID == credentialID {
			return true
		}
	}
	return false
}

func (s *AuthStore) cleanupExpiredLocked(now time.Time) {
	for key, pending := range s.state.Pending {
		if now.After(pending.ExpiresAt) {
			delete(s.state.Pending, key)
		}
	}
	for key, handoff := range s.state.Handoffs {
		if now.After(handoff.ExpiresAt) {
			delete(s.state.Handoffs, key)
		}
	}
	for key, session := range s.state.Sessions {
		if now.After(session.ExpiresAt) {
			delete(s.state.Sessions, key)
		}
	}
	for id := range s.state.Credentials {
		if !s.credentialInUseLocked(id) {
			delete(s.state.Credentials, id)
		}
	}
}
