package domain

import (
	"context"
	"encoding/json"
	"time"
)

// RegistrationLister reads a complete snapshot; errors never mean an empty set.
type RegistrationLister interface {
	List() ([]Registration, error)
}

type RegistrationRepository interface {
	RegistrationLister
	Upsert(Registration) error
	Get(installationID string) (Registration, error)
	Authenticate(installationID, deviceSecret string) (Registration, error)
	Delete(installationID, deviceSecret string) error
	DeleteForAccount(userID string, installationIDs []string) ([]string, error)
}

// CredentialRefreshRepository updates an existing authorization, never creates one.
type CredentialRefreshRepository interface {
	GetCredential(id string) (AuthCredential, error)
	UpdateCredential(credential AuthCredential) error
}

type AuthRepository interface {
	CredentialRefreshRepository
	PutPending(state string, record PendingAuthRecord) error
	GetPending(state string) (PendingAuthRecord, error)
	ConsumePending(state string) (PendingAuthRecord, error)
	PutHandoff(code string, record AuthHandoffRecord) error
	ConsumeHandoff(code, installationID, deviceSecret, state string) (AuthHandoffRecord, error)
	PutCredential(credential AuthCredential) error
	PutCredentialAndHandoff(credential AuthCredential, code string, record AuthHandoffRecord) error
	CredentialForInstallation(installationID, deviceSecret string) (AuthCredential, error)
	// CheckSessionBinding detects a restored installation ID before opening Twitch.
	CheckSessionBinding(installationID, deviceSecret string) error
	CreateSession(credentialID, installationID, deviceSecret string, ttl time.Duration) (string, time.Time, error)
	ResolveSession(token, installationID, deviceSecret string, renewTTL time.Duration) (AuthSessionRecord, error)
	SessionAccount(token, installationID, deviceSecret string) (string, bool, error)
	DeleteSession(token, installationID, deviceSecret string) error
	InstallationBinding(installationID, deviceSecret string) (bool, error)
	RevokeInstallation(installationID, deviceSecret string) (int, error)
	AccountRevocationTargets(userID string) (AccountRevocationTargets, error)
	RevokeAccount(userID string, extraInstallationIDs []string) (AccountRevocationResult, error)
	DeleteCredentialIfUnused(credentialID string) error
}

// EventSubInboxRepository is the durable inbox port used by the EventSub worker.
type EventSubInboxRepository interface {
	EnqueueEventSub(messageID string, envelope EventSubEnvelope, now time.Time) (EventSubInboxRecord, bool, error)
	PendingEventSub(limit int, now time.Time) ([]EventSubInboxRecord, error)
	ListEventSubInbox(limit int) ([]EventSubInboxRecord, error)
	CompleteEventSub(messageID string, completedAt time.Time) error
	MarkEventSubFailed(messageID string, failure error, failedAt time.Time) error
	RetryEventSub(messageID string, now time.Time) error
}

// NotificationDeliveryRepository owns durable notification records and their
// established retention maintenance, including the shared EventSub cleanup.
type NotificationDeliveryRepository interface {
	Enqueue(record DeliveryRecord) (DeliveryRecord, bool, error)
	ListDeliveries(limit int) ([]DeliveryRecord, error)
	PendingForInstallation(installationID string, limit int, now time.Time) ([]DeliveryRecord, error)
	MarkSent(id string, sentAt time.Time) error
	MarkFailed(id string, failure error, failedAt time.Time) error
	AckThrough(installationID, eventID string, ackedAt time.Time) error
	Ack(installationID, eventID string, ackedAt time.Time) error
	DeleteForInstallation(installationID string) (int, error)
	Cleanup(now time.Time) error
}

// ChannelNotificationStateRepository separates observation from commit so an
// event processor can retain the previous state until durable fanout succeeds.
type ChannelNotificationStateRepository interface {
	ChannelStateChanges(channelID, title, categoryName string) (titleChanged, gameChanged, initialized bool, err error)
	SaveChannelState(channelID, title, categoryName string, now time.Time) error
}

type DeliveryRepository interface {
	NotificationDeliveryRepository
	EventSubInboxRepository
	HasSeenEventSub(messageID string, now time.Time, ttl time.Duration) (bool, error)
	SeenEventSub(messageID string, now time.Time, ttl time.Duration) (bool, error)
	ForgetEventSub(messageID string) error
	ChannelNotificationStateRepository
	UpdateChannelState(channelID, title, categoryName string, now time.Time) (titleChanged, gameChanged, initialized bool, err error)
}

type AuditRepository interface {
	Append(AuditRecord) error
	ListAudit(limit int) ([]AuditRecord, error)
}

type SettingsSyncRepository interface {
	Current(userID string) (SettingsSyncSnapshot, bool, error)
	Put(userID, installationID string, baseRevision int64, force bool, appVersion, contentHash string, payload json.RawMessage) (SettingsSyncSnapshot, error)
	History(userID string) ([]SettingsSyncSnapshot, error)
	Restore(userID, installationID string, revision int64) (SettingsSyncSnapshot, error)
}

type ReadinessChecker interface {
	Ping(context.Context) error
}
