package postgres

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"

	"github.com/0xDive/ferventio-backend/internal/domain"
	"github.com/0xDive/ferventio-backend/internal/security"
	"github.com/jackc/pgx/v5"
)

const registrationColumns = `
    installation_id, device_secret_hash, provider, firebase_installation_id,
    apns_device_token, endpoint, p256dh, auth, app_version, platform, user_id, user_login,
    channel_ids, moderator_channel_ids, notification_rules, notification_channel_rules,
    notification_channel_muted_until_epoch_millis, highlight_phrases, selected_user_logins, updated_at`

func (s *PostgresStorage) Upsert(registration domain.Registration) error {
	if strings.TrimSpace(registration.InstallationID) == "" || registration.DeviceSecret == "" {
		return domain.ErrDeviceSecretMismatch
	}
	registration.DeviceSecretHash = security.HashSecret(registration.DeviceSecret)
	registration.DeviceSecret = ""
	ctx, cancel := databaseTimeoutContext()
	defer cancel()
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmtDatabase("begin registration upsert", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var existingHash string
	err = tx.QueryRow(ctx,
		"SELECT device_secret_hash FROM push_registrations WHERE installation_id = $1 FOR UPDATE",
		registration.InstallationID,
	).Scan(&existingHash)
	switch {
	case err == nil && !security.EqualHash(existingHash, registration.DeviceSecretHash):
		return domain.ErrDeviceSecretMismatch
	case err != nil && !errors.Is(err, pgx.ErrNoRows):
		return fmtDatabase("load registration for upsert", err)
	}

	// SELECT FOR UPDATE cannot lock a row that does not exist yet. The
	// conflict predicate below is the final binding check, including a
	// concurrent first insert that was invisible to the preliminary lookup.
	command, err := tx.Exec(ctx, `
        INSERT INTO push_registrations (
            installation_id, device_secret_hash, provider, firebase_installation_id,
            apns_device_token, endpoint, p256dh, auth, app_version, platform, user_id, user_login,
            channel_ids, moderator_channel_ids, notification_rules, notification_channel_rules,
            notification_channel_muted_until_epoch_millis,
            highlight_phrases, selected_user_logins, updated_at
        ) VALUES (
            $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20
        )
        ON CONFLICT (installation_id) DO UPDATE SET
            provider = EXCLUDED.provider,
            firebase_installation_id = EXCLUDED.firebase_installation_id,
            apns_device_token = EXCLUDED.apns_device_token,
            endpoint = EXCLUDED.endpoint,
            p256dh = EXCLUDED.p256dh,
            auth = EXCLUDED.auth,
            app_version = EXCLUDED.app_version,
            platform = EXCLUDED.platform,
            user_id = EXCLUDED.user_id,
            user_login = EXCLUDED.user_login,
            channel_ids = EXCLUDED.channel_ids,
            moderator_channel_ids = EXCLUDED.moderator_channel_ids,
            notification_rules = EXCLUDED.notification_rules,
            notification_channel_rules = EXCLUDED.notification_channel_rules,
            notification_channel_muted_until_epoch_millis =
                EXCLUDED.notification_channel_muted_until_epoch_millis,
            highlight_phrases = EXCLUDED.highlight_phrases,
            selected_user_logins = EXCLUDED.selected_user_logins,
            updated_at = EXCLUDED.updated_at
        WHERE push_registrations.device_secret_hash = EXCLUDED.device_secret_hash`,
		registration.InstallationID,
		registration.DeviceSecretHash,
		registration.Provider,
		registration.FirebaseInstallation,
		registration.APNsDeviceToken,
		registration.Endpoint,
		registration.P256DH,
		registration.Auth,
		registration.AppVersion,
		registration.Platform,
		registration.UserID,
		registration.UserLogin,
		nonNilStrings(registration.ChannelIDs),
		nonNilStrings(registration.ModeratorChannelIDs),
		nonNilStrings(registration.NotificationRules),
		notificationChannelRulesJSON(registration.NotificationChannelRules),
		notificationChannelMutedUntilEpochMillisJSON(
			registration.NotificationChannelMutedUntilEpochMillis,
		),
		nonNilStrings(registration.HighlightPhrases),
		nonNilStrings(registration.SelectedUserLogins),
		registration.UpdatedAt,
	)
	if err != nil {
		return fmtDatabase("upsert registration", err)
	}
	if command.RowsAffected() == 0 {
		return domain.ErrDeviceSecretMismatch
	}
	if err := tx.Commit(ctx); err != nil {
		return fmtDatabase("commit registration upsert", err)
	}
	return nil
}

func (s *PostgresStorage) List() []domain.Registration {
	ctx, cancel := databaseTimeoutContext()
	defer cancel()
	rows, err := s.pool.Query(ctx, "SELECT "+registrationColumns+" FROM push_registrations ORDER BY installation_id")
	if err != nil {
		slog.Error("list PostgreSQL registrations", "error", err)
		return nil
	}
	defer rows.Close()
	result := make([]domain.Registration, 0)
	for rows.Next() {
		registration, err := scanRegistration(rows)
		if err != nil {
			slog.Error("scan PostgreSQL registration", "error", err)
			return nil
		}
		result = append(result, publicRegistration(registration))
	}
	if err := rows.Err(); err != nil {
		slog.Error("iterate PostgreSQL registrations", "error", err)
		return nil
	}
	return result
}

func (s *PostgresStorage) Get(installationID string) (domain.Registration, error) {
	ctx, cancel := databaseTimeoutContext()
	defer cancel()
	registration, err := scanRegistration(s.pool.QueryRow(ctx,
		"SELECT "+registrationColumns+" FROM push_registrations WHERE installation_id = $1",
		installationID,
	))
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.Registration{}, domain.ErrRegistrationNotFound
	}
	if err != nil {
		return domain.Registration{}, fmtDatabase("get registration", err)
	}
	return publicRegistration(registration), nil
}

func (s *PostgresStorage) Authenticate(installationID, deviceSecret string) (domain.Registration, error) {
	ctx, cancel := databaseTimeoutContext()
	defer cancel()
	registration, err := scanRegistration(s.pool.QueryRow(ctx,
		"SELECT "+registrationColumns+" FROM push_registrations WHERE installation_id = $1",
		installationID,
	))
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.Registration{}, domain.ErrRegistrationNotFound
	}
	if err != nil {
		return domain.Registration{}, fmtDatabase("authenticate registration", err)
	}
	if !security.EqualHash(registration.DeviceSecretHash, security.HashSecret(deviceSecret)) {
		return domain.Registration{}, domain.ErrDeviceSecretMismatch
	}
	return publicRegistration(registration), nil
}

func (s *PostgresStorage) Delete(installationID, deviceSecret string) error {
	ctx, cancel := databaseTimeoutContext()
	defer cancel()
	var secretHash string
	err := s.pool.QueryRow(ctx,
		"SELECT device_secret_hash FROM push_registrations WHERE installation_id = $1",
		installationID,
	).Scan(&secretHash)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.ErrRegistrationNotFound
	}
	if err != nil {
		return fmtDatabase("load registration for delete", err)
	}
	if !security.EqualHash(secretHash, security.HashSecret(deviceSecret)) {
		return domain.ErrDeviceSecretMismatch
	}
	tag, err := s.pool.Exec(ctx,
		"DELETE FROM push_registrations WHERE installation_id = $1 AND device_secret_hash = $2",
		installationID, secretHash,
	)
	if err != nil {
		return fmtDatabase("delete registration", err)
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrRegistrationNotFound
	}
	return nil
}

func (s *PostgresStorage) DeleteForAccount(userID string, installationIDs []string) ([]string, error) {
	ctx, cancel := databaseTimeoutContext()
	defer cancel()
	userID = strings.TrimSpace(userID)
	installationIDs = compactStrings(installationIDs)
	rows, err := s.pool.Query(ctx, `
        DELETE FROM push_registrations
        WHERE ($1 <> '' AND user_id = $1)
           OR installation_id = ANY($2::text[])
        RETURNING installation_id`, userID, installationIDs)
	if err != nil {
		return nil, fmtDatabase("delete registrations for account", err)
	}
	defer rows.Close()
	removed := make([]string, 0)
	for rows.Next() {
		var installationID string
		if err := rows.Scan(&installationID); err != nil {
			return nil, fmtDatabase("scan deleted registration", err)
		}
		removed = append(removed, installationID)
	}
	if err := rows.Err(); err != nil {
		return nil, fmtDatabase("iterate deleted registrations", err)
	}
	sort.Strings(removed)
	return removed, nil
}

type registrationScanner interface {
	Scan(dest ...any) error
}

func scanRegistration(scanner registrationScanner) (domain.Registration, error) {
	var registration domain.Registration
	var notificationChannelRules []byte
	var notificationChannelMutedUntilEpochMillis []byte
	err := scanner.Scan(
		&registration.InstallationID,
		&registration.DeviceSecretHash,
		&registration.Provider,
		&registration.FirebaseInstallation,
		&registration.APNsDeviceToken,
		&registration.Endpoint,
		&registration.P256DH,
		&registration.Auth,
		&registration.AppVersion,
		&registration.Platform,
		&registration.UserID,
		&registration.UserLogin,
		&registration.ChannelIDs,
		&registration.ModeratorChannelIDs,
		&registration.NotificationRules,
		&notificationChannelRules,
		&notificationChannelMutedUntilEpochMillis,
		&registration.HighlightPhrases,
		&registration.SelectedUserLogins,
		&registration.UpdatedAt,
	)
	if err != nil {
		return registration, err
	}
	if len(notificationChannelRules) > 0 {
		if err := json.Unmarshal(notificationChannelRules, &registration.NotificationChannelRules); err != nil {
			return domain.Registration{}, fmt.Errorf("decode notification channel rules: %w", err)
		}
	}
	if len(notificationChannelMutedUntilEpochMillis) > 0 {
		if err := json.Unmarshal(
			notificationChannelMutedUntilEpochMillis,
			&registration.NotificationChannelMutedUntilEpochMillis,
		); err != nil {
			return domain.Registration{}, fmt.Errorf("decode notification channel mutes: %w", err)
		}
	}
	return registration, nil
}

func publicRegistration(registration domain.Registration) domain.Registration {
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
	return registration
}

func notificationChannelMutedUntilEpochMillisJSON(value map[string]int64) string {
	if len(value) == 0 {
		return "{}"
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return "{}"
	}
	return string(encoded)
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

func notificationChannelRulesJSON(value map[string][]string) string {
	if len(value) == 0 {
		return "{}"
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return "{}"
	}
	return string(encoded)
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

func nonNilStrings(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}

func compactStrings(values []string) []string {
	result := make([]string, 0, len(values))
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		result = append(result, value)
	}
	return result
}
