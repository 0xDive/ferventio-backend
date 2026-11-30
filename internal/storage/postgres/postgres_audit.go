package postgres

import (
	"log/slog"
	"strings"
	"time"

	"github.com/0xDive/ferventio-backend/internal/domain"
	"github.com/0xDive/ferventio-backend/internal/security"
)

func (s *PostgresStorage) Append(record domain.AuditRecord) error {
	record.Action = truncateAuditText(record.Action, 128)
	record.Status = truncateAuditText(record.Status, 64)
	record.InstallationID = truncateAuditText(record.InstallationID, 256)
	record.UserID = truncateAuditText(record.UserID, 256)
	record.ChannelID = truncateAuditText(record.ChannelID, 256)
	record.EventID = truncateAuditText(record.EventID, 256)
	record.Detail = truncateAuditText(record.Detail, 1_000)
	if record.ID == "" {
		value, err := security.RandomToken("audit_", 12)
		if err != nil {
			return err
		}
		record.ID = value
	}
	if record.Timestamp.IsZero() {
		record.Timestamp = time.Now().UTC()
	}
	ctx, cancel := databaseTimeoutContext()
	defer cancel()
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmtDatabase("begin audit append", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `
		INSERT INTO audit_records (
			id, timestamp, action, status, installation_id,
			user_id, channel_id, event_id, detail
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		record.ID, record.Timestamp, record.Action, record.Status, record.InstallationID,
		record.UserID, record.ChannelID, record.EventID, record.Detail,
	); err != nil {
		return fmtDatabase("insert audit record", err)
	}
	if _, err := tx.Exec(ctx, `
		DELETE FROM audit_records WHERE id IN (
			SELECT id FROM audit_records
			ORDER BY timestamp DESC, id DESC
			OFFSET $1
		)`, domain.MaxAuditRecords); err != nil {
		return fmtDatabase("trim audit records", err)
	}
	return commitDatabaseTx(ctx, tx, "audit append")
}

func (s *PostgresStorage) ListAudit(limit int) []domain.AuditRecord {
	return s.listAudit(limit)
}

func (s *PostgresStorage) listAudit(limit int) []domain.AuditRecord {
	ctx, cancel := databaseTimeoutContext()
	defer cancel()
	limit = normalizeLimit(limit, 200, 1_000)
	rows, err := s.pool.Query(ctx, `
		SELECT id, timestamp, action, status, installation_id,
		       user_id, channel_id, event_id, detail
		FROM audit_records
		ORDER BY timestamp DESC, id DESC
		LIMIT $1`, limit)
	if err != nil {
		slog.Error("list audit records", "error", err)
		return nil
	}
	defer rows.Close()
	result := make([]domain.AuditRecord, 0, limit)
	for rows.Next() {
		var record domain.AuditRecord
		if err := rows.Scan(
			&record.ID, &record.Timestamp, &record.Action, &record.Status,
			&record.InstallationID, &record.UserID, &record.ChannelID,
			&record.EventID, &record.Detail,
		); err != nil {
			slog.Error("scan audit record", "error", err)
			return nil
		}
		result = append(result, record)
	}
	if err := rows.Err(); err != nil {
		slog.Error("iterate audit records", "error", err)
		return nil
	}
	return result
}

func truncateAuditText(value string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	value = strings.ToValidUTF8(value, "�")
	runes := []rune(value)
	if len(runes) <= maxRunes {
		return value
	}
	return string(runes[:maxRunes])
}
