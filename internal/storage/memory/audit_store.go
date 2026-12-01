package memory

import (
	"errors"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/0xDive/ferventio-backend/internal/domain"
	"github.com/0xDive/ferventio-backend/internal/security"
)

type AuditStore struct {
	mu      sync.RWMutex
	records []domain.AuditRecord
}

var _ domain.AuditRepository = (*AuditStore)(nil)

// NewAuditStore creates an isolated in-memory audit repository.
func NewAuditStore() *AuditStore {
	return &AuditStore{}
}

func (s *AuditStore) Append(record domain.AuditRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	record = domain.NormalizeAuditRecord(record)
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
	for _, existing := range s.records {
		if existing.ID == record.ID {
			return errors.New("audit record id already exists")
		}
	}
	s.records = append(s.records, record)
	s.trimLocked()
	return nil
}

func (s *AuditStore) ListAudit(limit int) ([]domain.AuditRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if limit <= 0 || limit > 1_000 {
		limit = 200
	}
	result := append([]domain.AuditRecord(nil), s.records...)
	sortAuditRecords(result)
	return result[:min(limit, len(result))], nil
}

func (s *AuditStore) trimLocked() {
	if len(s.records) <= domain.MaxAuditRecords {
		return
	}
	sortAuditRecords(s.records)
	s.records = slices.Delete(s.records, domain.MaxAuditRecords, len(s.records))
}

func sortAuditRecords(records []domain.AuditRecord) {
	sort.Slice(records, func(i, j int) bool {
		if records[i].Timestamp.Equal(records[j].Timestamp) {
			return records[i].ID > records[j].ID
		}
		return records[i].Timestamp.After(records[j].Timestamp)
	})
}
