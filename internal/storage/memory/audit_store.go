package memory

import (
	"sort"
	"sync"
	"time"

	"github.com/0xDive/ferventio-backend/internal/domain"
	"github.com/0xDive/ferventio-backend/internal/security"
)

type AuditStore struct {
	mu    sync.RWMutex
	state domain.AuditDiskState
}

func newMemoryAuditStore() *AuditStore {
	return &AuditStore{state: domain.AuditDiskState{Version: 1, Records: []domain.AuditRecord{}}}
}

func OpenAuditStore(_ string) (*AuditStore, error) {
	return newMemoryAuditStore(), nil
}
func (s *AuditStore) Append(record domain.AuditRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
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
	if len(record.Detail) > 1_000 {
		record.Detail = record.Detail[:1_000]
	}
	s.state.Records = append(s.state.Records, record)
	s.trimLocked()
	return s.persistLocked()
}

func (s *AuditStore) List(limit int) []domain.AuditRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if limit <= 0 || limit > 1_000 {
		limit = 200
	}
	start := len(s.state.Records) - limit
	if start < 0 {
		start = 0
	}
	result := append([]domain.AuditRecord(nil), s.state.Records[start:]...)
	sort.Slice(result, func(i, j int) bool { return result[i].Timestamp.After(result[j].Timestamp) })
	return result
}

func (s *AuditStore) trimLocked() {
	if len(s.state.Records) <= domain.MaxAuditRecords {
		return
	}
	start := len(s.state.Records) - domain.MaxAuditRecords
	s.state.Records = append([]domain.AuditRecord(nil), s.state.Records[start:]...)
}

func (s *AuditStore) persistLocked() error {
	return nil
}

// ListAudit implements AuditRepository without colliding with DeliveryRepository.List
// on the shared PostgreSQL implementation.
func (s *AuditStore) ListAudit(limit int) []domain.AuditRecord {
	return s.List(limit)
}

// NewAuditStore creates an isolated in-memory audit repository.
func NewAuditStore() *AuditStore { return newMemoryAuditStore() }
