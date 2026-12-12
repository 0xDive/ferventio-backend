package application

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/0xDive/ferventio-backend/internal/config"
	"github.com/0xDive/ferventio-backend/internal/domain"
	"github.com/0xDive/ferventio-backend/internal/storage/memory"
)

type unreadableInbox struct {
	domain.DeliveryRepository
	err error
}

func (s unreadableInbox) ListEventSubInbox(int) ([]domain.EventSubInboxRecord, error) {
	return nil, s.err
}

func (s unreadableInbox) ListDeliveries(int) ([]domain.DeliveryRecord, error) {
	return nil, s.err
}

type unreadableAudit struct {
	domain.AuditRepository
	err error
}

func (s unreadableAudit) ListAudit(int) ([]domain.AuditRecord, error) {
	return nil, s.err
}

func TestAdminReadErrorsAreNotEmptySuccess(t *testing.T) {
	cause := errors.New("internal database failure")
	server := newTestServer(Dependencies{
		Config:     config.Config{AdminToken: "test-admin"},
		Deliveries: unreadableInbox{DeliveryRepository: memory.NewDeliveryStore(), err: cause},
		Audit:      unreadableAudit{AuditRepository: memory.NewAuditStore(), err: cause},
		Logger:     newDiscardLogger(),
	})
	for _, path := range []string{"/v1/admin/eventsub/inbox", "/v1/admin/audit", "/v1/admin/deliveries"} {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		request.Header.Set("Authorization", "Bearer test-admin")
		response := httptest.NewRecorder()
		server.Handler().ServeHTTP(response, request)
		if response.Code != http.StatusServiceUnavailable || strings.Contains(response.Body.String(), cause.Error()) {
			t.Fatalf("%s status=%d body=%s", path, response.Code, response.Body.String())
		}
	}
}
