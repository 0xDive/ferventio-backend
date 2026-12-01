package application

import (
	"encoding/base64"

	"github.com/0xDive/ferventio-backend/internal/storage/memory"
)

func testAuthKey() string {
	return base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
}

// newTestServer provides isolated test adapters for dependencies a test does not
// need to customize. Production construction has no in-memory fallback.
func newTestServer(deps Dependencies) *Server {
	if deps.Deliveries == nil {
		deps.Deliveries = memory.NewDeliveryStore()
	}
	if deps.Audit == nil {
		deps.Audit = memory.NewAuditStore()
	}
	if deps.Settings == nil {
		deps.Settings = memory.NewSettingsSyncStore()
	}
	return New(deps)
}
