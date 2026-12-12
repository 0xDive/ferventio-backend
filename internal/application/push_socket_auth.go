package application

import (
	"errors"
	"fmt"
	"time"

	"github.com/0xDive/ferventio-backend/internal/domain"
)

// authenticatePushDevice shares the installation rate limit and registration
// binding policy with the HTTP application. Socket framing stays in pushsocket.
func (s *Server) authenticatePushDevice(installationID, deviceSecret string) (domain.Registration, error) {
	if err := validateMobileDevice(installationID, deviceSecret); err != nil {
		return domain.Registration{}, errors.New("push authentication failed")
	}
	decision := s.takeInstallationRateLimit(installationID, deviceSecret)
	if !decision.Allowed {
		s.auditRateLimitBlock(
			decision,
			"installation",
			"WEBSOCKET",
			"/v1/push/socket",
			installationID,
			"",
		)
		retrySeconds := int(decision.RetryAfter.Round(time.Second).Seconds())
		if retrySeconds < 1 {
			retrySeconds = 1
		}
		return domain.Registration{}, fmt.Errorf("push authentication rate limited; retry after %ds", retrySeconds)
	}
	registration, err := s.store.Authenticate(installationID, deviceSecret)
	if err != nil {
		return domain.Registration{}, errors.New("push authentication failed")
	}
	if registration.Provider != "embedded_socket" {
		return domain.Registration{}, errors.New("push authentication failed")
	}
	return registration, nil
}
