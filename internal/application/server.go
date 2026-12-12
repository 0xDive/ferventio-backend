package application

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/0xDive/ferventio-backend/internal/application/delivery"
	"github.com/0xDive/ferventio-backend/internal/application/eventinbox"
	"github.com/0xDive/ferventio-backend/internal/application/eventprocessor"
	"github.com/0xDive/ferventio-backend/internal/application/pushsocket"
	"github.com/0xDive/ferventio-backend/internal/application/settingssync"
	"github.com/0xDive/ferventio-backend/internal/application/twitchoauth"
	"github.com/0xDive/ferventio-backend/internal/config"
	"github.com/0xDive/ferventio-backend/internal/domain"
	"github.com/0xDive/ferventio-backend/internal/security"
)

type Server struct {
	cfg                         config.Config
	store                       domain.RegistrationRepository
	authStore                   domain.AuthRepository
	dispatcher                  *delivery.Dispatcher
	deliveries                  domain.DeliveryRepository
	audit                       domain.AuditRepository
	settingsSync                *settingssync.Service
	readiness                   domain.ReadinessChecker
	socket                      *pushsocket.Handler
	eventInbox                  *eventinbox.Inbox
	eventSubReconcile           chan struct{}
	eventSub                    *eventSubManager
	metadata                    *twitchMetadataClient
	oauth                       *twitchoauth.Client
	rateLimiter                 *rateLimiter
	rateLimitGeneralPolicy      rateLimitPolicy
	rateLimitAuthPolicy         rateLimitPolicy
	rateLimitInstallationPolicy rateLimitPolicy
	rateLimitAdminPolicy        rateLimitPolicy
	log                         *slog.Logger
}

// Dependencies contains every external adapter required by the HTTP application.
// The process composition root owns concrete construction; application never opens
// databases or reads deployment files directly.
type Dependencies struct {
	Config        config.Config
	Registrations domain.RegistrationRepository
	Auth          domain.AuthRepository
	Sender        delivery.Sender
	Deliveries    domain.DeliveryRepository
	Audit         domain.AuditRepository
	Settings      domain.SettingsSyncRepository
	Readiness     domain.ReadinessChecker
	Logger        *slog.Logger
}

// New creates the application using explicit ports and adapters.
// Deliveries, Audit and Settings must be supplied by the caller; no storage
// implementation is selected by the application.
func New(deps Dependencies) *Server {
	readiness := deps.Readiness
	if readiness == nil {
		if checker, ok := deps.Registrations.(domain.ReadinessChecker); ok {
			readiness = checker
		}
	}
	logger := deps.Logger
	if logger == nil {
		logger = slog.Default()
	}
	server := &Server{
		cfg:               deps.Config,
		store:             deps.Registrations,
		authStore:         deps.Auth,
		deliveries:        deps.Deliveries,
		audit:             deps.Audit,
		readiness:         readiness,
		eventSubReconcile: make(chan struct{}, 1),
		eventSub:          newEventSubManager(deps.Config),
		metadata:          newTwitchMetadataClient(deps.Config),
		oauth:             twitchoauth.New(deps.Config, deps.Auth),
		rateLimiter:       newRateLimiter(deps.Config.RateLimitMaxKeys, deps.Config.RateLimitIdleTTL),
		rateLimitGeneralPolicy: rateLimitPolicy{
			name:      "general_ip",
			perMinute: rateLimitGeneralPerMinute(deps.Config),
			burst:     rateLimitGeneralBurst(deps.Config),
		},
		rateLimitAuthPolicy: rateLimitPolicy{
			name:      "auth_ip",
			perMinute: rateLimitAuthPerMinute(deps.Config),
			burst:     rateLimitAuthBurst(deps.Config),
		},
		rateLimitInstallationPolicy: rateLimitPolicy{
			name:      "installation",
			perMinute: rateLimitInstallationPerMinute(deps.Config),
			burst:     rateLimitInstallationBurst(deps.Config),
		},
		rateLimitAdminPolicy: rateLimitPolicy{
			name:      "admin_ip",
			perMinute: rateLimitAdminPerMinute(deps.Config),
			burst:     rateLimitAdminBurst(deps.Config),
		},
		log: logger,
	}
	if deps.Settings != nil {
		server.settingsSync = settingssync.New(deps.Settings, server.auditRecord)
	}
	hub := pushsocket.NewHub()
	server.dispatcher = delivery.New(deps.Registrations, deps.Deliveries, deps.Sender, hub.SendNotification, server.auditRecord, logger)
	server.socket = pushsocket.New(hub, server.authenticatePushDevice, server.dispatcher, server.auditRecord, logger, writeError)
	processor := eventprocessor.New(deps.Registrations, deps.Deliveries, server.dispatcher.Enqueue, server.auditRecord, logger)
	server.eventInbox = eventinbox.New(deps.Deliveries, processor.Process, server.auditRecord, logger)
	return server
}

func (s *Server) RunBackgroundWorkers(ctx context.Context) {
	go s.dispatcher.Run(ctx)
	go s.runEventSubReconciler(ctx)
	go s.eventInbox.Run(ctx)
	<-ctx.Done()
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /{$}", http.RedirectHandler("/privacy", http.StatusFound))
	mux.HandleFunc("GET /privacy", privacyPolicy)
	mux.HandleFunc("GET /privacy/en", privacyPolicy)
	mux.HandleFunc("GET /healthz", s.health)
	mux.HandleFunc("GET /readyz", s.ready)
	mux.HandleFunc("GET /v1/push/vapid-public-key", s.vapidPublicKey)
	mux.HandleFunc("GET /v1/twitch/badges/global", s.globalTwitchBadges)
	mux.HandleFunc("GET /v1/twitch/badges/{broadcasterID}", s.channelTwitchBadges)
	mux.HandleFunc("POST /v1/auth/mobile/start", s.startMobileAuth)
	mux.HandleFunc("GET /v1/auth/mobile/browser", s.beginBrowserAuth)
	mux.HandleFunc("GET /v1/auth/twitch/callback", s.twitchOAuthCallback)
	mux.HandleFunc("POST /v1/auth/mobile/complete", s.completeMobileAuth)
	mux.HandleFunc("POST /v1/auth/token", s.leaseMobileToken)
	mux.HandleFunc("DELETE /v1/auth/session", s.deleteMobileSession)
	mux.HandleFunc("DELETE /v1/auth/device", s.revokeMobileDevice)
	mux.HandleFunc("DELETE /v1/auth/sessions", s.revokeAllMobileSessions)
	mux.HandleFunc("GET /v1/sync/settings", s.getSettingsSync)
	mux.HandleFunc("PUT /v1/sync/settings", s.putSettingsSync)
	mux.HandleFunc("GET /v1/sync/settings/history", s.getSettingsSyncHistory)
	mux.HandleFunc("POST /v1/sync/settings/restore/{revision}", s.restoreSettingsSyncRevision)
	mux.HandleFunc("PUT /v1/push/registrations/{installationID}", s.upsertRegistration)
	mux.HandleFunc("DELETE /v1/push/registrations/{installationID}", s.deleteRegistration)
	mux.HandleFunc("POST /v1/push/registrations/{installationID}/self-test", s.selfTest)
	mux.Handle("GET /v1/push/socket", s.socket)
	mux.HandleFunc("POST /v1/eventsub/webhook", s.eventSubWebhook)
	mux.HandleFunc("POST /v1/admin/eventsub/reconcile", s.adminReconcileEventSub)
	mux.HandleFunc("GET /v1/admin/eventsub/subscriptions", s.adminListEventSubSubscriptions)
	mux.HandleFunc("DELETE /v1/admin/eventsub/subscriptions", s.adminDeleteEventSubSubscriptions)
	mux.HandleFunc("GET /v1/admin/eventsub/inbox", s.adminEventSubInbox)
	mux.HandleFunc("POST /v1/admin/eventsub/inbox/{messageID}/retry", s.adminRetryEventSubInbox)
	mux.HandleFunc("GET /v1/admin/deliveries", s.adminDeliveryHistory)
	mux.HandleFunc("GET /v1/admin/audit", s.adminAuditLog)
	mux.HandleFunc("POST /v1/admin/push/{installationID}", s.adminPush)
	return s.recoverPanic(s.logRequests(s.rateLimitRequests(mux)))
}

func (s *Server) health(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) ready(w http.ResponseWriter, r *http.Request) {
	if s.readiness == nil {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := s.readiness.Ping(ctx); err != nil {
		s.log.Warn("readiness check failed", "error", err)
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) vapidPublicKey(w http.ResponseWriter, _ *http.Request) {
	if s.cfg.VAPIDPublicKey == "" {
		writeError(w, http.StatusServiceUnavailable, "VAPID is not configured")
		return
	}
	writeJSON(w, http.StatusOK, domain.VAPIDResponse{PublicKey: s.cfg.VAPIDPublicKey})
}

func (s *Server) globalTwitchBadges(w http.ResponseWriter, r *http.Request) {
	body, err := s.metadata.globalChatBadges(r.Context())
	if err != nil {
		s.writeMetadataError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=21600, stale-if-error=86400")
	writeRawJSON(w, http.StatusOK, body)
}

func (s *Server) channelTwitchBadges(w http.ResponseWriter, r *http.Request) {
	body, err := s.metadata.channelChatBadges(r.Context(), r.PathValue("broadcasterID"))
	if err != nil {
		s.writeMetadataError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=1800, stale-if-error=21600")
	writeRawJSON(w, http.StatusOK, body)
}

func (s *Server) writeMetadataError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errTwitchMetadataDisabled):
		writeError(w, http.StatusServiceUnavailable, "Twitch metadata relay is not configured")
	case strings.Contains(err.Error(), "invalid broadcaster ID"):
		writeError(w, http.StatusBadRequest, "invalid broadcaster ID")
	default:
		s.log.Warn("Twitch metadata request failed", "error", err)
		writeError(w, http.StatusBadGateway, "Twitch metadata is temporarily unavailable")
	}
}

func (s *Server) upsertRegistration(w http.ResponseWriter, r *http.Request) {
	installationID := r.PathValue("installationID")
	var registration domain.Registration
	if err := s.decodeJSON(w, r, &registration); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if registration.InstallationID != installationID {
		writeError(w, http.StatusBadRequest, "installationId does not match URL")
		return
	}
	normalizeRegistration(&registration)
	if err := validateRegistration(registration); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if !s.enforceInstallationRateLimit(w, r, registration.InstallationID, registration.DeviceSecret) {
		return
	}
	registration.NormalizeNotificationPreferences()
	if s.authStore != nil && s.oauth != nil {
		credential, err := s.authStore.CredentialForInstallation(
			registration.InstallationID,
			registration.DeviceSecret,
		)
		if err != nil {
			// A production server with OAuth enabled must never accept an orphaned
			// installation. Otherwise an attacker could fill the registration store
			// or bind arbitrary channel rules without completing Twitch authorization.
			s.auditRecord(domain.AuditRecord{
				Action:         "push.registration.upsert",
				Status:         "unauthorized",
				InstallationID: registration.InstallationID,
				Detail:         err.Error(),
			})
			writeError(w, http.StatusUnauthorized, "active Twitch authorization is required")
			return
		}
		registration.UserID = credential.UserID
		registration.UserLogin = credential.Login
		requestedModeratorIDs := append([]string(nil), registration.ModeratorChannelIDs...)
		verifiedModeratorIDs, verifyErr := s.oauth.ModeratedChannelIDs(r.Context(), credential.ID)
		if verifyErr != nil {
			// Never grant moderator-only subscriptions from client assertions. During a
			// temporary Twitch failure, retain only previously verified IDs for this device.
			registration.ModeratorChannelIDs = nil
			if existing, existingErr := s.store.Get(registration.InstallationID); existingErr == nil &&
				existing.UserID == credential.UserID {
				registration.ModeratorChannelIDs = domain.IntersectChannelIDs(
					requestedModeratorIDs,
					existing.ModeratorChannelIDs,
				)
			}
			s.log.Warn(
				"moderated channels verification failed",
				"installation", registration.InstallationID,
				"user_id", credential.UserID,
				"error", verifyErr,
			)
			s.auditRecord(domain.AuditRecord{
				Action:         "push.registration.moderation_verify",
				Status:         "failed_safe",
				InstallationID: registration.InstallationID,
				UserID:         credential.UserID,
				Detail:         verifyErr.Error(),
			})
		} else {
			registration.ModeratorChannelIDs = domain.IntersectChannelIDs(
				requestedModeratorIDs,
				verifiedModeratorIDs,
			)
		}
	} else {
		// EventSub rules and channel bindings are accepted only from a server-backed
		// OAuth session. An unauthenticated client may register a transport for a
		// self-test, but it cannot create subscriptions or impersonate a moderator.
		registration.UserID = ""
		registration.UserLogin = ""
		registration.ChannelIDs = nil
		registration.ModeratorChannelIDs = nil
		registration.NotificationRules = nil
		registration.NotificationChannelRules = nil
		registration.NotificationChannelMutedUntilEpochMillis = nil
		registration.HighlightPhrases = nil
		registration.SelectedUserLogins = nil
	}
	registration.UpdatedAt = time.Now().UTC()
	if err := s.store.Upsert(registration); err != nil {
		if errors.Is(err, domain.ErrDeviceSecretMismatch) {
			writeError(w, http.StatusForbidden, "device secret mismatch")
			return
		}
		writeError(w, http.StatusInternalServerError, "registration was not saved")
		return
	}
	s.auditRecord(domain.AuditRecord{
		Action:         "push.registration.upsert",
		Status:         "ok",
		InstallationID: registration.InstallationID,
		UserID:         registration.UserID,
		Detail:         registration.Provider,
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "registered"})
	s.requestEventSubReconcile()
}

func (s *Server) deleteRegistration(w http.ResponseWriter, r *http.Request) {
	err := s.store.Delete(r.PathValue("installationID"), r.Header.Get("X-Device-Secret"))
	switch {
	case errors.Is(err, domain.ErrRegistrationNotFound):
		writeError(w, http.StatusNotFound, "registration not found")
	case errors.Is(err, domain.ErrDeviceSecretMismatch):
		writeError(w, http.StatusForbidden, "device secret mismatch")
	case err != nil:
		writeError(w, http.StatusInternalServerError, "registration was not deleted")
	default:
		installationID := r.PathValue("installationID")
		s.socket.Close(installationID)
		s.auditRecord(domain.AuditRecord{
			Action:         "push.registration.delete",
			Status:         "ok",
			InstallationID: installationID,
		})
		w.WriteHeader(http.StatusNoContent)
		s.requestEventSubReconcile()
	}
}

func (s *Server) selfTest(w http.ResponseWriter, r *http.Request) {
	registration, ok := s.authorizeDevice(w, r)
	if !ok {
		return
	}
	notification := domain.Notification{
		Title:     "Ferventio",
		Body:      "Тестовое push-уведомление работает",
		MessageID: fmt.Sprintf("self-test-%d", time.Now().UnixNano()),
	}
	if err := s.dispatcher.Enqueue(registration, notification); err != nil {
		s.log.Error("self test push failed", "error", err, "installation", registration.InstallationID)
		writeError(w, http.StatusBadGateway, "push delivery failed")
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"status": "sent"})
}

func (s *Server) adminPush(w http.ResponseWriter, r *http.Request) {
	if s.cfg.AdminToken == "" || !security.EqualSecret(bearerToken(r), s.cfg.AdminToken) {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	registration, err := s.store.Get(r.PathValue("installationID"))
	if errors.Is(err, domain.ErrRegistrationNotFound) {
		writeError(w, http.StatusNotFound, "registration not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "registration lookup failed")
		return
	}
	var notification domain.Notification
	if err := s.decodeJSON(w, r, &notification); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(notification.Body) == "" {
		writeError(w, http.StatusBadRequest, "body is required")
		return
	}
	if notification.Title == "" {
		notification.Title = "Ferventio"
	}
	if err := s.dispatcher.Enqueue(registration, notification); err != nil {
		s.log.Error("admin push failed", "error", err, "installation", registration.InstallationID)
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"status": "sent"})
}

func (s *Server) authorizeDevice(w http.ResponseWriter, r *http.Request) (domain.Registration, bool) {
	registration, err := s.store.Authenticate(
		r.PathValue("installationID"),
		r.Header.Get("X-Device-Secret"),
	)
	switch {
	case errors.Is(err, domain.ErrRegistrationNotFound):
		writeError(w, http.StatusNotFound, "registration not found")
		return domain.Registration{}, false
	case errors.Is(err, domain.ErrDeviceSecretMismatch):
		writeError(w, http.StatusForbidden, "device secret mismatch")
		return domain.Registration{}, false
	case err != nil:
		writeError(w, http.StatusInternalServerError, "registration lookup failed")
		return domain.Registration{}, false
	default:
		return registration, true
	}
}

func (s *Server) decodeJSON(w http.ResponseWriter, r *http.Request, target any) error {
	r.Body = http.MaxBytesReader(w, r.Body, s.cfg.RequestBodyMaxBytes)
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

func normalizeRegistration(registration *domain.Registration) {
	registration.Platform = strings.ToLower(strings.TrimSpace(registration.Platform))
	registration.Provider = strings.ToLower(strings.TrimSpace(registration.Provider))
	registration.APNsDeviceToken = strings.TrimSpace(registration.APNsDeviceToken)
	registration.Endpoint = strings.TrimSpace(registration.Endpoint)
	if registration.Platform == "" {
		// 0.9.5 Android clients omitted this default value because kotlinx.serialization
		// does not encode default-valued properties unless encodeDefaults is enabled.
		registration.Platform = "android"
	}
}

func validateRegistration(registration domain.Registration) error {
	if err := validateMobileDevice(registration.InstallationID, registration.DeviceSecret); err != nil {
		return err
	}
	switch registration.Platform {
	case "android":
		switch registration.Provider {
		case "fcm":
			if registration.FirebaseInstallation == "" {
				return errors.New("firebaseInstallationId is required for FCM")
			}
		case "unifiedpush":
			if registration.Endpoint == "" || registration.P256DH == "" || registration.Auth == "" {
				return errors.New("endpoint, p256dh and auth are required for UnifiedPush")
			}
			if err := security.ValidatePublicHTTPSURL(registration.Endpoint); err != nil {
				return errors.New("UnifiedPush endpoint must be a public HTTPS URL")
			}
		case "embedded_socket":
			// The device authenticates the persistent WebSocket with installationId and deviceSecret.
		default:
			return errors.New("android provider must be fcm, unifiedpush, or embedded_socket")
		}
	case "ios":
		if registration.Provider != "apns" {
			return errors.New("ios provider must be apns")
		}
		if registration.APNsDeviceToken == "" {
			return errors.New("apnsDeviceToken is required for APNs")
		}
	default:
		return errors.New("platform must be android or ios")
	}
	return nil
}

func (s *Server) logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		next.ServeHTTP(w, r)
		s.log.Info("request", "method", r.Method, "path", r.URL.Path, "duration", time.Since(started))
	})
}

func (s *Server) recoverPanic(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if recovered := recover(); recovered != nil {
				s.log.Error("panic", "value", recovered)
				writeError(w, http.StatusInternalServerError, "internal server error")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func bearerToken(r *http.Request) string {
	value := strings.TrimSpace(r.Header.Get("Authorization"))
	if !strings.HasPrefix(value, "Bearer ") {
		return ""
	}
	return strings.TrimSpace(strings.TrimPrefix(value, "Bearer "))
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

func writeRawJSON(w http.ResponseWriter, status int, body []byte) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func (s *Server) auditRecord(record domain.AuditRecord) {
	if s.audit == nil {
		return
	}
	if err := s.audit.Append(record); err != nil {
		s.log.Warn("audit record was not persisted", "action", record.Action, "error", err)
	}
}

func (s *Server) adminEventSubInbox(w http.ResponseWriter, r *http.Request) {
	if !s.authorizeAdmin(w, r) {
		return
	}
	limit := queryLimit(r, 200, 1_000)
	records, err := s.eventInbox.List(limit)
	if err != nil {
		s.log.Error("list EventSub inbox", "error", err)
		writeError(w, http.StatusServiceUnavailable, "EventSub inbox is unavailable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": records})
}

func (s *Server) adminRetryEventSubInbox(w http.ResponseWriter, r *http.Request) {
	if !s.authorizeAdmin(w, r) {
		return
	}
	messageID := strings.TrimSpace(r.PathValue("messageID"))
	if messageID == "" {
		writeError(w, http.StatusBadRequest, "message id is required")
		return
	}
	if err := s.eventInbox.Retry(messageID); err != nil {
		if errors.Is(err, domain.ErrRegistrationNotFound) {
			writeError(w, http.StatusNotFound, "EventSub inbox item not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "EventSub inbox item was not updated")
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"status": "queued"})
}

func (s *Server) adminDeliveryHistory(w http.ResponseWriter, r *http.Request) {
	if !s.authorizeAdmin(w, r) {
		return
	}
	limit := queryLimit(r, 200, 1_000)
	records, err := s.deliveries.ListDeliveries(limit)
	if err != nil {
		s.log.Error("list delivery history", "error", err)
		writeError(w, http.StatusServiceUnavailable, "delivery history is unavailable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": records})
}

func (s *Server) adminAuditLog(w http.ResponseWriter, r *http.Request) {
	if !s.authorizeAdmin(w, r) {
		return
	}
	limit := queryLimit(r, 200, 1_000)
	records, err := s.audit.ListAudit(limit)
	if err != nil {
		s.log.Error("list audit records", "error", err)
		writeError(w, http.StatusServiceUnavailable, "audit log is unavailable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": records})
}

func (s *Server) authorizeAdmin(w http.ResponseWriter, r *http.Request) bool {
	if s.cfg.AdminToken == "" || !security.EqualSecret(bearerToken(r), s.cfg.AdminToken) {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return false
	}
	return true
}

func queryLimit(r *http.Request, fallback, maximum int) int {
	value := fallback
	if parsed, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && parsed > 0 {
		value = parsed
	}
	if value > maximum {
		value = maximum
	}
	return value
}
