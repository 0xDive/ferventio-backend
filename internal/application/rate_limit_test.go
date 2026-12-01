package application

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/0xDive/ferventio-backend/internal/config"
	"github.com/0xDive/ferventio-backend/internal/storage/memory"
)

func TestRateLimiterTokenBucketAndRetryAfter(t *testing.T) {
	limiter := newRateLimiter(100, time.Hour)
	now := time.Unix(1_700_000_000, 0).UTC()
	limiter.now = func() time.Time { return now }
	policy := rateLimitPolicy{name: "test", perMinute: 60, burst: 2}

	for attempt := 0; attempt < 2; attempt++ {
		decision := limiter.take(policy, "client")
		if !decision.Allowed {
			t.Fatalf("attempt %d unexpectedly blocked: %+v", attempt, decision)
		}
	}
	blocked := limiter.take(policy, "client")
	if blocked.Allowed || blocked.RetryAfter != time.Second || !blocked.Audit {
		t.Fatalf("unexpected blocked decision: %+v", blocked)
	}
	if limiter.take(policy, "client").Audit {
		t.Fatal("repeated blocked request must not flood the audit log")
	}
	now = now.Add(time.Second)
	if decision := limiter.take(policy, "client"); !decision.Allowed {
		t.Fatalf("token was not refilled: %+v", decision)
	}
}

func TestRateLimiterBoundsKeyCardinality(t *testing.T) {
	limiter := newRateLimiter(3, time.Hour)
	limiter.now = func() time.Time { return time.Unix(1_700_000_000, 0).UTC() }
	policy := rateLimitPolicy{name: "test", perMinute: 60, burst: 1}
	for _, key := range []string{"a", "b", "c", "d", "e"} {
		_ = limiter.take(policy, key)
	}
	if len(limiter.buckets) > 3 {
		t.Fatalf("limiter exceeded max key count: %d", len(limiter.buckets))
	}
}

func TestRequestClientIPIgnoresUntrustedForwardedHeader(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	request.RemoteAddr = "198.51.100.10:1234"
	request.Header.Set("X-Forwarded-For", "203.0.113.50")
	if got := requestClientIP(request, nil); got != "198.51.100.10" {
		t.Fatalf("untrusted forwarded header was accepted: %q", got)
	}
}

func TestRequestClientIPWalksTrustedProxyChainRightToLeft(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	request.RemoteAddr = "10.0.0.5:443"
	request.Header.Set("X-Forwarded-For", "192.0.2.20, 10.0.0.4")
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	if got := requestClientIP(request, trusted); got != "192.0.2.20" {
		t.Fatalf("unexpected client IP: %q", got)
	}
}

func TestAuthIPRateLimitReturns429AndAudit(t *testing.T) {
	cfg := config.Config{
		RateLimitGeneralPerMinute:      100,
		RateLimitGeneralBurst:          10,
		RateLimitAuthPerMinute:         60,
		RateLimitAuthBurst:             1,
		RateLimitInstallationPerMinute: 100,
		RateLimitInstallationBurst:     10,
		RateLimitAdminPerMinute:        100,
		RateLimitAdminBurst:            10,
		RateLimitMaxKeys:               100,
		RateLimitIdleTTL:               time.Hour,
	}
	audit := memory.NewAuditStore()
	server := newTestServer(Dependencies{
		Config: cfg,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Audit:  audit,
	})
	handler := server.Handler()
	first := httptest.NewRecorder()
	handler.ServeHTTP(first, httptest.NewRequest(http.MethodGet, "/v1/auth/mobile/browser", nil))
	if first.Code == http.StatusTooManyRequests {
		t.Fatalf("first request unexpectedly limited: %s", first.Body.String())
	}
	second := httptest.NewRecorder()
	handler.ServeHTTP(second, httptest.NewRequest(http.MethodGet, "/v1/auth/mobile/browser", nil))
	if second.Code != http.StatusTooManyRequests {
		t.Fatalf("status=%d body=%s", second.Code, second.Body.String())
	}
	if second.Header().Get("Retry-After") != "1" || second.Header().Get("X-RateLimit-Remaining") != "0" {
		t.Fatalf("missing rate-limit headers: %+v", second.Header())
	}
	if !strings.Contains(second.Body.String(), "rate limit exceeded") {
		t.Fatalf("unexpected body: %s", second.Body.String())
	}
	records, err := audit.ListAudit(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 || records[0].Action != "security.rate_limit" || !strings.Contains(records[0].Detail, "policy=auth_ip") {
		t.Fatalf("unexpected audit records: %+v", records)
	}
}

func TestEventSubWebhookIsExemptFromGenericIPLimit(t *testing.T) {
	cfg := config.Config{
		RateLimitGeneralPerMinute:      60,
		RateLimitGeneralBurst:          1,
		RateLimitAuthPerMinute:         60,
		RateLimitAuthBurst:             1,
		RateLimitInstallationPerMinute: 60,
		RateLimitInstallationBurst:     1,
		RateLimitAdminPerMinute:        60,
		RateLimitAdminBurst:            1,
	}
	server := newTestServer(Dependencies{
		Config: cfg,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	handler := server.Handler()
	for attempt := 0; attempt < 3; attempt++ {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/v1/eventsub/webhook", nil))
		if response.Code == http.StatusTooManyRequests {
			t.Fatalf("EventSub webhook was generically rate limited on attempt %d", attempt)
		}
	}
}

func TestInstallationRateKeyRequiresBothDeviceValues(t *testing.T) {
	first := installationRateKey("installation", strings.Repeat("a", 48))
	second := installationRateKey("installation", strings.Repeat("b", 48))
	if first == second || strings.Contains(first, "installation") {
		t.Fatalf("unsafe installation rate key: %q %q", first, second)
	}
}

func TestInvalidEventSubSignatureGetsDedicatedRateLimit(t *testing.T) {
	cfg := config.Config{
		EventSubSecret:                 "eventsub-secret-value",
		RequestBodyMaxBytes:            64 << 10,
		RateLimitGeneralPerMinute:      100,
		RateLimitGeneralBurst:          10,
		RateLimitAuthPerMinute:         100,
		RateLimitAuthBurst:             10,
		RateLimitInstallationPerMinute: 100,
		RateLimitInstallationBurst:     10,
		RateLimitAdminPerMinute:        100,
		RateLimitAdminBurst:            10,
		RateLimitMaxKeys:               100,
		RateLimitIdleTTL:               time.Hour,
	}
	audit := memory.NewAuditStore()
	server := newTestServer(Dependencies{
		Config: cfg,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Audit:  audit,
	})
	handler := server.Handler()
	for attempt := 0; attempt < eventSubInvalidBurst+1; attempt++ {
		request := httptest.NewRequest(http.MethodPost, "/v1/eventsub/webhook", strings.NewReader("{}"))
		request.RemoteAddr = "198.51.100.20:1234"
		request.Header.Set("Twitch-Eventsub-Message-Id", strings.Repeat("x", 1024))
		request.Header.Set("Twitch-Eventsub-Message-Timestamp", time.Now().UTC().Format(time.RFC3339Nano))
		request.Header.Set("Twitch-Eventsub-Message-Signature", "sha256=00")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if attempt < eventSubInvalidBurst && response.Code != http.StatusForbidden {
			t.Fatalf("attempt %d status=%d body=%s", attempt, response.Code, response.Body.String())
		}
		if attempt == eventSubInvalidBurst && response.Code != http.StatusTooManyRequests {
			t.Fatalf("rate-limited attempt status=%d body=%s", response.Code, response.Body.String())
		}
	}
	records, err := audit.ListAudit(100)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) == 0 {
		t.Fatal("expected bounded invalid EventSub audit records")
	}
	for _, record := range records {
		if record.Action == "eventsub.verify" && len(record.EventID) > 256 {
			t.Fatalf("oversized EventSub ID reached audit log: %d", len(record.EventID))
		}
	}
}

func TestRateLimiterUsesCanonicalCapacityDefaults(t *testing.T) {
	for _, limiter := range []*rateLimiter{newRateLimiter(0, 0), newRateLimiter(-1, -time.Second)} {
		if limiter.maxKeys != config.DefaultRateLimitMaxKeys || limiter.idleTTL != config.DefaultRateLimitIdleTTL {
			t.Fatalf("unexpected defaults: maxKeys=%d idleTTL=%s", limiter.maxKeys, limiter.idleTTL)
		}
	}
	limiter := newRateLimiter(100, time.Hour)
	if limiter.maxKeys != 100 || limiter.idleTTL != time.Hour {
		t.Fatal("explicit limiter configuration was overridden")
	}
}
