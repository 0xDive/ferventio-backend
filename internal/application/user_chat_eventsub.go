package application

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/0xDive/ferventio-backend/internal/application/eventinbox"
	"github.com/0xDive/ferventio-backend/internal/config"
	"github.com/0xDive/ferventio-backend/internal/domain"
	"golang.org/x/net/websocket"
)

const (
	defaultUserChatEventSubURL = "wss://eventsub.wss.twitch.tv/ws"
	maxUserChatChannels        = 100
	maxUserChatMessageBytes    = 1 << 20
)

var errUserChatForbidden = errors.New("Twitch denied chat access for this channel")
var errUserChatUnauthorized = errors.New("Twitch user chat authorization rejected")

type userChatCredentialProvider interface {
	CredentialForUser(userID string) (domain.AuthCredential, error)
}

type userChatEventSubManager struct {
	clientID     string
	helixBaseURL string
	provider     userChatCredentialProvider
	lease        func(context.Context, string, bool) (domain.AuthCredential, error)
	inbox        *eventinbox.Inbox
	log          *slog.Logger
	wsURL        string
	http         *http.Client

	mu       sync.Mutex
	sessions map[string]*userChatSession
}

type userChatSession struct {
	signature string
	cancel    context.CancelFunc
	done      chan struct{}
}

type userChatWebSocketMessage struct {
	Metadata struct {
		MessageID           string `json:"message_id"`
		MessageType         string `json:"message_type"`
		SubscriptionType    string `json:"subscription_type"`
		SubscriptionVersion string `json:"subscription_version"`
	} `json:"metadata"`
	Payload struct {
		Session struct {
			ID                      string `json:"id"`
			ReconnectURL            string `json:"reconnect_url"`
			KeepaliveTimeoutSeconds int    `json:"keepalive_timeout_seconds"`
		} `json:"session"`
		Subscription struct {
			ID        string            `json:"id"`
			Type      string            `json:"type"`
			Version   string            `json:"version"`
			Status    string            `json:"status"`
			Condition map[string]string `json:"condition"`
		} `json:"subscription"`
		Event map[string]any `json:"event"`
	} `json:"payload"`
}

type userChatSubscriptionRequest struct {
	Type      string            `json:"type"`
	Version   string            `json:"version"`
	Condition map[string]string `json:"condition"`
	Transport struct {
		Method    string `json:"method"`
		SessionID string `json:"session_id"`
	} `json:"transport"`
}

func newUserChatEventSubManager(
	cfg config.Config,
	provider userChatCredentialProvider,
	lease func(context.Context, string, bool) (domain.AuthCredential, error),
	inbox *eventinbox.Inbox,
	log *slog.Logger,
) *userChatEventSubManager {
	return &userChatEventSubManager{
		clientID:     cfg.TwitchClientID,
		helixBaseURL: cfg.TwitchHelixBaseURL,
		provider:     provider,
		lease:        lease,
		inbox:        inbox,
		log:          log,
		wsURL:        defaultUserChatEventSubURL,
		http:         &http.Client{Timeout: 20 * time.Second},
		sessions:     map[string]*userChatSession{},
	}
}

// RunUserChatEventSub maintains one personal Twitch EventSub WebSocket per
// token owner that is currently needed to cover user-authorized chat channels.
func (s *Server) RunUserChatEventSub(ctx context.Context) {
	provider, ok := s.authStore.(userChatCredentialProvider)
	if !ok || s.oauth == nil {
		return
	}
	manager := newUserChatEventSubManager(s.cfg, provider, s.oauth.Lease, s.eventInbox, s.log)
	if !manager.enabled() {
		return
	}
	defer manager.stopAll()

	reconcile := func() {
		registrations, err := s.store.List()
		if err != nil {
			s.log.Warn("load registrations for user chat reconcile", "error", err)
			return
		}
		started, stopped := manager.reconcile(ctx, registrations)
		if started > 0 || stopped > 0 {
			s.log.Info(
				"user chat EventSub reconciled",
				"started", started,
				"stopped", stopped,
			)
		}
	}
	reconcile()
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			reconcile()
		}
	}
}

func (m *userChatEventSubManager) enabled() bool {
	return m != nil && m.provider != nil && m.lease != nil && m.inbox != nil &&
		strings.TrimSpace(m.clientID) != "" && strings.TrimSpace(m.helixBaseURL) != ""
}

func (m *userChatEventSubManager) reconcile(ctx context.Context, registrations []domain.Registration) (started, stopped int) {
	if !m.enabled() {
		return 0, m.stopAll()
	}

	desired := assignUserChatChannels(registrations)
	m.mu.Lock()
	defer m.mu.Unlock()

	for userID, session := range m.sessions {
		channels, ok := desired[userID]
		if ok && session.signature == userChatSessionSignature(channels) {
			delete(desired, userID)
			continue
		}
		session.cancel()
		delete(m.sessions, userID)
		stopped++
	}

	for userID, channels := range desired {
		if len(channels) == 0 {
			continue
		}
		sessionCtx, cancel := context.WithCancel(ctx)
		session := &userChatSession{
			signature: userChatSessionSignature(channels),
			cancel:    cancel,
			done:      make(chan struct{}),
		}
		m.sessions[userID] = session
		started++
		go m.runSession(sessionCtx, userID, append([]string(nil), channels...), session.done)
	}
	return started, stopped
}

func (m *userChatEventSubManager) stopAll() int {
	if m == nil {
		return 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	stopped := len(m.sessions)
	for userID, session := range m.sessions {
		session.cancel()
		delete(m.sessions, userID)
	}
	return stopped
}

func assignUserChatChannels(registrations []domain.Registration) map[string][]string {
	watchers := map[string]map[string]struct{}{}

	for _, registration := range registrations {
		userID := strings.TrimSpace(registration.UserID)
		if userID == "" {
			continue
		}
		for _, rawChannelID := range registration.ChannelIDs {
			channelID := strings.TrimSpace(rawChannelID)
			if channelID == "" ||
				!registration.AnyConfiguredNotificationRule(channelID, "mention", "reply", "highlight", "selected_user") {
				continue
			}
			if watchers[channelID] == nil {
				watchers[channelID] = map[string]struct{}{}
			}
			watchers[channelID][userID] = struct{}{}
		}
	}

	channels := make([]string, 0, len(watchers))
	for channelID := range watchers {
		channels = append(channels, channelID)
	}
	sort.Slice(channels, func(i, j int) bool {
		left := len(watchers[channels[i]])
		right := len(watchers[channels[j]])
		if left != right {
			return left < right
		}
		return channels[i] < channels[j]
	})

	assigned := map[string][]string{}
	for _, channelID := range channels {
		candidates := make([]string, 0, len(watchers[channelID]))
		for userID := range watchers[channelID] {
			candidates = append(candidates, userID)
		}
		sort.Slice(candidates, func(i, j int) bool {
			left := len(assigned[candidates[i]])
			right := len(assigned[candidates[j]])
			if left != right {
				return left < right
			}
			return candidates[i] < candidates[j]
		})
		for _, userID := range candidates {
			if len(assigned[userID]) >= maxUserChatChannels {
				continue
			}
			assigned[userID] = append(assigned[userID], channelID)
			break
		}
	}
	for userID := range assigned {
		sort.Strings(assigned[userID])
	}
	return assigned
}

func userChatSessionSignature(channels []string) string {
	hash := sha256.Sum256([]byte(strings.Join(channels, "\x00")))
	return hex.EncodeToString(hash[:])
}

func (m *userChatEventSubManager) runSession(
	ctx context.Context,
	userID string,
	channels []string,
	done chan<- struct{},
) {
	defer close(done)
	endpoint := m.wsURL
	resubscribe := true
	backoff := time.Second

	for ctx.Err() == nil {
		credential, err := m.provider.CredentialForUser(userID)
		if err == nil {
			credential, err = m.lease(ctx, credential.ID, false)
		}
		if err != nil {
			m.log.Warn("user chat EventSub credential unavailable", "user_id", userID, "error", err)
			if !waitUserChatRetry(ctx, backoff) {
				return
			}
			backoff = nextUserChatBackoff(backoff)
			continue
		}

		reconnectURL, serveErr := m.serveConnection(ctx, endpoint, credential, userID, channels, resubscribe)
		if ctx.Err() != nil {
			return
		}
		if reconnectURL != "" {
			endpoint = reconnectURL
			resubscribe = false
			backoff = time.Second
			continue
		}
		endpoint = m.wsURL
		resubscribe = true
		if errors.Is(serveErr, errUserChatUnauthorized) {
			_, _ = m.lease(ctx, credential.ID, true)
		}
		if serveErr != nil {
			m.log.Warn(
				"user chat EventSub connection closed",
				"user_id", userID,
				"channels", len(channels),
				"error", serveErr,
			)
		}
		if !waitUserChatRetry(ctx, backoff) {
			return
		}
		backoff = nextUserChatBackoff(backoff)
	}
}

func (m *userChatEventSubManager) serveConnection(
	ctx context.Context,
	endpoint string,
	credential domain.AuthCredential,
	userID string,
	channels []string,
	resubscribe bool,
) (string, error) {
	config, err := websocket.NewConfig(endpoint, "https://ferventio.app")
	if err != nil {
		return "", fmt.Errorf("create user chat WebSocket config: %w", err)
	}
	config.Dialer = &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	connection, err := websocket.DialConfig(config)
	if err != nil {
		return "", fmt.Errorf("dial user chat EventSub: %w", err)
	}
	defer connection.Close()

	cancelRead := make(chan struct{})
	defer close(cancelRead)
	go func() {
		select {
		case <-ctx.Done():
			_ = connection.Close()
		case <-cancelRead:
		}
	}()

	_ = connection.SetReadDeadline(time.Now().Add(15 * time.Second))
	welcomed := false
	for {
		var raw []byte
		if err := websocket.Message.Receive(connection, &raw); err != nil {
			return "", err
		}
		if len(raw) == 0 || len(raw) > maxUserChatMessageBytes {
			return "", errors.New("invalid user chat EventSub frame size")
		}
		var message userChatWebSocketMessage
		if err := json.Unmarshal(raw, &message); err != nil {
			return "", fmt.Errorf("decode user chat EventSub frame: %w", err)
		}

		keepalive := message.Payload.Session.KeepaliveTimeoutSeconds
		if keepalive <= 0 {
			keepalive = 10
		}
		_ = connection.SetReadDeadline(time.Now().Add(time.Duration(keepalive+10) * time.Second))

		switch message.Metadata.MessageType {
		case "session_welcome":
			if welcomed || strings.TrimSpace(message.Payload.Session.ID) == "" {
				return "", errors.New("invalid user chat EventSub welcome")
			}
			welcomed = true
			if resubscribe {
				_ = connection.SetReadDeadline(time.Now().Add(2 * time.Minute))
				active, err := m.createChatSubscriptions(
					ctx,
					credential.AccessToken,
					userID,
					message.Payload.Session.ID,
					channels,
				)
				if err != nil {
					return "", err
				}
				_ = connection.SetReadDeadline(time.Now().Add(time.Duration(keepalive+10) * time.Second))
				m.log.Info("user chat EventSub connected", "user_id", userID, "channels", active, "denied", len(channels)-active)
			} else {
				m.log.Info("user chat EventSub resumed", "user_id", userID)
			}
		case "session_keepalive":
			if !welcomed {
				return "", errors.New("user chat EventSub keepalive before welcome")
			}
		case "session_reconnect":
			reconnectURL := strings.TrimSpace(message.Payload.Session.ReconnectURL)
			if reconnectURL == "" {
				return "", errors.New("user chat EventSub reconnect URL is missing")
			}
			if err := validateUserChatReconnectURL(reconnectURL); err != nil {
				return "", err
			}
			return reconnectURL, nil
		case "notification":
			if !welcomed || message.Metadata.SubscriptionType != "channel.chat.message" {
				continue
			}
			if err := m.enqueue(message); err != nil {
				m.log.Warn(
					"user chat EventSub event was not enqueued",
					"user_id", userID,
					"event_id", message.Metadata.MessageID,
					"error", err,
				)
			}
		case "revocation":
			return "", fmt.Errorf(
				"user chat EventSub subscription revoked: %s",
				message.Payload.Subscription.Status,
			)
		}
	}
}

func (m *userChatEventSubManager) createChatSubscriptions(
	ctx context.Context,
	accessToken string,
	userID string,
	sessionID string,
	channels []string,
) (int, error) {
	if len(channels) == 0 {
		return 0, nil
	}
	// Attach a subscription promptly. A channel-specific denial must not
	// discard other successful subscriptions on the same connection.
	denied := 0
	if err := m.createChatSubscription(ctx, accessToken, userID, sessionID, channels[0]); err != nil {
		if !errors.Is(err, errUserChatForbidden) {
			return 0, err
		}
		denied++
	}
	workerCount := min(4, len(channels)-1)
	jobs := make(chan string)
	errorsChannel := make(chan error, len(channels)-1)
	var workers sync.WaitGroup
	for index := 0; index < workerCount; index++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for channelID := range jobs {
				if err := m.createChatSubscription(ctx, accessToken, userID, sessionID, channelID); err != nil {
					errorsChannel <- err
				}
			}
		}()
	}
	for _, channelID := range channels[1:] {
		jobs <- channelID
	}
	close(jobs)
	workers.Wait()
	close(errorsChannel)
	var failures []error
	for err := range errorsChannel {
		if errors.Is(err, errUserChatForbidden) {
			denied++
		} else {
			failures = append(failures, err)
		}
	}
	if len(failures) > 0 {
		return 0, errors.Join(failures...)
	}
	if denied == len(channels) {
		return 0, errUserChatForbidden
	}
	return len(channels) - denied, nil
}

func (m *userChatEventSubManager) createChatSubscription(
	ctx context.Context,
	accessToken string,
	userID string,
	sessionID string,
	channelID string,
) error {
	requestBody := userChatSubscriptionRequest{
		Type:    "channel.chat.message",
		Version: "1",
		Condition: map[string]string{
			"broadcaster_user_id": channelID,
			"user_id":             userID,
		},
	}
	requestBody.Transport.Method = "websocket"
	requestBody.Transport.SessionID = sessionID
	payload, err := json.Marshal(requestBody)
	if err != nil {
		return err
	}
	endpoint := strings.TrimSuffix(m.helixBaseURL, "/") + "/eventsub/subscriptions"
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+accessToken)
	request.Header.Set("Client-Id", m.clientID)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	response, err := m.http.Do(request)
	if err != nil {
		return fmt.Errorf("create user chat EventSub subscription for %s: %w", channelID, err)
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if response.StatusCode == http.StatusUnauthorized {
		return errUserChatUnauthorized
	}
	if response.StatusCode == http.StatusForbidden {
		return errUserChatForbidden
	}
	if response.StatusCode == http.StatusConflict {
		return nil
	}
	if response.StatusCode < 200 || response.StatusCode > 299 {
		return fmt.Errorf(
			"create user chat EventSub subscription for %s HTTP %d: %s",
			channelID,
			response.StatusCode,
			strings.TrimSpace(string(body)),
		)
	}
	return nil
}

func (m *userChatEventSubManager) enqueue(message userChatWebSocketMessage) error {
	envelope := domain.EventSubEnvelope{}
	envelope.Subscription.ID = message.Payload.Subscription.ID
	envelope.Subscription.Type = strings.TrimSpace(message.Payload.Subscription.Type)
	if envelope.Subscription.Type == "" {
		envelope.Subscription.Type = strings.TrimSpace(message.Metadata.SubscriptionType)
	}
	envelope.Subscription.Version = strings.TrimSpace(message.Payload.Subscription.Version)
	if envelope.Subscription.Version == "" {
		envelope.Subscription.Version = strings.TrimSpace(message.Metadata.SubscriptionVersion)
	}
	envelope.Subscription.Status = message.Payload.Subscription.Status
	envelope.Subscription.Condition = message.Payload.Subscription.Condition
	envelope.Event = message.Payload.Event

	messageID := envelope.ChatMessageID()
	if messageID != "" {
		messageID = "chat:" + messageID
	} else {
		messageID = "ws:" + strings.TrimSpace(message.Metadata.MessageID)
	}
	if messageID == "ws:" {
		return errors.New("user chat EventSub message ID is missing")
	}

	if err := m.inbox.Accept(messageID, envelope, eventinbox.UserChat); err != nil {
		return fmt.Errorf("persist user chat EventSub event: %w", err)
	}
	return nil
}

func waitUserChatRetry(ctx context.Context, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func nextUserChatBackoff(current time.Duration) time.Duration {
	current *= 2
	if current > time.Minute {
		return time.Minute
	}
	return current
}

func validateUserChatReconnectURL(raw string) error {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "wss" || parsed.Hostname() != "eventsub.wss.twitch.tv" ||
		parsed.User != nil || parsed.Fragment != "" || (parsed.Port() != "" && parsed.Port() != "443") {
		return errors.New("invalid Twitch EventSub reconnect URL")
	}
	return nil
}
