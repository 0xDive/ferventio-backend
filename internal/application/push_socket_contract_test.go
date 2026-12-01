package application

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/0xDive/ferventio-backend/internal/domain"
	"github.com/0xDive/ferventio-backend/internal/storage/memory"
	"golang.org/x/net/websocket"
)

// Exercise the actual HTTP route and legacy mobile wire contract, not the
// private DTOs of the extracted socket package.
func TestPushSocketWireContract(t *testing.T) {
	registrations := memory.NewRegistrationStore()
	registration := domain.Registration{
		InstallationID: "socket-device",
		DeviceSecret:   strings.Repeat("s", 48),
		Provider:       "embedded_socket",
		Platform:       "android",
	}
	if err := registrations.Upsert(registration); err != nil {
		t.Fatal(err)
	}
	queue := memory.NewDeliveryStore()
	server := newTestServer(Dependencies{
		Registrations: registrations,
		Deliveries:    queue,
		Logger:        newDiscardLogger(),
	})
	if err := server.dispatcher.Enqueue(registration, domain.Notification{
		EventID: "event", Type: "mention", Title: "title", Body: "hello",
	}); err != nil {
		t.Fatal(err)
	}
	httpServer := httptest.NewServer(server.Handler())
	defer httpServer.Close()

	dial := func(secret string) *websocket.Conn {
		t.Helper()
		conn, err := websocket.Dial("ws"+strings.TrimPrefix(httpServer.URL, "http")+"/v1/push/socket", "", httpServer.URL)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		// Older Android clients omit protocolVersion.
		if err := websocket.JSON.Send(conn, map[string]string{
			"type": "authenticate", "installationId": registration.InstallationID, "deviceSecret": secret,
		}); err != nil {
			t.Fatal(err)
		}
		return conn
	}
	type wireMessage struct {
		Type             string               `json:"type"`
		ConnectionID     string               `json:"connectionId"`
		HeartbeatSeconds int                  `json:"heartbeatSeconds"`
		EventID          string               `json:"eventId"`
		Payload          *domain.Notification `json:"payload"`
		Message          string               `json:"message"`
	}
	read := func(conn *websocket.Conn) wireMessage {
		t.Helper()
		var message wireMessage
		if err := websocket.JSON.Receive(conn, &message); err != nil {
			t.Fatal(err)
		}
		return message
	}

	rejected := dial(strings.Repeat("x", 48))
	if message := read(rejected); message.Type != "error" || message.Message != "push authentication failed" {
		t.Fatalf("unexpected authentication rejection: %+v", message)
	}
	_ = rejected.Close()
	conn := dial(registration.DeviceSecret)
	if message := read(conn); message.Type != "authenticated" || message.ConnectionID == "" || message.HeartbeatSeconds != 45 {
		t.Fatalf("unexpected authenticated message: %+v", message)
	}
	if message := read(conn); message.Type != "notification" || message.EventID != "event" ||
		message.Payload == nil || message.Payload.EventID != "event" || message.Payload.Body != "hello" {
		t.Fatalf("unexpected notification wire message: %+v", message)
	}
	if err := websocket.JSON.Send(conn, map[string]string{"type": "ack", "eventId": "event"}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		records, err := queue.ListDeliveries(10)
		if err != nil {
			t.Fatal(err)
		}
		if len(records) == 1 && records[0].Status == domain.DeliveryStatusAcked {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("acknowledgement was not persisted: %+v", records)
		}
		time.Sleep(10 * time.Millisecond)
	}
	server.socket.Close(registration.InstallationID)
	var message wireMessage
	if err := websocket.JSON.Receive(conn, &message); err == nil {
		t.Fatalf("closed installation still received: %+v", message)
	}
}
