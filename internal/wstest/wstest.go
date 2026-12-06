// Package wstest provides HTTP and WebSocket fixtures for tunnel tests.
package wstest

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"authunnel/internal/wsconn"
)

// NewUnstartedIPv4Server binds an HTTP test server to IPv4 loopback.
// The caller starts it with Start or StartTLS and owns its cleanup.
func NewUnstartedIPv4Server(t *testing.T, handler http.Handler) *httptest.Server {
	t.Helper()
	ts := httptest.NewUnstartedServer(handler)
	// NewUnstartedServer has already bound a listener. Release it before binding IPv4.
	if err := ts.Listener.Close(); err != nil {
		t.Fatalf("close default test listener: %v", err)
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen on IPv4 loopback: %v", err)
	}
	ts.Listener = ln
	return ts
}

// Pair creates a connected pair of MultiplexConns over a real WebSocket.
func Pair(t *testing.T) (server *wsconn.MultiplexConn, client *wsconn.MultiplexConn) {
	t.Helper()
	serverReady := make(chan *wsconn.MultiplexConn, 1)
	serverCtx, serverCancel := context.WithCancel(context.Background())

	ts := NewUnstartedIPv4Server(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			t.Errorf("server websocket accept: %v", err)
			return
		}
		mc := wsconn.New(serverCtx, c)
		serverReady <- mc
		<-serverCtx.Done()
	}))
	ts.Start()
	t.Cleanup(func() {
		serverCancel()
		ts.Close()
	})

	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http")
	c, _, err := websocket.Dial(context.Background(), wsURL, nil)
	if err != nil {
		t.Fatalf("client websocket dial: %v", err)
	}
	clientConn := wsconn.New(context.Background(), c)
	t.Cleanup(func() { _ = clientConn.Close() })

	select {
	case sc := <-serverReady:
		return sc, clientConn
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for server connection")
		return nil, nil
	}
}

// DrainBinary starts a background reader that drives text-frame dispatch.
func DrainBinary(t *testing.T, conn *wsconn.MultiplexConn) {
	t.Helper()
	go func() {
		buf := make([]byte, 1024)
		for {
			if _, err := conn.Read(buf); err != nil {
				return
			}
		}
	}()
}
