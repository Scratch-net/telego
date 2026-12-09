package webproxy

import (
	"testing"
	"time"

	"github.com/gobwas/ws"
	"github.com/panjf2000/gnet/v2"
)

// readPauseWebSocketConn retains client bytes like gnet's input buffer and
// records socket read suspension.
type readPauseWebSocketConn struct {
	heartbeatTestConn
	input   []byte
	paused  bool
	pauses  int
	resumes int
}

func (c *readPauseWebSocketConn) InboundBuffered() int { return len(c.input) }

func (c *readPauseWebSocketConn) Peek(n int) ([]byte, error) { return c.input[:n], nil }

func (c *readPauseWebSocketConn) Discard(n int) (int, error) {
	c.input = c.input[n:]
	return n, nil
}

func (c *readPauseWebSocketConn) PauseRead() error {
	c.paused = true
	c.pauses++
	return nil
}

func (c *readPauseWebSocketConn) ResumeRead() error {
	c.paused = false
	c.resumes++
	return nil
}

// TestWebSocketFullInputBudgetPausesReadsForPendingUplink checks that a
// client burst larger than the socket input budget waits for the pending
// uplink instead of closing the WebSocket with 1011.
func TestWebSocketFullInputBudgetPausesReadsForPendingUplink(t *testing.T) {
	profiles := testProfiles(t)
	manager := testManager(t, profiles, func(config *ManagerConfig) {
		config.Carrier = CarrierWebSocket
	}, nil)
	session := createTestSession(t, manager, profiles[0]).Session
	transport, err := newWebSocketConnection(session, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	transport.phase = webSocketOpen
	connection := &readPauseWebSocketConn{
		owner: &budgetTestOwner{queue: make(chan gnet.Runnable, 8)},
	}
	state := &httpConnectionState{}
	handler := &httpEventHandler{server: &HTTPServer{config: HTTPServerConfig{WriteTimeout: time.Hour}}}
	t.Cleanup(func() { state.close(); transport.close() })

	// The uplink worker does not run, so every decoded message stays pending.
	var frames []Frame
	for stream := uint32(1); stream <= 4; stream++ {
		frames = append(frames, Frame{Type: FrameData, StreamID: stream, Payload: make([]byte, 32*1024)})
	}
	message := maskedClientFrame(t, ws.OpBinary, true, testFrameBatch(t, frames...))
	for range 64 {
		connection.input = append(connection.input, message...)
	}
	traffic := func() {
		t.Helper()
		if action := handler.onWebSocketTraffic(connection, state, transport); action != gnet.None {
			t.Fatalf("traffic action = %v", action)
		}
		if transport.phase != webSocketOpen || len(transport.outbound) != 0 {
			t.Fatal("full input budget closed the WebSocket")
		}
	}
	decodeUntilPaused := func() {
		t.Helper()
		for range 1024 {
			traffic()
			if connection.paused {
				return
			}
		}
		t.Fatal("full input budget did not pause reads")
	}

	decodeUntilPaused()
	queued := len(transport.inbound)
	if queued == 0 || queued == 64 || transport.uplinkPending != queued {
		t.Fatalf("queued %d messages, %d pending uplinks", queued, transport.uplinkPending)
	}
	if want := (64 - queued) * len(message); len(connection.input) != want {
		t.Fatalf("held %d input bytes, want %d", len(connection.input), want)
	}

	// Another wake without an uplink result keeps the frame and the pause.
	traffic()
	if !connection.paused || connection.resumes != 0 || len(transport.inbound) != queued {
		t.Fatal("wake without an uplink result admitted the held frame")
	}

	// A finished uplink releases its input, resumes reads, and admits one
	// more message before the budget is full again.
	finished := <-transport.inbound
	finished.reservation.Release()
	transport.uplinkResults <- webSocketUplinkResult{}
	traffic()
	if connection.resumes != 1 {
		t.Fatalf("uplink result resumed reads %d times", connection.resumes)
	}
	decodeUntilPaused()
	if len(transport.inbound) != queued || transport.uplinkPending != queued {
		t.Fatalf("after one uplink: queued %d messages, %d pending uplinks, want %d",
			len(transport.inbound), transport.uplinkPending, queued)
	}
	if want := (64 - queued - 1) * len(message); len(connection.input) != want {
		t.Fatalf("held %d input bytes, want %d", len(connection.input), want)
	}
}
