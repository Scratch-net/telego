package webproxy

import (
	"bytes"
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

// readPauseFixture drives the owner callback directly. The uplink worker does
// not run, so every decoded message stays pending until finishUplink.
type readPauseFixture struct {
	transport  *webSocketConnection
	connection *readPauseWebSocketConn
	state      *httpConnectionState
	handler    *httpEventHandler
}

func newReadPauseFixture(t *testing.T) *readPauseFixture {
	t.Helper()
	profiles := testProfiles(t)
	manager := testManager(t, profiles, func(config *ManagerConfig) {
		config.Carrier = CarrierWebSocket
		// Liveness timers queue owner tasks that this fixture never runs.
		// Keep them from firing during the test.
		config.Timeouts.LongPoll = time.Hour
	}, nil)
	session := createTestSession(t, manager, profiles[0]).Session
	transport, err := newWebSocketConnection(session, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	transport.phase = webSocketOpen
	f := &readPauseFixture{
		transport: transport,
		connection: &readPauseWebSocketConn{
			owner: &budgetTestOwner{queue: make(chan gnet.Runnable, 8)},
		},
		state:   &httpConnectionState{},
		handler: &httpEventHandler{server: &HTTPServer{config: HTTPServerConfig{WriteTimeout: time.Hour}}},
	}
	t.Cleanup(func() { f.state.close(); transport.close() })
	return f
}

// traffic runs one owner callback and requires the WebSocket to stay open.
func (f *readPauseFixture) traffic(t *testing.T) {
	t.Helper()
	if action := f.handler.onWebSocketTraffic(f.connection, f.state, f.transport); action != gnet.None {
		t.Fatalf("traffic action = %v", action)
	}
	if f.transport.phase != webSocketOpen || len(f.transport.outbound) != 0 {
		t.Fatal("retained input closed the WebSocket")
	}
}

func (f *readPauseFixture) trafficUntil(t *testing.T, done func() bool) {
	t.Helper()
	for range 1024 {
		f.traffic(t)
		if done() {
			return
		}
	}
	t.Fatal("condition not reached")
}

// finishUplink acts as the uplink worker for the oldest queued message.
func (f *readPauseFixture) finishUplink() {
	finished := <-f.transport.inbound
	finished.reservation.Release()
	f.transport.uplinkResults <- webSocketUplinkResult{}
}

// readPauseTestMessage is one 128 KiB uplink message of four DATA frames, as
// in the echo transfer.
func readPauseTestMessage(t *testing.T) []byte {
	t.Helper()
	var frames []Frame
	for stream := uint32(1); stream <= 4; stream++ {
		frames = append(frames, Frame{Type: FrameData, StreamID: stream, Payload: make([]byte, 32*1024)})
	}
	return maskedClientFrame(t, ws.OpBinary, true, testFrameBatch(t, frames...))
}

// TestWebSocketFullInputBudgetPausesReadsForPendingUplink checks that a
// client burst larger than the socket input budget waits for the pending
// uplink instead of closing the WebSocket with 1011.
func TestWebSocketFullInputBudgetPausesReadsForPendingUplink(t *testing.T) {
	f := newReadPauseFixture(t)
	message := readPauseTestMessage(t)
	for range 64 {
		f.connection.input = append(f.connection.input, message...)
	}
	paused := func() bool { return f.connection.paused }

	f.trafficUntil(t, paused)
	queued := len(f.transport.inbound)
	if queued == 0 || queued == 64 || f.transport.uplinkPending != queued {
		t.Fatalf("queued %d messages, %d pending uplinks", queued, f.transport.uplinkPending)
	}
	if want := (64 - queued) * len(message); len(f.connection.input) != want {
		t.Fatalf("held %d input bytes, want %d", len(f.connection.input), want)
	}

	// Another wake without an uplink result keeps the frame and the pause.
	f.traffic(t)
	if !f.connection.paused || f.connection.resumes != 0 || len(f.transport.inbound) != queued {
		t.Fatal("wake without an uplink result admitted the held frame")
	}

	// A finished uplink releases its input, resumes reads, and admits one
	// more message before the budget is full again.
	f.finishUplink()
	f.traffic(t)
	if f.connection.resumes != 1 {
		t.Fatalf("uplink result resumed reads %d times", f.connection.resumes)
	}
	f.trafficUntil(t, paused)
	if len(f.transport.inbound) != queued || f.transport.uplinkPending != queued {
		t.Fatalf("after one uplink: queued %d messages, %d pending uplinks, want %d",
			len(f.transport.inbound), f.transport.uplinkPending, queued)
	}
	if want := (64 - queued - 1) * len(message); len(f.connection.input) != want {
		t.Fatalf("held %d input bytes, want %d", len(f.connection.input), want)
	}
}

// TestWebSocketPongBehindPendingUplinkPausesReads checks that a pong in an
// upload stream neither closes the WebSocket while it waits for a pending
// uplink nor after it is decoded with a large input suffix behind it.
func TestWebSocketPongBehindPendingUplinkPausesReads(t *testing.T) {
	f := newReadPauseFixture(t)
	message := readPauseTestMessage(t)
	pong := maskedClientFrame(t, ws.OpPong, true, nil)
	f.connection.input = append(append(append(f.connection.input, message...), pong...), message...)

	f.trafficUntil(t, func() bool { return f.transport.uplinkPending == 1 })
	// The pong waits for the pending uplink. More than one input quantum is
	// retained behind it, so socket reads stop instead of a 1011 close.
	f.traffic(t)
	if !f.connection.paused || f.connection.pauses != 1 {
		t.Fatalf("deferred pong: paused=%t pauses=%d", f.connection.paused, f.connection.pauses)
	}
	if want := len(pong) + len(message); len(f.connection.input) != want {
		t.Fatalf("held %d input bytes, want %d", len(f.connection.input), want)
	}

	// The uplink result resumes reads. The pong is decoded, and the message
	// behind it drains without new socket reads.
	f.finishUplink()
	f.traffic(t)
	if f.connection.resumes != 2 || f.connection.pauses != 2 || f.connection.paused {
		t.Fatalf("after pong: pauses=%d resumes=%d paused=%t",
			f.connection.pauses, f.connection.resumes, f.connection.paused)
	}
	if want := len(message); len(f.connection.input) != want {
		t.Fatalf("pong left %d input bytes, want %d", len(f.connection.input), want)
	}
	f.trafficUntil(t, func() bool { return len(f.transport.inbound) == 1 })
	if len(f.connection.input) != 0 || f.transport.uplinkPending != 1 {
		t.Fatalf("second message: %d input bytes left, %d pending uplinks",
			len(f.connection.input), f.transport.uplinkPending)
	}
}

// TestHTTPServerWebSocketHeldUplinkBurst sends 8 MiB through real gnet while
// the session holds the uplink, so every decoded message stays pending. The
// socket input budget admits 46 messages of 128 KiB. A pong after 32 messages
// waits for the pending uplinks with more than 64 KiB behind it. In both cases
// decoding stops without a close, and every byte is echoed after the uplink is
// released.
func TestHTTPServerWebSocketHeldUplinkBurst(t *testing.T) {
	for _, test := range []struct {
		name       string
		pongAfter  int
		wantQueued int
	}{
		{name: "full budget", pongAfter: -1, wantQueued: 46},
		{name: "pong", pongAfter: 32, wantQueued: 32},
	} {
		t.Run(test.name, func(t *testing.T) {
			runHeldUplinkBurst(t, test.pongAfter, test.wantQueued)
		})
	}
}

func runHeldUplinkBurst(t *testing.T, pongAfter, wantQueued int) {
	t.Helper()
	const streams, perStream, chunk = 4, 2 << 20, 32 * 1024
	app := newHTTPTestApplicationWithConfig(t, time.Second, func(config *ManagerConfig) {
		config.Carrier = CarrierWebSocket
	}, nil)
	created := createTestSession(t, app.manager, app.profiles[0])
	session := created.Session
	setUplinkHeld := func(held bool) {
		session.mu.Lock()
		defer session.mu.Unlock()
		// A closed session has no lane; the reads below report the close.
		if lane := session.carrierLanes[0]; lane != nil {
			lane.upActive = held
		}
	}
	setUplinkHeld(true)
	client, response := dialWebSocketTest(t, app.address, webSocketProtocolPrefix+created.Token, "", nil)
	if response.StatusCode != 101 {
		t.Fatalf("upgrade = %d", response.StatusCode)
	}
	defer client.close()

	pattern := func(stream, offset int) byte { return byte(stream*31 + offset%251) }
	var opens []Frame
	for stream := 1; stream <= streams; stream++ {
		opens = append(opens, Frame{Type: FrameOpen, StreamID: uint32(stream)})
	}
	client.write(t, ws.OpBinary, true, testFrameBatch(t, opens...))
	writeErr := make(chan error, 1)
	go func() {
		for message, offset := 0, 0; offset < perStream; message, offset = message+1, offset+chunk {
			if message == pongAfter {
				if err := client.writeFrame(ws.MaskFrame(ws.NewFrame(ws.OpPong, true, nil))); err != nil {
					writeErr <- err
					return
				}
			}
			var batch []byte
			for stream := 1; stream <= streams; stream++ {
				payload := make([]byte, chunk)
				for index := range payload {
					payload[index] = pattern(stream, offset+index)
				}
				batch, _ = AppendFrame(batch, Frame{Type: FrameData, StreamID: uint32(stream), Payload: payload})
			}
			if err := client.writeFrame(ws.MaskFrame(ws.NewFrame(ws.OpBinary, true, batch))); err != nil {
				writeErr <- err
				return
			}
		}
		writeErr <- nil
	}()

	// Each queued data message owns one reservation item plus one per DATA
	// frame; the held OPEN batch owns one item.
	wantItems := 1 + wantQueued*(1+streams)
	ownedItems := func() (int, bool) {
		session.mu.Lock()
		defer session.mu.Unlock()
		return session.carrierOwnedItems, session.closed
	}
	eventually(t, 5*time.Second, func() bool {
		items, closed := ownedItems()
		return items == wantItems || closed
	})
	// The writer stays ahead, so further decoding or a close would show now.
	time.Sleep(100 * time.Millisecond)
	if items, closed := ownedItems(); items != wantItems || closed {
		t.Fatalf("held uplink: %d owned items, closed=%t; want %d items and an open session", items, closed, wantItems)
	}
	setUplinkHeld(false)

	received := make([]int, streams+1)
	for remaining := streams * perStream; remaining > 0; {
		frames, err := readWebSocketBatchResult(t, client, 10*time.Second)
		if err != nil {
			t.Fatalf("read downlink with %d bytes left: %v", remaining, err)
		}
		for _, frame := range frames {
			if frame.Type != FrameData {
				continue
			}
			stream := int(frame.StreamID)
			for index, value := range frame.Payload {
				if value != pattern(stream, received[stream]+index) {
					t.Fatalf("stream %d byte %d changed", stream, received[stream]+index)
				}
			}
			received[stream] += len(frame.Payload)
			remaining -= len(frame.Payload)
		}
	}
	if err := <-writeErr; err != nil {
		t.Fatal(err)
	}
}

// TestWebSocketFullInputBudgetRetriesContinuationFrame checks that a
// continuation frame that the input budget cannot admit waits for a pending
// uplink and then completes its message unchanged.
func TestWebSocketFullInputBudgetRetriesContinuationFrame(t *testing.T) {
	f := newReadPauseFixture(t)
	const whole = 40
	message := readPauseTestMessage(t)
	for range whole {
		f.connection.input = append(f.connection.input, message...)
	}
	var frames []Frame
	for stream := uint32(1); stream <= 16; stream++ {
		frames = append(frames, Frame{Type: FrameData, StreamID: stream, Payload: bytes.Repeat([]byte{byte(stream)}, 32*1024)})
	}
	batch := testFrameBatch(t, frames...)
	start := maskedClientFrame(t, ws.OpBinary, false, batch[:1024])
	continuation := maskedClientFrame(t, ws.OpContinuation, true, batch[1024:])
	f.connection.input = append(append(f.connection.input, start...), continuation...)

	f.trafficUntil(t, func() bool { return f.connection.paused })
	if !f.transport.decoder.fragmentedMessageOpen() || len(f.connection.input) != len(continuation) ||
		len(f.transport.inbound) != whole {
		t.Fatalf("pause: fragment open=%t, held %d bytes (continuation %d), queued %d",
			f.transport.decoder.fragmentedMessageOpen(), len(f.connection.input), len(continuation), len(f.transport.inbound))
	}

	f.finishUplink()
	f.trafficUntil(t, func() bool { return len(f.transport.inbound) == whole })
	if len(f.connection.input) != 0 || f.connection.paused {
		t.Fatalf("after retry: %d input bytes left, paused=%t", len(f.connection.input), f.connection.paused)
	}
	for range whole - 1 {
		queued := <-f.transport.inbound
		queued.reservation.Release()
	}
	last := <-f.transport.inbound
	defer last.reservation.Release()
	got := bytes.Clone(last.body)
	for fragment := last.fragments; fragment != nil; fragment = fragment.next {
		got = append(got, fragment.payload...)
	}
	if !bytes.Equal(got, batch) {
		t.Fatalf("fragmented message changed across the retry: %d bytes, want %d", len(got), len(batch))
	}
}

// TestHTTPServerWebSocketSessionCloseWhileReadPaused checks that a WebSocket
// whose socket reads are paused still closes when its session closes.
func TestHTTPServerWebSocketSessionCloseWhileReadPaused(t *testing.T) {
	app := newHTTPTestApplicationWithConfig(t, time.Second, func(config *ManagerConfig) {
		config.Carrier = CarrierWebSocket
	}, nil)
	created := createTestSession(t, app.manager, app.profiles[0])
	created.Session.mu.Lock()
	created.Session.carrierLanes[0].upActive = true
	created.Session.mu.Unlock()
	client, response := dialWebSocketTest(t, app.address, webSocketProtocolPrefix+created.Token, "", nil)
	if response.StatusCode != 101 {
		t.Fatalf("upgrade = %d", response.StatusCode)
	}
	defer client.close()

	var frames []Frame
	for stream := uint32(1); stream <= 4; stream++ {
		frames = append(frames, Frame{Type: FrameData, StreamID: stream, Payload: make([]byte, 32*1024)})
	}
	frame := ws.MaskFrame(ws.NewFrame(ws.OpBinary, true, testFrameBatch(t, frames...)))
	written := make(chan struct{})
	go func() {
		defer close(written)
		// 64 messages of 128 KiB exceed the input budget of the held uplink.
		for range 64 {
			if client.writeFrame(frame) != nil {
				return
			}
		}
	}()
	time.Sleep(300 * time.Millisecond)
	created.Session.Close()
	expectWebSocketClosed(t, client, 2*time.Second)
	client.close()
	<-written
}

// TestWebSocketHeldFrameAdmittedBeforeUplinkResultKeepsDecoding checks that a
// held frame that fits after another owner released budget, before an uplink
// result cleared the pause flag, still wakes the owner for the rest of the
// input.
func TestWebSocketHeldFrameAdmittedBeforeUplinkResultKeepsDecoding(t *testing.T) {
	f := newReadPauseFixture(t)
	message := readPauseTestMessage(t)
	for range 64 {
		f.connection.input = append(f.connection.input, message...)
	}
	f.trafficUntil(t, func() bool { return f.connection.paused })
	released := <-f.transport.inbound
	released.reservation.Release()
	held, wakes := len(f.connection.input), f.connection.wakes.Load()
	f.traffic(t)
	if len(f.connection.input) >= held {
		t.Fatal("released budget did not admit the held frame")
	}
	if f.connection.wakes.Load() == wakes {
		t.Fatal("progress behind a set pause flag did not wake the owner")
	}
}

// TestWebSocketFrameLimitDrainsRetainedInput checks that more than one input
// quantum behind 16 small fragments stops socket reads until the owner
// decodes it, instead of closing the WebSocket.
func TestWebSocketFrameLimitDrainsRetainedInput(t *testing.T) {
	decoder := testWebSocketDecoder(t, maxWebSocketMessageBytes)
	start := maskedClientFrame(t, ws.OpBinary, false, []byte("start"))
	if _, _, emitted, err := decoder.Decode(start); err != nil || emitted {
		t.Fatalf("fragment start: emitted=%t err=%v", emitted, err)
	}
	transport := &webSocketConnection{decoder: decoder}
	connection := &readPauseWebSocketConn{input: make([]byte, maxWebSocketControlInputBytes+1)}
	overflow, err := transport.boundUnreadInput(connection,
		webSocketDecodeWork{limit: webSocketDecodeFrameLimit}, webSocketMessage{}, false, false, false)
	if err != nil || overflow || len(connection.input) != maxWebSocketControlInputBytes+1 {
		t.Fatalf("frame limit: overflow=%t bytes=%d err=%v", overflow, len(connection.input), err)
	}
	if connection.pauses != 1 || connection.resumes != 1 {
		t.Fatalf("frame limit: pauses=%d resumes=%d, want a drain before reads", connection.pauses, connection.resumes)
	}
}

// TestWebSocketFrameOverOwnedLimitClosesAtOnce checks that a frame that no
// released budget can admit closes the WebSocket with 1011 instead of waiting.
func TestWebSocketFrameOverOwnedLimitClosesAtOnce(t *testing.T) {
	f := newReadPauseFixture(t)
	f.transport.decoderOwnedLimit = 1024
	f.connection.input = readPauseTestMessage(t)
	if action := f.handler.onWebSocketTraffic(f.connection, f.state, f.transport); action != gnet.None {
		t.Fatalf("traffic action = %v", action)
	}
	if f.connection.pauses != 0 || f.transport.phase != webSocketClosing {
		t.Fatalf("over-limit frame: pauses=%d phase=%v", f.connection.pauses, f.transport.phase)
	}
	if len(f.connection.writes) != 1 || !bytes.Equal(f.connection.writes[0], []byte{0x88, 0x02, 0x03, 0xf3}) {
		t.Fatalf("close frame = %x, want 1011", f.connection.writes)
	}
}
