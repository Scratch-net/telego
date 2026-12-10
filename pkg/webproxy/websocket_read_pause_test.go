package webproxy

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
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

	// A finished uplink releases its input and admits one more message before
	// the budget is full again. Retained input remains, so socket reads stay
	// paused throughout.
	f.finishUplink()
	pauses := f.connection.pauses
	f.trafficUntil(t, func() bool { return f.connection.pauses > pauses })
	if f.connection.resumes != 0 || !f.connection.paused {
		t.Fatalf("socket reads resumed with retained input: resumes=%d", f.connection.resumes)
	}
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

	// The uplink result lets the pong decode. More than one quantum is
	// retained behind it, so socket reads stay paused while the message
	// behind it decodes, and resume once the input is consumed.
	f.finishUplink()
	f.traffic(t)
	if f.connection.resumes != 0 || f.connection.pauses != 2 || !f.connection.paused {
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
	if f.connection.resumes != 1 || f.connection.paused {
		t.Fatalf("consumed input: resumes=%d paused=%t", f.connection.resumes, f.connection.paused)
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
// whose socket reads are paused with held input closes with 1000 when its
// session closes.
func TestHTTPServerWebSocketSessionCloseWhileReadPaused(t *testing.T) {
	app := newHTTPTestApplicationWithConfig(t, time.Second, func(config *ManagerConfig) {
		config.Carrier = CarrierWebSocket
	}, nil)
	created := createTestSession(t, app.manager, app.profiles[0])
	session := created.Session
	session.mu.Lock()
	session.carrierLanes[0].upActive = true
	session.mu.Unlock()
	client, response := dialWebSocketTest(t, app.address, webSocketProtocolPrefix+created.Token, "", nil)
	if response.StatusCode != 101 {
		t.Fatalf("upgrade = %d", response.StatusCode)
	}
	defer client.close()

	const streams = 4
	var frames []Frame
	for stream := uint32(1); stream <= streams; stream++ {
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
	// The input budget holds 46 messages; each owns one item per DATA frame
	// plus one.
	const wantItems = 46 * (1 + streams)
	ownedItems := func() (int, bool) {
		session.mu.Lock()
		defer session.mu.Unlock()
		return session.carrierOwnedItems, session.closed
	}
	eventually(t, 5*time.Second, func() bool {
		items, closed := ownedItems()
		return items == wantItems || closed
	})
	if items, closed := ownedItems(); items != wantItems || closed {
		t.Fatalf("before session close: %d owned items, closed=%t", items, closed)
	}
	session.Close()
	// The client still writes, so the server can close with unread input and
	// a TCP reset can hide the close frame. A close frame must carry 1000.
	if err := client.connection.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	for {
		header, err := ws.ReadHeader(client.reader)
		if err != nil {
			if connectionErr, ok := errors.AsType[net.Error](err); ok && connectionErr.Timeout() {
				t.Fatal("WebSocket stayed open after the session closed")
			}
			break
		}
		body := make([]byte, header.Length)
		if _, err := io.ReadFull(client.reader, body); err != nil {
			break
		}
		if header.OpCode == ws.OpClose {
			ws.Cipher(body, header.Mask, 0)
			if len(body) < 2 || ws.StatusCode(binary.BigEndian.Uint16(body)) != ws.StatusNormalClosure {
				t.Fatalf("session close sent close frame %x, want 1000", body)
			}
			break
		}
	}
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
	if connection.pauses != 1 || connection.resumes != 0 || !transport.readPaused {
		t.Fatalf("frame limit: pauses=%d resumes=%d, want paused reads", connection.pauses, connection.resumes)
	}
}

// TestWebSocketFrameOverOwnedLimitClosesAtOnce checks that a frame that no
// released budget can admit closes the WebSocket with 1009 instead of waiting.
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
	if len(f.connection.writes) != 1 || !bytes.Equal(f.connection.writes[0], []byte{0x88, 0x02, 0x03, 0xf1}) {
		t.Fatalf("close frame = %x, want 1009", f.connection.writes)
	}
}

// fillUplinkBudget reserves all but queueItemCost of the carrier input room
// of session, as other lanes or the session's queues can, and returns the
// release. It reads the room and reserves under one lock.
func fillUplinkBudget(t *testing.T, session *Session) func() {
	t.Helper()
	session.mu.Lock()
	room, _ := session.pendingRoomLocked(pendingUplink)
	fill := room - queueItemCost
	reserved := fill > 0 && session.reservePendingLocked(fill, 0, pendingUplink)
	session.mu.Unlock()
	if !reserved {
		t.Fatal("failed to exhaust session uplink budget")
	}
	return func() {
		session.mu.Lock()
		defer session.mu.Unlock()
		if !session.closed {
			session.releasePendingLocked(pendingUplink, fill, 0)
		}
	}
}

// fillGlobalUplinkBudget reserves all carrier input room of the manager, as
// other sessions can, until the test ends.
func fillGlobalUplinkBudget(t *testing.T, manager *Manager) {
	t.Helper()
	manager.mu.Lock()
	bytes, items := manager.pendingRoomLocked(pendingUplink)
	ok := bytes >= 0 && items >= 0 &&
		manager.changePendingBudgetLocked(pendingCharge{class: pendingUplink, cost: int(bytes), items: int(items)})
	manager.mu.Unlock()
	if !ok {
		t.Fatalf("cannot fill global uplink room: bytes=%d items=%d", bytes, items)
	}
	t.Cleanup(func() {
		manager.changePendingBudget(pendingCharge{class: pendingUplink, cost: -int(bytes), items: -int(items)})
	})
}

// TestWebSocketBudgetWaitResumesReadsAfterAnyAdmission checks that a held
// frame admitted by any owner callback, not only the retry timer, lets socket
// reads continue once the decoder needs more input.
func TestWebSocketBudgetWaitResumesReadsAfterAnyAdmission(t *testing.T) {
	for _, test := range []struct {
		name  string
		input func(t *testing.T) []byte
	}{
		{name: "partial frame", input: func(t *testing.T) []byte {
			payload := testFrameBatch(t, Frame{Type: FrameData, StreamID: 1, Payload: make([]byte, 100*1024)})
			// gnet has read only the first 16 KiB of the frame.
			return maskedClientFrame(t, ws.OpBinary, true, payload)[:16*1024]
		}},
		{name: "fragment", input: func(t *testing.T) []byte {
			return maskedClientFrame(t, ws.OpBinary, false, make([]byte, 1024))
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newReadPauseFixture(t)
			f.transport.backpressureRetry = time.Hour
			release := fillUplinkBudget(t, f.transport.session)
			f.connection.input = test.input(t)
			f.traffic(t)
			if !f.connection.paused || f.transport.budgetWaitSince.IsZero() {
				t.Fatalf("no budget wait: paused=%t", f.connection.paused)
			}
			release()
			// A downlink, heartbeat, or write-completion wake.
			f.traffic(t)
			if len(f.connection.input) != 0 || f.connection.paused || !f.transport.budgetWaitSince.IsZero() {
				t.Fatalf("after admission: %d input bytes, paused=%t, waiting=%t",
					len(f.connection.input), f.connection.paused, !f.transport.budgetWaitSince.IsZero())
			}
		})
	}
}

// TestWebSocketFragmentedMessagePrepaysWorstCase checks that the first frame
// of a fragmented message reserves its worst case, so that its later
// fragments decode after other holders take all remaining budget, and that
// completion returns the unused prepay.
func TestWebSocketFragmentedMessagePrepaysWorstCase(t *testing.T) {
	f := newReadPauseFixture(t)
	f.transport.backpressureRetry = time.Hour
	session := f.transport.session
	release := fillUplinkBudget(t, session)
	batch := testFrameBatch(t, Frame{Type: FrameData, StreamID: 1, Payload: make([]byte, 60*512)})
	var rest []byte
	for offset := 512; offset < len(batch); offset += 512 {
		end := min(offset+512, len(batch))
		rest = append(rest, maskedClientFrame(t, ws.OpContinuation, end == len(batch), batch[offset:end])...)
	}
	// Only the first fragment has arrived.
	f.connection.input = maskedClientFrame(t, ws.OpBinary, false, batch[:512])
	f.traffic(t)
	if !f.connection.paused || f.transport.fragmentReservation != nil {
		t.Fatal("first fragment admitted without its worst-case prepay")
	}
	release()
	f.traffic(t)
	if f.transport.fragmentReservation == nil {
		t.Fatal("first fragment not admitted after the release")
	}
	worstCost, _, _, _ := session.webSocketInputCharges(f.transport.decoderOwnedLimit)
	session.mu.Lock()
	upCost := session.usage.cost[pendingUplink]
	session.mu.Unlock()
	if upCost < worstCost {
		t.Fatalf("first fragment prepaid %d, want at least %d", upCost, worstCost)
	}
	// Other holders now take all remaining room, and the rest arrives.
	fillUplinkBudget(t, session)
	f.connection.input = rest
	f.trafficUntil(t, func() bool { return len(f.transport.inbound) == 1 })
	if len(f.connection.input) != 0 {
		t.Fatalf("%d input bytes left", len(f.connection.input))
	}
	queued := <-f.transport.inbound
	defer queued.reservation.Release()
	if queued.payloadBytes != len(batch) {
		t.Fatalf("message has %d bytes, want %d", queued.payloadBytes, len(batch))
	}
	queued.reservation.session.session.mu.Lock()
	held := queued.reservation.session.cost
	queued.reservation.session.session.mu.Unlock()
	if held >= worstCost {
		t.Fatalf("completed message still holds %d of its %d worst-case prepay", held, worstCost)
	}
}

// TestHTTPServerWebSocketHeartbeatAdmitsHeldFrame holds a 128 KiB message for
// budget through real gnet. The first owner callback after the release is the
// heartbeat, not the retry timer, and the message must still be echoed.
func TestHTTPServerWebSocketHeartbeatAdmitsHeldFrame(t *testing.T) {
	const streams, chunk = 4, 32 * 1024
	app := newHTTPTestApplicationWithConfig(t, 300*time.Millisecond, func(config *ManagerConfig) {
		config.Carrier = CarrierWebSocket
	}, func(config *HTTPServerConfig) {
		config.webSocketBackpressureTimeout = 20 * time.Second
		config.webSocketBackpressureRetry = 5 * time.Second
	})
	created := createTestSession(t, app.manager, app.profiles[0])
	client, response := dialWebSocketTest(t, app.address, webSocketProtocolPrefix+created.Token, "", nil)
	if response.StatusCode != 101 {
		t.Fatalf("upgrade = %d", response.StatusCode)
	}
	defer client.close()
	var opens, data []Frame
	for stream := uint32(1); stream <= streams; stream++ {
		opens = append(opens, Frame{Type: FrameOpen, StreamID: stream})
		data = append(data, Frame{Type: FrameData, StreamID: stream, Payload: make([]byte, chunk)})
	}
	client.write(t, ws.OpBinary, true, testFrameBatch(t, opens...))
	eventually(t, time.Second, func() bool {
		created.Session.mu.Lock()
		defer created.Session.mu.Unlock()
		return len(created.Session.streams) == streams
	})
	release := fillUplinkBudget(t, created.Session)
	written := make(chan error, 1)
	go func() {
		written <- client.writeFrame(ws.MaskFrame(ws.NewFrame(ws.OpBinary, true, testFrameBatch(t, data...))))
	}()
	time.Sleep(50 * time.Millisecond)
	release()
	for received := 0; received < streams*chunk; {
		frames, err := readWebSocketBatchResult(t, client, 3*time.Second)
		if err != nil {
			t.Fatalf("echo stalled after %d of %d bytes: %v", received, streams*chunk, err)
		}
		for _, frame := range frames {
			if frame.Type == FrameData {
				received += len(frame.Payload)
			}
		}
	}
	if err := <-written; err != nil {
		t.Fatal(err)
	}
}

// TestHTTPServerWebSocketBudgetWaitDefersLiveness checks that a client whose
// pongs wait behind a held frame is not closed by liveness. The wait ends
// with a 1011 close frame after the backpressure timeout.
func TestHTTPServerWebSocketBudgetWaitDefersLiveness(t *testing.T) {
	const timeout = time.Second
	app := newHTTPTestApplicationWithConfig(t, 100*time.Millisecond, func(config *ManagerConfig) {
		config.Carrier = CarrierWebSocket
	}, func(config *HTTPServerConfig) {
		config.webSocketBackpressureTimeout = timeout
		config.webSocketBackpressureRetry = 10 * time.Millisecond
	})
	created := createTestSession(t, app.manager, app.profiles[0])
	client, response := dialWebSocketTest(t, app.address, webSocketProtocolPrefix+created.Token, "", nil)
	if response.StatusCode != 101 {
		t.Fatalf("upgrade = %d", response.StatusCode)
	}
	defer client.close()
	fillUplinkBudget(t, created.Session)
	client.writeRaw(t, maskedClientHeader(t, ws.OpBinary, true, 1))
	started := time.Now()
	for {
		opcode, payload, err := client.readResult(3 * timeout)
		if err != nil {
			t.Fatalf("after %v: no close frame: %v", time.Since(started).Round(time.Millisecond), err)
		}
		switch opcode {
		case ws.OpPing:
			// The server can close between its ping and this answer.
			_ = client.writeFrame(ws.MaskFrame(ws.NewFrame(ws.OpPong, true, payload)))
		case ws.OpClose:
			if elapsed := time.Since(started); len(payload) < 2 ||
				ws.StatusCode(binary.BigEndian.Uint16(payload)) != ws.StatusInternalServerError || elapsed < timeout {
				t.Fatalf("close %x after %v, want 1011 after %v", payload, elapsed.Round(time.Millisecond), timeout)
			}
			return
		}
	}
}

// TestWebSocketDecoderChargesEmptyFragments checks that continuation frames
// without payload reach the decoder-owned limit.
func TestWebSocketDecoderChargesEmptyFragments(t *testing.T) {
	const limit = 1024
	decoder, err := newWebSocketDecoder(maxWebSocketMessageBytes, func(size int, _ bool) bool { return size <= limit })
	if err != nil {
		t.Fatal(err)
	}
	input := maskedClientFrame(t, ws.OpBinary, false, []byte("x"))
	empty := maskedClientFrame(t, ws.OpContinuation, false, nil)
	for range limit {
		input = append(input, empty...)
	}
	frames := 0
	for len(input) != 0 {
		consumed, _, _, emitted, decodeErr := decoder.DecodeBounded(input, maxWebSocketPayloadBytesPerTraffic)
		if errors.Is(decodeErr, errWebSocketResource) {
			if frames > limit/webSocketFragmentBytes {
				t.Fatalf("limit reached after %d empty fragments, want at most %d", frames, limit/webSocketFragmentBytes)
			}
			return
		}
		if decodeErr != nil || emitted || consumed == 0 {
			t.Fatalf("decode: consumed=%d emitted=%t err=%v", consumed, emitted, decodeErr)
		}
		frames += consumed / len(empty)
		input = input[consumed:]
	}
	t.Fatal("empty fragments never reached the decoder-owned limit")
}

// TestHTTPServerWebSocketEmptyFragmentFloodCloses1009 checks through real gnet
// that a flood of empty continuation frames ends with 1009 at the
// decoder-owned limit, even for a client that answers pings. A small message
// limit caps the fragment records below MaxBatchFrames.
func TestHTTPServerWebSocketEmptyFragmentFloodCloses1009(t *testing.T) {
	const messageLimit = 4 * 1024
	app := newHTTPTestApplicationWithConfig(t, 5*time.Second, func(config *ManagerConfig) {
		config.Carrier = CarrierWebSocket
		config.Limits.MaxBodyBytes = messageLimit
		config.Limits.CarrierBatchBytes = messageLimit
	}, nil)
	created := createTestSession(t, app.manager, app.profiles[0])
	client, response := dialWebSocketTest(t, app.address, webSocketProtocolPrefix+created.Token, "", nil)
	if response.StatusCode != 101 {
		t.Fatalf("upgrade = %d", response.StatusCode)
	}
	defer client.close()
	empty := maskedClientFrame(t, ws.OpContinuation, false, nil)
	wire := maskedClientFrame(t, ws.OpBinary, false, []byte("x"))
	// More empty frames than 2*messageLimit/webSocketFragmentBytes.
	for range 4 * messageLimit / webSocketFragmentBytes {
		wire = append(wire, empty...)
	}
	client.writeRaw(t, wire)
	expectWebSocketCloseCode(t, client, ws.StatusMessageTooBig, 5*time.Second)
}

// TestWebSocketControlFrameAfterFragmentWaitsForPendingUplink checks that a
// close frame after a fragment in the same window does not overtake a queued
// uplink message.
func TestWebSocketControlFrameAfterFragmentWaitsForPendingUplink(t *testing.T) {
	f := newReadPauseFixture(t)
	first := maskedClientFrame(t, ws.OpBinary, true, testFrameBatch(t, Frame{Type: FrameOpen, StreamID: 1}))
	fragment := maskedClientFrame(t, ws.OpBinary, false, []byte{1, 2, 3})
	closeFrame := maskedClientFrame(t, ws.OpClose, true, []byte{0x03, 0xe8})
	f.connection.input = append(append(append([]byte(nil), first...), fragment...), closeFrame...)
	f.trafficUntil(t, func() bool { return len(f.transport.inbound) == 1 })
	f.traffic(t)
	if len(f.connection.input) != len(closeFrame) || len(f.transport.inbound) != 1 {
		t.Fatalf("close frame overtook the queued uplink: %d input bytes, %d queued", len(f.connection.input), len(f.transport.inbound))
	}
	f.finishUplink()
	_ = f.handler.onWebSocketTraffic(f.connection, f.state, f.transport)
	if f.transport.phase != webSocketClosing {
		t.Fatal("close frame not decoded after the uplink result")
	}
}

// TestWebSocketUplinkAfterSessionCloseIsNormalClosure checks that an uplink
// message processed after its session closed reports a normal closure.
func TestWebSocketUplinkAfterSessionCloseIsNormalClosure(t *testing.T) {
	f := newReadPauseFixture(t)
	f.connection.input = maskedClientFrame(t, ws.OpBinary, true, testFrameBatch(t, Frame{Type: FrameOpen, StreamID: 1}))
	f.trafficUntil(t, func() bool { return len(f.transport.inbound) == 1 })
	input := <-f.transport.inbound
	f.transport.session.Close()
	if code := f.transport.processUplink(1, input); code != ws.StatusNormalClosure {
		t.Fatalf("code = %d, want %d", code, ws.StatusNormalClosure)
	}
}

// TestHTTPServerWebSocketLanesFragmentedMessagesDoNotDeadlock sends a 64 KiB
// message in 1 KiB fragments on each of six lanes, the first 30 KiB of each
// before the rest. Partial messages used to hold session budget that the
// others needed, and lanes closed with 1011. Every message must be echoed.
func TestHTTPServerWebSocketLanesFragmentedMessagesDoNotDeadlock(t *testing.T) {
	const lanes, fragment, payloadSize = 6, 1024, 64 * 1024
	app := newHTTPTestApplicationWithConfig(t, 5*time.Second, func(config *ManagerConfig) {
		config.Carrier = CarrierWebSocketLanes
	}, func(config *HTTPServerConfig) {
		config.webSocketBackpressureTimeout = 2 * time.Second
		config.webSocketBackpressureRetry = 10 * time.Millisecond
	})
	created := createTestSession(t, app.manager, app.profiles[0])
	clients := make([]*webSocketTestClient, lanes+1)
	wires := make([][]byte, lanes+1)
	for lane := 1; lane <= lanes; lane++ {
		client, response := dialWebSocketTest(t, app.address,
			webSocketLaneProtocolPrefix+created.Token+"."+strconv.Itoa(lane), "", nil)
		if response.StatusCode != 101 {
			t.Fatalf("lane %d upgrade = %d", lane, response.StatusCode)
		}
		defer client.close()
		clients[lane] = client
		client.write(t, ws.OpBinary, true, testFrameBatch(t, Frame{Type: FrameOpen, StreamID: uint32(lane)}))
		batch := testFrameBatch(t, Frame{Type: FrameData, StreamID: uint32(lane), Payload: make([]byte, payloadSize)})
		for offset := 0; offset < len(batch); offset += fragment {
			end := min(offset+fragment, len(batch))
			opcode := ws.OpContinuation
			if offset == 0 {
				opcode = ws.OpBinary
			}
			wires[lane] = append(wires[lane], maskedClientFrame(t, opcode, end == len(batch), batch[offset:end])...)
		}
	}
	eventually(t, 2*time.Second, func() bool {
		created.Session.mu.Lock()
		defer created.Session.mu.Unlock()
		return len(created.Session.streams) == lanes
	})
	split := 30 * 1024 / (fragment + 14) * (fragment + 14)
	for lane := 1; lane <= lanes; lane++ {
		clients[lane].writeRaw(t, wires[lane][:split])
	}
	results := make(chan error, lanes)
	for lane := 1; lane <= lanes; lane++ {
		go func() {
			if err := clients[lane].writeRawErr(wires[lane][split:]); err != nil {
				results <- fmt.Errorf("lane %d write: %w", lane, err)
				return
			}
			received := 0
			for received < payloadSize {
				frames, err := readWebSocketBatchResult(t, clients[lane], 10*time.Second)
				if err != nil {
					results <- fmt.Errorf("lane %d after %d bytes: %w", lane, received, err)
					return
				}
				for _, frame := range frames {
					if frame.Type == FrameData {
						received += len(frame.Payload)
					}
				}
			}
			results <- nil
		}()
	}
	for range lanes {
		if err := <-results; err != nil {
			t.Error(err)
		}
	}
}

// TestWebSocketFragmentedMessageStartsBesideFullDownlink checks that a full
// downlink leaves room for the worst-case prepay of a fragmented message.
func TestWebSocketFragmentedMessageStartsBesideFullDownlink(t *testing.T) {
	f := newReadPauseFixture(t)
	session := f.transport.session
	session.mu.Lock()
	cost, items := session.pendingRoomLocked(pendingDownlink)
	filled := session.reservePendingLocked(cost, items, pendingDownlink)
	session.mu.Unlock()
	if !filled {
		t.Fatal("cannot fill the downlink")
	}
	batch := testFrameBatch(t, Frame{Type: FrameData, StreamID: 1, Payload: make([]byte, 64*1024)})
	for offset := 0; offset < len(batch); offset += 1024 {
		end := min(offset+1024, len(batch))
		opcode := ws.OpContinuation
		if offset == 0 {
			opcode = ws.OpBinary
		}
		f.connection.input = append(f.connection.input, maskedClientFrame(t, opcode, end == len(batch), batch[offset:end])...)
	}
	f.trafficUntil(t, func() bool { return len(f.transport.inbound) == 1 || f.connection.pauses != 0 })
	if f.connection.pauses != 0 {
		t.Fatal("full downlink paused a fragmented message")
	}
	f.finishUplink()
	session.mu.Lock()
	session.releasePendingLocked(pendingDownlink, cost, items)
	session.mu.Unlock()
}

// TestWebSocketMessageCompletedAfterSessionCloseIsNormalClosure checks that a
// fragmented message completed after its session closed ends the WebSocket
// with a 1000 close frame.
func TestWebSocketMessageCompletedAfterSessionCloseIsNormalClosure(t *testing.T) {
	f := newReadPauseFixture(t)
	batch := testFrameBatch(t, Frame{Type: FrameOpen, StreamID: 1})
	f.connection.input = maskedClientFrame(t, ws.OpBinary, false, batch[:4])
	f.traffic(t)
	if f.transport.fragmentReservation == nil {
		t.Fatal("first fragment not reserved")
	}
	f.transport.session.Close()
	f.connection.input = maskedClientFrame(t, ws.OpContinuation, true, batch[4:])
	if action := f.handler.onWebSocketTraffic(f.connection, f.state, f.transport); action != gnet.None {
		t.Fatalf("traffic action = %v", action)
	}
	if f.transport.phase != webSocketClosing || len(f.connection.writes) != 1 ||
		!bytes.Equal(f.connection.writes[0], []byte{0x88, 0x02, 0x03, 0xe8}) {
		t.Fatalf("close frame = %x, want 1000", f.connection.writes)
	}
}

// TestWebSocketReleasedLaneDownlinkIsNormalClosure checks that the downlink of
// a lane released while its session stays open ends with 1000.
func TestWebSocketReleasedLaneDownlinkIsNormalClosure(t *testing.T) {
	profiles := testProfiles(t)
	manager := testManager(t, profiles, func(config *ManagerConfig) {
		config.Carrier = CarrierWebSocketLanes
		config.Timeouts.LongPoll = time.Hour
	}, nil)
	session := createTestSession(t, manager, profiles[0]).Session
	lease := session.AcquireWebSocketLane(7)
	if lease == nil {
		t.Fatal("lane not acquired")
	}
	transport, err := newWebSocketConnection(session, lease, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(transport.close)
	session.mu.Lock()
	session.releaseCarrierLaneLocked(7)
	session.mu.Unlock()
	transport.downlinkLoop(&readPauseWebSocketConn{owner: &budgetTestOwner{queue: make(chan gnet.Runnable, 8)}})
	select {
	case failure := <-transport.failures:
		if failure.code != ws.StatusNormalClosure || failure.reason != "lane_closed" {
			t.Fatalf("close = %d (%s), want %d (lane_closed)", failure.code, failure.reason, ws.StatusNormalClosure)
		}
	default:
		t.Fatal("released lane did not end the downlink")
	}
}
