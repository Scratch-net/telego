package webproxy

import (
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/panjf2000/gnet/v2"
	"github.com/panjf2000/gnet/v2/pkg/buffer/elastic"
)

type capacityRingConn struct {
	gnet.Conn
	input  elastic.RingBuffer
	output elastic.Buffer
}

func (c *capacityRingConn) InboundBuffered() int       { return c.input.Buffered() }
func (c *capacityRingConn) OutboundBuffered() int      { return c.output.Buffered() }
func (c *capacityRingConn) Read(p []byte) (int, error) { return c.input.Read(p) }
func (c *capacityRingConn) WriteOwned(p []byte, release func(error)) (int, error) {
	c.output.AppendOwned(p, release)
	return len(p), nil
}

func TestSocketBackendPartialReadRetainsCapacityCharge(t *testing.T) {
	conn := &capacityRingConn{}
	t.Cleanup(conn.input.Done)
	_, _ = conn.input.Write(make([]byte, RelayDataChunk))
	charged := 0
	backend := &socketBackend{conn: conn, options: BackendOpenOptions{
		MaxOutputBytes: 2 * RelayDataChunk, MaxOutputItems: 2,
		OutputBudget: BackendBudget{
			Reserve: func(n, _ int) bool { charged += n; return true },
			Release: func(n, _ int) { charged -= n },
		},
	}}
	if backend.onTraffic(conn) != gnet.None {
		t.Fatal("initial traffic rejected")
	}
	if conn.input.Cap() != 0 {
		t.Fatal("OnTraffic retained gnet input ring")
	}
	if n, err := backend.TryRead(make([]byte, RelayDataChunk-1)); n != RelayDataChunk-1 || err != nil {
		t.Fatalf("partial read = %d, %v", n, err)
	}
	if charged < RelayDataChunk {
		t.Fatalf("one unread byte retains the original allocation: charged=%d, original=%d", charged, RelayDataChunk)
	}
	if n, err := backend.TryRead(make([]byte, 1)); n != 1 || err != nil {
		t.Fatalf("final read = %d, %v", n, err)
	}
	if charged != 0 {
		t.Fatalf("completed allocation still charged: %d", charged)
	}
}

func TestSocketBackendInputChargeSurvivesPartialWriteAndClose(t *testing.T) {
	conn := &capacityRingConn{}
	charged, items, closed := 0, 0, 0
	backend := &socketBackend{conn: conn, setupComplete: true, options: BackendOpenOptions{
		MaxInputBytes: 33, MaxInputItems: 1,
		InputBudget: BackendBudget{
			Reserve: func(n, count int) bool { charged += n; items += count; return true },
			Release: func(n, count int) { charged -= n; items -= count },
		},
		OnClosed: func(error) {
			closed++
			if charged != 0 || items != 0 {
				t.Error("OnClosed preceded disposal")
			}
		},
	}}
	if n, err := backend.TryWrite(make([]byte, 33)); n != 33 || err != nil {
		t.Fatalf("write=%d,%v", n, err)
	}
	_, _ = conn.output.Discard(32)
	if charged != 33 || items != 1 || backend.inputBytes != 33 {
		t.Fatal("partial socket write released whole allocation")
	}
	if n, err := backend.TryWrite([]byte{1}); n != 0 || err != nil {
		t.Fatal("partial drain granted extra retained capacity")
	}
	backend.closed = true // gnet OnClose precedes outbound Release.
	if charged != 33 {
		t.Fatal("OnClose released borrowed bytes too early")
	}
	conn.output.Release()
	backend.requestDisposal(io.EOF) // The following owner task is the disposal barrier.
	backend.OwnerStopped()
	if charged != 0 || items != 0 || closed != 1 || backend.inputBytes != 0 {
		t.Fatal("close did not dispose exactly once")
	}
}

func TestSocketBackendOutputChunksKeepExactCapacityAcrossGrowth(t *testing.T) {
	conn := &capacityRingConn{}
	t.Cleanup(conn.input.Done)
	charged, items := 0, 0
	backend := &socketBackend{conn: conn, setupComplete: true, options: BackendOpenOptions{
		MaxOutputBytes: 100, MaxOutputItems: 3,
		OutputBudget: BackendBudget{
			Reserve: func(n, count int) bool { charged += n; items += count; return true },
			Release: func(n, count int) { charged -= n; items -= count },
		},
	}}
	for _, size := range []int{17, 33, 49} {
		_, _ = conn.input.Write(make([]byte, size))
		if backend.onTraffic(conn) != gnet.None {
			t.Fatal("bounded chunk rejected")
		}
		if cap(backend.outputTail.data) != size || conn.input.Cap() != 0 {
			t.Fatal("rounded or external retained allocation")
		}
	}
	if charged != 99 || items != 3 {
		t.Fatal("growth accounting mismatch")
	}
	if n, err := backend.TryRead(make([]byte, 49)); n != 49 || err != nil {
		t.Fatalf("read=%d,%v", n, err)
	}
	if charged != 82 || items != 2 || backend.outputBytes != 50 {
		t.Fatal("partial second chunk released its prefix")
	}
	backend.OwnerStopped()
	if charged != 0 || items != 0 || backend.outputHead != nil || backend.outputTail != nil {
		t.Fatal("retirement retained output chunks")
	}
}

func TestSocketBackendReservesBeforeRetainingInput(t *testing.T) {
	conn := &capacityRingConn{}
	t.Cleanup(conn.input.Done)
	backend := &socketBackend{conn: conn, options: BackendOpenOptions{
		MaxInputBytes: 100, MaxOutputBytes: 100,
		InputBudget:  BackendBudget{Reserve: func(int, int) bool { return false }},
		OutputBudget: BackendBudget{Reserve: func(int, int) bool { return false }},
	}}
	if n, err := backend.TryWrite(make([]byte, 17)); n != 0 || err != nil {
		t.Fatal("rejected input budget was ignored")
	}
	if conn.output.Buffered() != 0 || backend.inputBytes != 0 {
		t.Fatal("rejected write retained output")
	}
	_, _ = conn.input.Write(make([]byte, 33))
	if backend.onTraffic(conn) != gnet.Close {
		t.Fatal("rejected output budget did not close")
	}
	if backend.outputHead != nil || backend.outputCost != 0 {
		t.Fatal("rejected input copied into retained queue")
	}
}

type pausingCapacityConn struct {
	capacityRingConn
	pauses, resumes int
}

func (c *pausingCapacityConn) PauseRead() error  { c.pauses++; return nil }
func (c *pausingCapacityConn) ResumeRead() error { c.resumes++; return nil }

// TestSocketBackendPausesForOutputCapacity checks that a backend read waits
// in gnet's input buffer while output budget or local capacity is missing,
// instead of closing the stream.
func TestSocketBackendPausesForOutputCapacity(t *testing.T) {
	conn := &pausingCapacityConn{}
	t.Cleanup(conn.input.Done)
	allow, charged := false, 0
	backend := &socketBackend{conn: conn, options: BackendOpenOptions{
		MaxOutputBytes: 100, MaxOutputItems: 2,
		OutputBudget: BackendBudget{
			Reserve: func(n, _ int) bool {
				if allow {
					charged += n
				}
				return allow
			},
			Release: func(n, _ int) { charged -= n },
		},
	}}
	_, _ = conn.input.Write(make([]byte, 33))
	if backend.onTraffic(conn) != gnet.None || conn.pauses != 1 || conn.input.Buffered() != 33 {
		t.Fatal("missing output budget did not pause the retained read")
	}
	// A pump without capacity resumes; gnet retries the read, which pauses again.
	backend.retryOutput()
	if conn.resumes != 1 || backend.onTraffic(conn) != gnet.None || conn.pauses != 2 {
		t.Fatal("retry without capacity did not pause again")
	}
	allow = true
	backend.retryOutput()
	if backend.onTraffic(conn) != gnet.None || backend.outputBytes != 33 || charged != 33 || conn.input.Buffered() != 0 {
		t.Fatalf("released budget: output=%d charged=%d retained=%d", backend.outputBytes, charged, conn.input.Buffered())
	}
	// Missing local capacity pauses until TryRead frees it.
	_, _ = conn.input.Write(make([]byte, 80))
	if backend.onTraffic(conn) != gnet.None || conn.pauses != 3 || conn.input.Buffered() != 80 {
		t.Fatal("missing local capacity did not pause the retained read")
	}
	if n, err := backend.TryRead(make([]byte, 33)); n != 33 || err != nil {
		t.Fatalf("read = %d, %v", n, err)
	}
	backend.retryOutput()
	if backend.onTraffic(conn) != gnet.None || backend.outputBytes != 80 {
		t.Fatalf("freed local capacity: output=%d", backend.outputBytes)
	}
	if n, err := backend.TryRead(make([]byte, 80)); n != 80 || err != nil {
		t.Fatalf("read = %d, %v", n, err)
	}
	// A read larger than all output capacity is taken in parts.
	_, _ = conn.input.Write(make([]byte, 101))
	if backend.onTraffic(conn) != gnet.None || backend.outputBytes != 100 || conn.input.Buffered() != 1 || conn.pauses != 4 {
		t.Fatalf("oversized read: output=%d retained=%d pauses=%d", backend.outputBytes, conn.input.Buffered(), conn.pauses)
	}
	if n, err := backend.TryRead(make([]byte, 100)); n != 100 || err != nil {
		t.Fatalf("read = %d, %v", n, err)
	}
	backend.retryOutput()
	if backend.onTraffic(conn) != gnet.None || backend.outputBytes != 1 || conn.input.Buffered() != 0 {
		t.Fatalf("rest of the oversized read: output=%d retained=%d", backend.outputBytes, conn.input.Buffered())
	}
}

// TestGnetBackendPausesForSlowClient streams 12 MiB from a real backend socket
// through a small session budget to a client that polls slowly. The backend
// read pauses while the downlink is full, and the stream stays open.
func TestGnetBackendPausesForSlowClient(t *testing.T) {
	const total = 12 * 1024 * 1024
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	served := make(chan struct{})
	defer func() { <-served }()
	go func() {
		defer close(served)
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		chunk := make([]byte, 64*1024)
		for sent := 0; sent < total; sent += len(chunk) {
			if _, err := conn.Write(chunk); err != nil {
				return
			}
		}
		// Keep the stream open until the session closes it.
		_, _ = io.Copy(io.Discard, conn)
	}()
	app := newHTTPTestApplicationWithConfig(t, 200*time.Millisecond, func(config *ManagerConfig) {
		config.Backend = listener.Addr().String()
		config.BackendFactory = GnetBackendFactory(nil)
		config.Limits.MaxBodyBytes = 256 * 1024
		config.Limits.CarrierBatchBytes = 256 * 1024
		config.Limits.MaxPendingPerSession = 6 * 1024 * 1024
	}, nil)
	_, session, _ := createOwnerTestSession(t, app)
	defer session.Close()
	sequence := uint64(1)
	if _, err := session.ProcessUp(sequence, testFrameBatch(t, Frame{Type: FrameOpen, StreamID: 1})); err != nil {
		t.Fatal(err)
	}
	cursor, received := uint64(0), 0
	deadline := time.Now().Add(20 * time.Second)
	for received < total && time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		body, next, err := session.Poll(ctx, cursor)
		cancel()
		if err != nil && ctx.Err() == nil {
			t.Fatalf("poll: %v", err)
		}
		cursor = next
		frames, err := ParseBatch(body)
		if err != nil {
			t.Fatal(err)
		}
		got := 0
		for _, frame := range frames {
			switch frame.Type {
			case FrameData:
				got += len(frame.Payload)
			case FrameClose:
				t.Fatalf("stream closed after %d bytes", received)
			}
		}
		received += got
		if got != 0 {
			window, _ := WindowPayload(uint32(got))
			sequence++
			if _, err := session.ProcessUp(sequence, testFrameBatch(t, Frame{Type: FrameWindow, StreamID: 1, Payload: window})); err != nil {
				t.Fatalf("window: %v", err)
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	if received != total {
		t.Fatalf("received %d of %d", received, total)
	}
}

// gnetBackendServer accepts backend streams for a test. Every stream counts
// what it receives. Once start closes, each stream except the gated one
// sends 2.7 MB and then stays open until the test ends.
type gnetBackendServer struct {
	listener           net.Listener
	accepted, received atomic.Int64
	gatedReceived      atomic.Int64
	start, done        chan struct{}
	served             sync.WaitGroup
}

func newGnetBackendServer(t *testing.T, gatedIndex int64) *gnetBackendServer {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &gnetBackendServer{listener: listener, start: make(chan struct{}), done: make(chan struct{})}
	t.Cleanup(func() {
		close(server.done)
		_ = listener.Close()
		server.served.Wait()
	})
	server.served.Go(func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			index := server.accepted.Add(1)
			server.served.Go(func() {
				buffer := make([]byte, 64*1024)
				for {
					n, err := conn.Read(buffer)
					server.received.Add(int64(n))
					if index == gatedIndex {
						server.gatedReceived.Add(int64(n))
					}
					if err != nil {
						return
					}
				}
			})
			server.served.Go(func() {
				defer conn.Close()
				select {
				case <-server.start:
				case <-server.done:
					return
				}
				if index != gatedIndex {
					chunk := make([]byte, 900_000)
					for range 3 {
						if _, err := conn.Write(chunk); err != nil {
							return
						}
					}
				}
				<-server.done
			})
		}
	})
	return server
}

// waitDownlinkFilled waits until backend output fills the downlink of
// session, then grants credit to every stream and waits until the pump
// cannot move more: the handoff room is below one frame, or no stream has
// both credit and unread output. Output admission is first come, so some
// backends may have no output; the client reads nothing in these tests.
func waitDownlinkFilled(t *testing.T, session *Session, streams []uint32, credit uint32) {
	t.Helper()
	oneRead := RelayDataChunk + queueItemCost
	eventually(t, 10*time.Second, func() bool {
		session.mu.Lock()
		defer session.mu.Unlock()
		room, _ := session.pendingRoomLocked(pendingDownlink)
		return room < oneRead
	})
	var frames []Frame
	for _, id := range streams {
		window, err := WindowPayload(credit)
		if err != nil {
			t.Fatal(err)
		}
		frames = append(frames, Frame{Type: FrameWindow, StreamID: id, Payload: window})
	}
	session.mu.Lock()
	sequence := session.carrierLanes[0].lastUpSequence + 1
	session.mu.Unlock()
	if _, err := session.ProcessUp(sequence, testFrameBatch(t, frames...)); err != nil {
		t.Fatal(err)
	}
	eventually(t, 10*time.Second, func() bool {
		session.mu.Lock()
		defer session.mu.Unlock()
		room, _ := session.pendingRoomLocked(pendingHandoff)
		if room < FrameHeaderSize+queueItemCost+1 {
			return true
		}
		for _, id := range streams {
			if state := session.streams[id]; state != nil && state.sendCredit != 0 && state.backend.outputCost != 0 {
				return false
			}
		}
		return true
	})
}

// TestGnetAppliedUplinkReachesBackendBesideFullDownlink lets backend output
// and partly moved output chunks of many streams fill the downlink, then
// holds the carrier input room, as the prepay of a fragmented WebSocket
// message does. Uplink data that the session already applied must still
// reach the backend within the backend input minimum.
func TestGnetAppliedUplinkReachesBackendBesideFullDownlink(t *testing.T) {
	const streams = 24
	server := newGnetBackendServer(t, 0)
	app := newHTTPTestApplicationWithConfig(t, 200*time.Millisecond, func(config *ManagerConfig) {
		config.Backend = server.listener.Addr().String()
		config.BackendFactory = GnetBackendFactory(nil)
		config.Carrier = CarrierWebSocket
	}, nil)
	_, session, _ := createOwnerTestSession(t, app)
	defer session.Close()
	var ids []uint32
	var frames []Frame
	for id := uint32(1); id <= streams; id++ {
		ids = append(ids, id)
		frames = append(frames, Frame{Type: FrameOpen, StreamID: id})
	}
	if _, err := session.ProcessUp(1, testFrameBatch(t, frames...)); err != nil {
		t.Fatal(err)
	}
	eventually(t, 3*time.Second, func() bool { return server.accepted.Load() == streams })
	session.mu.Lock()
	for _, state := range session.streams {
		state.sendCredit = 0
	}
	session.mu.Unlock()
	close(server.start)
	waitDownlinkFilled(t, session, ids, 60_000)
	session.mu.Lock()
	room, roomItems := session.pendingRoomLocked(pendingUplink)
	// Leave room for the small charges of the next uplink batch.
	holdCost, holdItems := room-64*1024, roomItems-16
	held := holdCost > 0 && holdItems > 0 && session.reservePendingLocked(holdCost, holdItems, pendingUplink)
	session.mu.Unlock()
	if !held {
		t.Fatalf("cannot hold carrier input room %d/%d", room, roomItems)
	}
	defer func() {
		session.mu.Lock()
		session.releasePendingLocked(pendingUplink, holdCost, holdItems)
		session.mu.Unlock()
	}()
	before := server.received.Load()
	if _, err := session.ProcessUp(3, testFrameBatch(t, Frame{Type: FrameData, StreamID: 1, Payload: make([]byte, 1000)})); err != nil {
		t.Fatal(err)
	}
	eventually(t, 2*time.Second, func() bool { return server.received.Load()-before >= 1000 })
}

// TestGnetAppliedUplinkReachesLateBackendBesideUnreadHandoff holds carrier
// input, lets backend output fill the rest of the base and handoff frames
// that the client does not read take their room, all while the downlink is
// under its limit. A stream whose backend opens late must still get its
// applied uplink data: handoff cannot take the backend input minimum.
func TestGnetAppliedUplinkReachesLateBackendBesideUnreadHandoff(t *testing.T) {
	const streams = 40
	server := newGnetBackendServer(t, streams)
	gate := make(chan struct{})
	var gateOnce sync.Once
	t.Cleanup(func() { gateOnce.Do(func() { close(gate) }) })
	dialer := &net.Dialer{}
	normal := GnetBackendFactory(nil)
	gated := GnetBackendFactory(func(ctx context.Context, network, address, _ string) (net.Conn, error) {
		select {
		case <-gate:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		return dialer.DialContext(ctx, network, address)
	})
	var opened atomic.Int64
	app := newHTTPTestApplicationWithConfig(t, 200*time.Millisecond, func(config *ManagerConfig) {
		config.Backend = server.listener.Addr().String()
		config.Timeouts.BackendDial = time.Minute
		config.BackendFactory = func(options BackendOpenOptions) (Backend, error) {
			if opened.Add(1) == streams {
				return gated(options)
			}
			return normal(options)
		}
	}, nil)
	_, session, _ := createOwnerTestSession(t, app)
	defer session.Close()
	var ids []uint32
	var frames []Frame
	for id := uint32(1); id <= streams; id++ {
		frames = append(frames, Frame{Type: FrameOpen, StreamID: id})
		if id != streams {
			ids = append(ids, id)
		}
	}
	frames = append(frames, Frame{Type: FrameData, StreamID: streams, Payload: make([]byte, 1000)})
	if _, err := session.ProcessUp(1, testFrameBatch(t, frames...)); err != nil {
		t.Fatal(err)
	}
	eventually(t, 3*time.Second, func() bool { return server.accepted.Load() == streams-1 })
	session.mu.Lock()
	for _, state := range session.streams {
		state.sendCredit = 0
	}
	// Carrier input that is not delivered yet, as from other uploads.
	const holdCost = 14 << 20
	held := session.reservePendingLocked(holdCost, 0, pendingUplink)
	session.mu.Unlock()
	if !held {
		t.Fatal("cannot hold carrier input")
	}
	defer func() {
		session.mu.Lock()
		session.releasePendingLocked(pendingUplink, holdCost, 0)
		session.mu.Unlock()
	}()
	close(server.start)
	waitDownlinkFilled(t, session, ids, 60_000)
	gateOnce.Do(func() { close(gate) })
	eventually(t, 3*time.Second, func() bool { return server.accepted.Load() == streams })
	eventually(t, 2*time.Second, func() bool { return server.gatedReceived.Load() >= 1000 })
}
