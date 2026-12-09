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
	// A read that exceeds all output capacity can never fit.
	_, _ = conn.input.Write(make([]byte, 101))
	if backend.onTraffic(conn) != gnet.Close {
		t.Fatal("oversized read did not close")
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

// TestGnetAppliedUplinkReachesBackendBesideFullDownlink lets partly moved
// output chunks of many streams take the downlink over its limit, and holds
// the carrier input room, as the prepay of a fragmented WebSocket message
// does. Uplink data that the session already applied must still reach the
// backend, because backend input keeps its headroom.
func TestGnetAppliedUplinkReachesBackendBesideFullDownlink(t *testing.T) {
	const streams, grant = 24, 60_000
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var received, accepted atomic.Int64
	start, done := make(chan struct{}), make(chan struct{})
	var served sync.WaitGroup
	t.Cleanup(func() {
		close(done)
		_ = listener.Close()
		served.Wait()
	})
	served.Go(func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			served.Go(func() {
				buffer := make([]byte, 64*1024)
				for {
					n, err := conn.Read(buffer)
					received.Add(int64(n))
					if err != nil {
						return
					}
				}
			})
			served.Go(func() {
				defer conn.Close()
				select {
				case <-start:
				case <-done:
					return
				}
				chunk := make([]byte, 900_000)
				for range 3 {
					if _, err := conn.Write(chunk); err != nil {
						return
					}
				}
				<-done
			})
		}
	})
	app := newHTTPTestApplicationWithConfig(t, 200*time.Millisecond, func(config *ManagerConfig) {
		config.Backend = listener.Addr().String()
		config.BackendFactory = GnetBackendFactory(nil)
		config.Carrier = CarrierWebSocket
	}, nil)
	_, session, _ := createOwnerTestSession(t, app)
	defer session.Close()
	var frames []Frame
	for id := uint32(1); id <= streams; id++ {
		frames = append(frames, Frame{Type: FrameOpen, StreamID: id})
	}
	if _, err := session.ProcessUp(1, testFrameBatch(t, frames...)); err != nil {
		t.Fatal(err)
	}
	eventually(t, 3*time.Second, func() bool { return accepted.Load() == streams })
	session.mu.Lock()
	for _, state := range session.streams {
		state.sendCredit = 0
	}
	session.mu.Unlock()
	close(start)
	settle := func() {
		var last [2]int
		for range 50 {
			time.Sleep(100 * time.Millisecond)
			session.mu.Lock()
			current := [2]int{session.pendingCost, session.upCost}
			session.mu.Unlock()
			if current == last {
				return
			}
			last = current
		}
	}
	settle()
	frames = frames[:0]
	for id := uint32(1); id <= streams; id++ {
		window, err := WindowPayload(grant)
		if err != nil {
			t.Fatal(err)
		}
		frames = append(frames, Frame{Type: FrameWindow, StreamID: id, Payload: window})
	}
	if _, err := session.ProcessUp(2, testFrameBatch(t, frames...)); err != nil {
		t.Fatal(err)
	}
	settle()
	session.mu.Lock()
	_, _, downCost, _ := session.directionPendingLimits()
	over := session.pendingCost - session.upCost - downCost
	room, roomItems := session.pendingRoomLocked(pendingUplink)
	// Leave room for the small charges of the next uplink batch.
	holdCost, holdItems := room-64*1024, roomItems-16
	held := holdCost > 0 && holdItems > 0 && session.reservePendingLocked(holdCost, holdItems, pendingUplink)
	session.mu.Unlock()
	if over <= 0 || !held {
		t.Fatalf("setup: downlink over its limit by %d, carrier input room %d/%d", over, room, roomItems)
	}
	defer func() {
		session.mu.Lock()
		session.releaseUpPendingLocked(holdCost, holdItems)
		session.mu.Unlock()
	}()
	before := received.Load()
	if _, err := session.ProcessUp(3, testFrameBatch(t, Frame{Type: FrameData, StreamID: 1, Payload: make([]byte, 1000)})); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && received.Load()-before < 1000 {
		time.Sleep(10 * time.Millisecond)
	}
	if got := received.Load() - before; got < 1000 {
		t.Fatalf("downlink over its limit by %d: %d of 1000 applied bytes reached the backend", over, got)
	}
}
