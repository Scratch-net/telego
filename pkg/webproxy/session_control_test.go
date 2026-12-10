package webproxy

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/panjf2000/gnet/v2"
)

// gatedWriteBackend accepts writes while gate is set, half of each write
// while partial is set, and reads nothing.
type gatedWriteBackend struct {
	options  BackendOpenOptions
	gate     *atomic.Bool
	partial  *atomic.Bool
	received *atomic.Int64
	closed   atomic.Bool
}

func (b *gatedWriteBackend) TryRead([]byte) (int, error) { return 0, nil }

func (b *gatedWriteBackend) TryWrite(data []byte) (int, error) {
	if !b.gate.Load() {
		return 0, nil
	}
	if b.partial.Load() && len(data) > 1 {
		data = data[:len(data)/2]
	}
	if !b.options.InputBudget.Reserve(len(data), 1) {
		return 0, nil
	}
	b.options.InputBudget.Release(len(data), 1)
	b.received.Add(int64(len(data)))
	return len(data), nil
}

func (b *gatedWriteBackend) Close() error {
	if !b.closed.CompareAndSwap(false, true) {
		return nil
	}
	return b.options.Owner.Execute(context.Background(), gnet.RunnableFunc(func(context.Context) error {
		b.options.OnClosed(io.EOF)
		return nil
	}))
}

// TestStreamedDownloadKeepsControlWithinReserve uploads many small batches
// while the client reads a streamed HTTPS download. Each backend write
// queues a WINDOW frame, which the streamed response takes. Control must
// stay within its reserve, so that when the session or global budget is
// later full, the next WINDOW or CLOSE frame still fits and neither the
// stream nor the session closes.
func TestStreamedDownloadKeepsControlWithinReserve(t *testing.T) {
	for _, closeBackend := range []bool{false, true} {
		t.Run(map[bool]string{false: "partial write", true: "backend close"}[closeBackend], func(t *testing.T) {
			var gate, partial atomic.Bool
			gate.Store(true)
			var received atomic.Int64
			app := newHTTPTestApplicationWithConfig(t, 20*time.Second, func(config *ManagerConfig) {
				config.BackendFactory = func(options BackendOpenOptions) (Backend, error) {
					backend := &gatedWriteBackend{options: options, gate: &gate, partial: &partial, received: &received}
					if err := options.Owner.Execute(context.Background(), gnet.RunnableFunc(func(context.Context) error {
						options.OnOpened(nil)
						return nil
					})); err != nil {
						return nil, err
					}
					return backend, nil
				}
				config.StreamDownload = true
				config.Limits.MaxSessions = 2
				config.Limits.MaxStreamsPerSession = 8
				config.Limits.MaxPendingGlobal = 2 * config.Limits.MaxPendingPerSession
			}, nil)
			token, session, _ := createOwnerTestSession(t, app)
			if _, err := session.ProcessUp(1, testFrameBatch(t, Frame{Type: FrameOpen, StreamID: 1})); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			var reader sync.WaitGroup
			t.Cleanup(func() { cancel(); reader.Wait() })
			reader.Go(func() {
				cursor := uint64(0)
				client := &http.Client{Timeout: 30 * time.Second}
				for ctx.Err() == nil {
					request, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+app.address+"/api/v1/down", nil)
					request.Host = "proxy.example.com"
					request.Header.Set("Authorization", "Bearer "+token)
					request.Header.Set("X-Down-Cursor", strconv.FormatUint(cursor, 10))
					request.Header.Set("Accept", downStreamMediaType)
					response, err := client.Do(request)
					if err != nil {
						return
					}
					_, _ = io.Copy(io.Discard, response.Body)
					response.Body.Close()
					if next := response.Header.Get("X-Down-Cursor"); next != "" {
						cursor, _ = strconv.ParseUint(next, 10, 64)
					}
					if response.StatusCode != http.StatusOK && response.StatusCode != http.StatusNoContent {
						return
					}
				}
			})
			upload := func(sequence uint64) {
				t.Helper()
				if _, err := session.ProcessUp(sequence, testFrameBatch(t, Frame{Type: FrameData, StreamID: 1, Payload: make([]byte, 100)})); err != nil {
					t.Fatalf("upload %d: %v", sequence, err)
				}
			}
			// More WINDOW frames than the control reserve has items.
			uploads := uint64(2 * session.minimums.items[pendingControl])
			sequence := uint64(2)
			for ; sequence < 2+uploads; sequence++ {
				before := received.Load()
				upload(sequence)
				eventually(t, 2*time.Second, func() bool {
					session.mu.Lock()
					defer session.mu.Unlock()
					lane := session.carrierLanes[0]
					return received.Load() >= before+100 && lane != nil && len(lane.pendingFrames) == 0
				})
				session.mu.Lock()
				within := controlWithinReserve(session)
				usage := session.usage
				session.mu.Unlock()
				if !within {
					t.Fatalf("upload %d: control %d/%d over its reserve %d/%d", sequence, usage.cost[pendingControl],
						usage.items[pendingControl], session.minimums.cost[pendingControl], session.minimums.items[pendingControl])
				}
			}
			// Other sessions fill the global budget. The partial-write case
			// also queues an upload that waits for the backend. A backend
			// close would release such a write before its CLOSE frame, and
			// hide a CLOSE frame that does not fit.
			gate.Store(false)
			if !closeBackend {
				upload(sequence)
			}
			app.manager.mu.Lock()
			for _, class := range []pendingClass{pendingUplink, pendingDownlink} {
				bytes, items := app.manager.pendingRoomLocked(class)
				if bytes > 0 {
					app.manager.changePendingBudgetLocked(pendingCharge{class: class, cost: int(bytes), items: int(max(0, items))})
				}
			}
			app.manager.mu.Unlock()
			if closeBackend {
				session.mu.Lock()
				backend := session.streams[1].backend.logical
				session.mu.Unlock()
				_ = backend.Close()
				eventually(t, 2*time.Second, func() bool {
					session.mu.Lock()
					defer session.mu.Unlock()
					return session.streams[1] == nil
				})
			} else {
				before := received.Load()
				partial.Store(true)
				gate.Store(true)
				session.scheduleBackendPump()
				eventually(t, 2*time.Second, func() bool { return received.Load() >= before+100 })
			}
			session.mu.Lock()
			closed, streamAlive := session.closed, session.streams[1] != nil
			session.mu.Unlock()
			if closed || streamAlive == closeBackend {
				t.Fatalf("session closed %t, stream alive %t", closed, streamAlive)
			}
		})
	}
}

// TestDrainingSessionCountsAgainstMaxSessions closes a session while a
// carrier response still holds its batch. Until the response releases the
// batch, the finished session counts against MaxSessions, because the
// global class minimums cover only MaxSessions sessions.
func TestDrainingSessionCountsAgainstMaxSessions(t *testing.T) {
	profiles := testProfiles(t)
	manager := testManager(t, profiles, func(config *ManagerConfig) {
		config.Limits.MaxSessions = 2
	}, nil)
	draining := createTestSession(t, manager, profiles[0]).Session
	draining.mu.Lock()
	queued := draining.queueFrameLocked(FrameClose, 1000, nil)
	draining.mu.Unlock()
	if !queued {
		t.Fatal("cannot queue a control frame")
	}
	_, _, lease, err := draining.PollCarrier(context.Background(), 0)
	if err != nil || lease == nil {
		t.Fatalf("poll: %v", err)
	}
	draining.Close()
	eventually(t, 2*time.Second, func() bool {
		capacity := manager.Capacity()
		return capacity.Sessions == 0 && capacity.DrainingSessions == 1
	})
	createTestSession(t, manager, profiles[0])
	bootstrap, err := manager.IssueBootstrap(profiles[1].Capability(), "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	hello := testFrameBatch(t, Frame{Type: FrameHello, Payload: []byte{1}})
	if _, err := manager.Create(bootstrap, "192.0.2.1", hello); !errors.Is(err, ErrLimit) {
		t.Fatalf("create beside a draining session: %v, want ErrLimit", err)
	}
	lease.Release()
	if draining := manager.Capacity().DrainingSessions; draining != 0 {
		t.Fatalf("draining sessions after the release = %d", draining)
	}
	createTestSession(t, manager, profiles[1])
}
