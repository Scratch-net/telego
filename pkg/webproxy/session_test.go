package webproxy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSessionUplinkSequenceAndByteIdenticalRetry(t *testing.T) {
	profiles := testProfiles(t)
	dialer := newPipeDialer()
	manager := testManager(t, profiles, nil, dialer.DialContext)
	session := createTestSession(t, manager, profiles[0]).Session

	open := testFrameBatch(t, Frame{Type: FrameOpen, StreamID: 1})
	if acknowledged, err := session.ProcessUp(1, open); err != nil || acknowledged != 1 {
		t.Fatalf("first ProcessUp = %d, %v", acknowledged, err)
	}
	peer := dialer.Peer(t)
	defer peer.Close()
	if acknowledged, err := session.ProcessUp(1, bytes.Clone(open)); err != nil || acknowledged != 1 {
		t.Fatalf("retry ProcessUp = %d, %v", acknowledged, err)
	}
	select {
	case extra := <-dialer.peers:
		_ = extra.Close()
		t.Fatal("retry opened a second backend")
	case <-time.After(20 * time.Millisecond):
	}

	session.mu.Lock()
	session.carrierLanes[0].upActive = true
	session.mu.Unlock()
	pong := testFrameBatch(t, Frame{Type: FramePong, Payload: []byte("probe")})
	if _, err := session.ProcessUp(2, pong); !errors.Is(err, ErrBackpressure) {
		t.Fatalf("concurrent next sequence error = %v", err)
	}
	session.mu.Lock()
	session.carrierLanes[0].upActive = false
	session.mu.Unlock()
	if acknowledged, err := session.ProcessUp(2, pong); err != nil || acknowledged != 2 {
		t.Fatalf("second ProcessUp = %d, %v", acknowledged, err)
	}

	different := testFrameBatch(t, Frame{Type: FramePong, Payload: []byte("other")})
	if _, err := session.ProcessUp(2, different); !errors.Is(err, ErrProtocol) {
		t.Fatalf("non-identical retry error = %v", err)
	}
	if _, _, err := session.Poll(context.Background(), 0); !errors.Is(err, ErrClosed) {
		t.Fatalf("Poll after protocol failure error = %v", err)
	}
}

func TestSessionWindowFollowsBackendWriteConsumption(t *testing.T) {
	profiles := testProfiles(t)
	dialer := newPipeDialer()
	manager := testManager(t, profiles, nil, dialer.DialContext)
	session := createTestSession(t, manager, profiles[0]).Session
	payload := []byte("client-to-backend")
	body := testFrameBatch(t,
		Frame{Type: FrameOpen, StreamID: 1},
		Frame{Type: FrameData, StreamID: 1, Payload: payload},
	)
	if _, err := session.ProcessUp(1, body); err != nil {
		t.Fatal(err)
	}
	peer := dialer.Peer(t)
	defer peer.Close()

	pollContext, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, _, err := session.Poll(pollContext, 0); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Poll before backend consumption error = %v", err)
	}

	received := make([]byte, len(payload))
	if _, err := io.ReadFull(peer, received); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(received, payload) {
		t.Fatalf("backend received %q, want %q", received, payload)
	}
	down, cursor, err := session.Poll(context.Background(), 0)
	if err != nil || cursor != 1 {
		t.Fatalf("Poll WINDOW = cursor %d, %v", cursor, err)
	}
	frames, err := ParseBatch(down)
	if err != nil || len(frames) != 1 || frames[0].Type != FrameWindow || frames[0].StreamID != 1 {
		t.Fatalf("down frames = %#v, %v", frames, err)
	}
	delta, err := WindowDelta(frames[0].Payload)
	if err != nil || delta != uint32(len(payload)) {
		t.Fatalf("WINDOW delta = %d, %v", delta, err)
	}
}

func TestSessionDownlinkReplayAndCredit(t *testing.T) {
	profiles := testProfiles(t)
	peers := make(chan net.Conn, 1)
	releaseDial := make(chan struct{})
	dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		client, server := net.Pipe()
		select {
		case peers <- server:
		case <-ctx.Done():
			_ = client.Close()
			_ = server.Close()
			return nil, ctx.Err()
		}
		select {
		case <-releaseDial:
			return client, nil
		case <-ctx.Done():
			_ = client.Close()
			_ = server.Close()
			return nil, ctx.Err()
		}
	}
	manager := testManager(t, profiles, nil, dial)
	session := createTestSession(t, manager, profiles[0]).Session
	if _, err := session.ProcessUp(1, testFrameBatch(t, Frame{Type: FrameOpen, StreamID: 7})); err != nil {
		t.Fatal(err)
	}
	var peer net.Conn
	select {
	case peer = <-peers:
	case <-time.After(time.Second):
		t.Fatal("backend dial did not start")
	}
	defer peer.Close()

	session.mu.Lock()
	if got := session.streams[7].sendCredit; got != InitialStreamWindow {
		t.Fatalf("initial send credit = %d", got)
	}
	session.streams[7].sendCredit = 3
	session.mu.Unlock()
	close(releaseDial)

	writeDone := make(chan error, 1)
	go func() {
		_, err := peer.Write([]byte("abcd"))
		writeDone <- err
	}()
	first, cursor, err := session.Poll(context.Background(), 0)
	if err != nil || cursor != 1 {
		t.Fatalf("first Poll = cursor %d, %v", cursor, err)
	}
	assertSingleDataFrame(t, first, 7, []byte("abc"))
	first[FrameHeaderSize] ^= 0xff
	replayed, replayCursor, err := session.Poll(context.Background(), 0)
	if err != nil || replayCursor != cursor {
		t.Fatalf("replay Poll = cursor %d, %v", replayCursor, err)
	}
	assertSingleDataFrame(t, replayed, 7, []byte("abc"))
	select {
	case err := <-writeDone:
		t.Fatalf("backend write completed without WINDOW: %v", err)
	case <-time.After(20 * time.Millisecond):
	}

	window, err := WindowPayload(1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := session.ProcessUp(2, testFrameBatch(t, Frame{Type: FrameWindow, StreamID: 7, Payload: window})); err != nil {
		t.Fatal(err)
	}
	second, secondCursor, err := session.Poll(context.Background(), cursor)
	if err != nil || secondCursor != 2 {
		t.Fatalf("second Poll = cursor %d, %v", secondCursor, err)
	}
	assertSingleDataFrame(t, second, 7, []byte("d"))
	select {
	case err := <-writeDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("backend write did not resume after WINDOW")
	}

	ackContext, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, _, err := session.Poll(ackContext, secondCursor); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("ack Poll error = %v", err)
	}
	eventually(t, time.Second, func() bool {
		capacity := manager.Capacity()
		return capacity.PendingBytes == 0 && capacity.PendingItems == 0
	})
}

func TestSessionDialFailureAndBackendEOFIsolateStreams(t *testing.T) {
	profiles := testProfiles(t)
	peers := make(chan net.Conn, 1)
	var calls atomic.Int32
	dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		if calls.Add(1) == 1 {
			return nil, errors.New("dial failed")
		}
		client, server := net.Pipe()
		select {
		case peers <- server:
			return client, nil
		case <-ctx.Done():
			_ = client.Close()
			_ = server.Close()
			return nil, ctx.Err()
		}
	}
	manager := testManager(t, profiles, nil, dial)
	created := createTestSession(t, manager, profiles[0])
	session := created.Session

	if _, err := session.ProcessUp(1, testFrameBatch(t, Frame{Type: FrameOpen, StreamID: 1})); err != nil {
		t.Fatal(err)
	}
	closedBody, cursor, err := session.Poll(context.Background(), 0)
	if err != nil || cursor != 1 {
		t.Fatalf("failure Poll = cursor %d, %v", cursor, err)
	}
	assertSingleFrameType(t, closedBody, FrameClose, 1)

	if _, err := session.ProcessUp(2, testFrameBatch(t, Frame{Type: FrameOpen, StreamID: 2})); err != nil {
		t.Fatal(err)
	}
	var peer net.Conn
	select {
	case peer = <-peers:
	case <-time.After(time.Second):
		t.Fatal("second backend did not connect")
	}
	if _, err := peer.Write([]byte("still-live")); err != nil {
		t.Fatal(err)
	}
	dataBody, nextCursor, err := session.Poll(context.Background(), cursor)
	if err != nil || nextCursor != 2 {
		t.Fatalf("live stream Poll = cursor %d, %v", nextCursor, err)
	}
	assertSingleDataFrame(t, dataBody, 2, []byte("still-live"))
	if err := peer.Close(); err != nil {
		t.Fatal(err)
	}
	eofBody, eofCursor, err := session.Poll(context.Background(), nextCursor)
	if err != nil || eofCursor != 3 {
		t.Fatalf("EOF Poll = cursor %d, %v", eofCursor, err)
	}
	assertSingleFrameType(t, eofBody, FrameClose, 2)
	if _, err := manager.Get(created.Token); err != nil {
		t.Fatalf("backend failures closed the parent session: %v", err)
	}
}

func TestSessionBackendCloseDropsUndeliveredStreamData(t *testing.T) {
	profiles := testProfiles(t)
	dialer := newPipeDialer()
	manager := testManager(t, profiles, nil, dialer.DialContext)
	session := createTestSession(t, manager, profiles[0]).Session
	if _, err := session.ProcessUp(1, testFrameBatch(t, Frame{Type: FrameOpen, StreamID: 1})); err != nil {
		t.Fatal(err)
	}
	peer := dialer.Peer(t)
	if _, err := peer.Write([]byte("must-be-dropped")); err != nil {
		t.Fatal(err)
	}
	if err := peer.Close(); err != nil {
		t.Fatal(err)
	}
	eventually(t, time.Second, func() bool {
		session.mu.Lock()
		defer session.mu.Unlock()
		return session.streams[1] == nil
	})
	body, _, err := session.Poll(context.Background(), 0)
	if err != nil {
		t.Fatal(err)
	}
	assertSingleFrameType(t, body, FrameClose, 1)
}

func TestSessionStreamDialAndPendingLimits(t *testing.T) {
	profiles := testProfiles(t)

	t.Run("per-session streams", func(t *testing.T) {
		dialer := newPipeDialer()
		manager := testManager(t, profiles, func(config *ManagerConfig) {
			config.Limits.MaxStreamsPerSession = 1
		}, dialer.DialContext)
		session := createTestSession(t, manager, profiles[0]).Session
		body := testFrameBatch(t,
			Frame{Type: FrameOpen, StreamID: 1},
			Frame{Type: FrameOpen, StreamID: 2},
		)
		if _, err := session.ProcessUp(1, body); err != nil {
			t.Fatal(err)
		}
		peer := dialer.Peer(t)
		defer peer.Close()
		down, _, err := session.Poll(context.Background(), 0)
		if err != nil {
			t.Fatal(err)
		}
		assertSingleFrameType(t, down, FrameClose, 2)
		if got := manager.Capacity().Streams; got != 1 {
			t.Fatalf("live streams = %d", got)
		}
	})

	t.Run("dial in flight", func(t *testing.T) {
		started := make(chan struct{}, 1)
		release := make(chan struct{})
		dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
			started <- struct{}{}
			select {
			case <-release:
				return nil, errors.New("released")
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		manager := testManager(t, profiles, func(config *ManagerConfig) {
			config.Limits.MaxBackendDialsInFlight = 1
		}, dial)
		session := createTestSession(t, manager, profiles[0]).Session
		body := testFrameBatch(t,
			Frame{Type: FrameOpen, StreamID: 1},
			Frame{Type: FrameOpen, StreamID: 2},
		)
		if _, err := session.ProcessUp(1, body); err != nil {
			t.Fatal(err)
		}
		select {
		case <-started:
		case <-time.After(time.Second):
			t.Fatal("dial did not start")
		}
		down, _, err := session.Poll(context.Background(), 0)
		if err != nil {
			t.Fatal(err)
		}
		assertSingleFrameType(t, down, FrameClose, 2)
		close(release)
	})

	t.Run("atomic uplink backpressure", func(t *testing.T) {
		manager := testManager(t, profiles, func(config *ManagerConfig) {
			config.Limits.MaxStreamsPerSession = 1
			config.Limits.MaxClosedStreamIDs = 2
			config.Limits.MaxSessions = 1
			config.Limits.MaxStreams = 1
			config.Limits.MaxBackendDialsInFlight = 1
		}, func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("dial failed")
		})
		session := createTestSession(t, manager, profiles[0]).Session
		// Other uplink data leaves less carrier input room than the batch
		// needs.
		session.mu.Lock()
		room, _ := session.pendingRoomLocked(pendingUplink)
		filler := room - 512
		filled := session.reservePendingLocked(filler, 0, pendingUplink)
		session.mu.Unlock()
		if !filled {
			t.Fatal("cannot fill carrier input")
		}
		body := testFrameBatch(t,
			Frame{Type: FrameOpen, StreamID: 1},
			Frame{Type: FrameData, StreamID: 1, Payload: bytes.Repeat([]byte{1}, 1000)},
		)
		if _, err := session.ProcessUp(1, body); !errors.Is(err, ErrBackpressure) {
			t.Fatalf("oversized pending batch error = %v", err)
		}
		if capacity := manager.Capacity(); capacity.Streams != 0 || capacity.PendingBytes != int64(filler) || capacity.PendingItems != 0 {
			t.Fatalf("backpressured batch mutated capacity: %+v", capacity)
		}
		if session.usedStreams.Contains(1) {
			t.Fatal("backpressured batch mutated stream-ID history")
		}
		if _, err := session.ProcessUp(1, testFrameBatch(t, Frame{Type: FrameOpen, StreamID: 1})); err != nil {
			t.Fatalf("retry of uncommitted sequence: %v", err)
		}
	})

	t.Run("global pending", func(t *testing.T) {
		dialer := newPipeDialer()
		manager := testManager(t, profiles, func(config *ManagerConfig) {
			config.Limits.MaxStreamsPerSession = 1
			config.Limits.MaxSessions = 2
			config.Limits.MaxStreams = 2
			config.Limits.MaxBackendDialsInFlight = 2
		}, dialer.DialContext)
		first := createTestSession(t, manager, profiles[0]).Session
		second := createTestSession(t, manager, profiles[1]).Session
		batch := testFrameBatch(t,
			Frame{Type: FrameOpen, StreamID: 1},
			Frame{Type: FrameData, StreamID: 1, Payload: bytes.Repeat([]byte{1}, 500)},
		)
		if _, err := first.ProcessUp(1, batch); err != nil {
			t.Fatal(err)
		}
		peer := dialer.Peer(t)
		defer peer.Close()
		// Other sessions take the rest of the global carrier input room.
		manager.mu.Lock()
		room, _ := manager.pendingRoomLocked(pendingUplink)
		filled := manager.changePendingBudgetLocked(pendingCharge{class: pendingUplink, cost: int(room)})
		manager.mu.Unlock()
		if !filled {
			t.Fatal("cannot fill the global carrier input room")
		}
		defer manager.changePendingBudget(pendingCharge{class: pendingUplink, cost: -int(room)})
		if _, err := second.ProcessUp(1, batch); !errors.Is(err, ErrBackpressure) {
			t.Fatalf("second global-pending batch error = %v", err)
		}
		capacity := manager.Capacity()
		if capacity.PendingBytes > int64(manager.limits.MaxPendingGlobal) || capacity.PendingItems > int64(manager.limits.MaxPendingItemsGlobal) {
			t.Fatalf("global pending exceeded: %+v", capacity)
		}
	})
}

func TestSessionNewestPollWinsAndStreamIDsNeverReuse(t *testing.T) {
	profiles := testProfiles(t)
	manager := testManager(t, profiles, func(config *ManagerConfig) {
		config.Limits.MaxClosedStreamIDs = 2
	}, func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("dial failed")
	})
	session := createTestSession(t, manager, profiles[0]).Session

	type pollResult struct {
		body   []byte
		cursor uint64
		err    error
	}
	oldResult := make(chan pollResult, 1)
	newResult := make(chan pollResult, 1)
	go func() {
		body, cursor, err := session.Poll(context.Background(), 0)
		oldResult <- pollResult{body, cursor, err}
	}()
	eventually(t, time.Second, func() bool {
		session.mu.Lock()
		defer session.mu.Unlock()
		return session.carrierLanes[0].downActive
	})
	session.mu.Lock()
	oldPoll := session.carrierLanes[0].superseded
	session.mu.Unlock()
	go func() {
		body, cursor, err := session.Poll(context.Background(), 0)
		newResult <- pollResult{body, cursor, err}
	}()
	eventually(t, time.Second, func() bool {
		session.mu.Lock()
		defer session.mu.Unlock()
		lane := session.carrierLanes[0]
		return lane.downActive && lane.superseded != oldPoll
	})
	session.mu.Lock()
	if !session.queueFrameLocked(FrameClose, 1, nil) {
		session.mu.Unlock()
		t.Fatal("failed to queue deterministic poll wakeup")
	}
	session.mu.Unlock()
	select {
	case result := <-oldResult:
		if result.err != nil || result.cursor != 0 || len(result.body) != 0 {
			t.Fatalf("superseded poll = %#v", result)
		}
	case <-time.After(time.Second):
		t.Fatal("old poll was not superseded")
	}
	select {
	case result := <-newResult:
		if result.err != nil || result.cursor != 1 {
			t.Fatalf("new poll = %#v", result)
		}
		assertSingleFrameType(t, result.body, FrameClose, 1)
	case <-time.After(time.Second):
		t.Fatal("new poll did not receive backend close")
	}

	closeBatch := testFrameBatch(t,
		Frame{Type: FrameOpen, StreamID: 2}, Frame{Type: FrameClose, StreamID: 2},
		Frame{Type: FrameOpen, StreamID: 3}, Frame{Type: FrameClose, StreamID: 3},
		Frame{Type: FrameOpen, StreamID: 4}, Frame{Type: FrameClose, StreamID: 4},
	)
	if _, err := session.ProcessUp(1, closeBatch); err != nil {
		t.Fatal(err)
	}
	if len(session.tombstones.values) != 2 {
		t.Fatalf("tombstones retained %d IDs, want 2", len(session.tombstones.values))
	}
	if _, err := session.ProcessUp(2, testFrameBatch(t, Frame{Type: FrameOpen, StreamID: 2})); !errors.Is(err, ErrProtocol) {
		t.Fatalf("reused evicted stream ID error = %v", err)
	}
}

func TestSessionConcurrentOldCursorReplayHasOneCarrierOwner(t *testing.T) {
	profiles := testProfiles(t)
	manager := testManager(t, profiles, nil, func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("unused")
	})
	session := createTestSession(t, manager, profiles[0]).Session

	session.mu.Lock()
	if !session.queueFrameLocked(FrameClose, 1, nil) {
		session.mu.Unlock()
		t.Fatal("failed to queue replay frame")
	}
	session.mu.Unlock()
	first, cursor, err := session.Poll(context.Background(), 0)
	if err != nil || cursor != 1 || len(first) == 0 {
		t.Fatalf("initial poll = %x, %d, %v", first, cursor, err)
	}

	replayOne, nextOne, leaseOne, err := session.PollCarrier(context.Background(), 0)
	if err != nil || nextOne != cursor || !bytes.Equal(replayOne, first) || leaseOne == nil {
		t.Fatalf("first replay = %x, %d, %v, lease %v", replayOne, nextOne, err, leaseOne != nil)
	}
	type replayResult struct {
		body   []byte
		cursor uint64
		lease  *PollLease
		err    error
	}
	second := make(chan replayResult, 1)
	go func() {
		body, next, lease, pollErr := session.PollCarrier(context.Background(), 0)
		second <- replayResult{body: body, cursor: next, lease: lease, err: pollErr}
	}()
	eventually(t, time.Second, leaseOne.Superseded)
	select {
	case result := <-second:
		t.Fatalf("second replay materialized before the first carrier released: %#v", result)
	default:
	}
	leaseOne.Release()
	var result replayResult
	select {
	case result = <-second:
	case <-time.After(time.Second):
		t.Fatal("second replay did not acquire the released carrier slot")
	}
	if result.err != nil || result.cursor != cursor || !bytes.Equal(result.body, first) || result.lease == nil || result.lease.Superseded() {
		t.Fatalf("second replay = %x, %d, %v, lease %v", result.body, result.cursor, result.err, result.lease != nil)
	}
	waitForDownPoll(t, session, true)
	result.lease.Release()
	waitForDownPoll(t, session, false)
}

func TestSessionPollCarrierClosePathsReleaseLeaseOnce(t *testing.T) {
	profiles := testProfiles(t)
	manager := testManager(t, profiles, nil, func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("unused")
	})
	session := createTestSession(t, manager, profiles[0]).Session

	type pollResult struct {
		body   []byte
		cursor uint64
		lease  *PollLease
		err    error
	}
	parked := make(chan pollResult, 1)
	go func() {
		body, cursor, lease, err := session.PollCarrier(context.Background(), 0)
		parked <- pollResult{body: body, cursor: cursor, lease: lease, err: err}
	}()
	waitForDownPoll(t, session, true)

	session.Close()
	select {
	case result := <-parked:
		if result.body != nil || result.cursor != 0 || result.lease != nil || !errors.Is(result.err, ErrClosed) {
			t.Fatalf("parked PollCarrier after Close = %x, %d, lease %v, %v",
				result.body, result.cursor, result.lease != nil, result.err)
		}
	case <-time.After(time.Second):
		t.Fatal("parked PollCarrier did not wake after Close")
	}
	waitForDownPoll(t, session, false)

	body, cursor, lease, err := session.PollCarrier(context.Background(), 7)
	if body != nil || cursor != 7 || lease != nil || !errors.Is(err, ErrClosed) {
		t.Fatalf("PollCarrier called after Close = %x, %d, lease %v, %v", body, cursor, lease != nil, err)
	}
}

func TestSessionPendingBudgetPausesBackendReadUntilAcknowledged(t *testing.T) {
	profiles := testProfiles(t)
	dialer := newPipeDialer()
	manager := testManager(t, profiles, func(config *ManagerConfig) {
		config.Limits.CarrierBatchBytes = 16
		config.Limits.MaxBodyBytes = 16
		config.Limits.MaxStreamsPerSession = 1
		config.Limits.MaxClosedStreamIDs = 2
		config.Limits.MaxPendingPerSession = 6000
		config.Limits.MaxPendingGlobal = 12000
		config.Limits.MaxPendingItemsPerSession = 30
		config.Limits.MaxPendingItemsGlobal = 60
		config.Limits.MaxSessions = 1
		config.Limits.MaxStreams = 1
		config.Limits.MaxBackendDialsInFlight = 1
	}, dialer.DialContext)
	session := createTestSession(t, manager, profiles[0]).Session
	if _, err := session.ProcessUp(1, testFrameBatch(t, Frame{Type: FrameOpen, StreamID: 1})); err != nil {
		t.Fatal(err)
	}
	peer := dialer.Peer(t)
	defer peer.Close()

	session.mu.Lock()
	allowance := session.dataFrameAllowanceLocked(RelayDataChunk)
	session.mu.Unlock()
	if allowance <= 0 || allowance >= RelayDataChunk {
		t.Fatalf("test downlink allowance = %d", allowance)
	}
	payload := bytes.Repeat([]byte{0x5a}, allowance+1)
	writeDone := make(chan error, 1)
	go func() {
		_, err := peer.Write(payload)
		writeDone <- err
	}()

	first, cursor, err := session.Poll(context.Background(), 0)
	if err != nil || cursor != 1 {
		t.Fatalf("first Poll = cursor %d, %v", cursor, err)
	}
	assertSingleDataFrame(t, first, 1, payload[:allowance])
	select {
	case err := <-writeDone:
		t.Fatalf("backend read exceeded retained pending budget: %v", err)
	case <-time.After(20 * time.Millisecond):
	}

	second, nextCursor, err := session.Poll(context.Background(), cursor)
	if err != nil || nextCursor != 2 {
		t.Fatalf("acknowledging Poll = cursor %d, %v", nextCursor, err)
	}
	assertSingleDataFrame(t, second, 1, payload[allowance:])
	select {
	case err := <-writeDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("backend read did not resume after pending budget release")
	}
}

func TestSessionBlockedConnectionCloseDoesNotHoldMutexOrDefeatShutdownDeadline(t *testing.T) {
	profiles := testProfiles(t)
	connection := newBlockedCloseConn()
	manager := testManager(t, profiles, nil, func(context.Context, string, string) (net.Conn, error) {
		return connection, nil
	})
	created := createTestSession(t, manager, profiles[0])
	if _, err := created.Session.ProcessUp(1, testFrameBatch(t, Frame{Type: FrameOpen, StreamID: 1})); err != nil {
		t.Fatal(err)
	}
	select {
	case <-connection.readStarted:
	case <-time.After(time.Second):
		t.Fatal("backend read did not start")
	}

	shutdownContext, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := manager.Shutdown(shutdownContext); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("blocked-close Shutdown error = %v", err)
	}
	select {
	case <-connection.closeStarted:
	case <-time.After(time.Second):
		t.Fatal("connection Close did not start")
	}
	activityDone := make(chan struct{})
	go func() {
		_ = created.Session.LastActivity()
		close(activityDone)
	}()
	select {
	case <-activityDone:
	case <-time.After(100 * time.Millisecond):
		t.Fatal("blocked net.Conn.Close held Session.mu")
	}

	close(connection.allowClose)
	finalContext, finalCancel := context.WithTimeout(context.Background(), time.Second)
	defer finalCancel()
	if err := manager.Shutdown(finalContext); err != nil {
		t.Fatalf("Shutdown after releasing Close: %v", err)
	}
}

type blockedCloseConn struct {
	readStarted  chan struct{}
	closeStarted chan struct{}
	allowClose   chan struct{}
	readDone     chan struct{}
	readOnce     sync.Once
	closeOnce    sync.Once
}

func newBlockedCloseConn() *blockedCloseConn {
	return &blockedCloseConn{
		readStarted:  make(chan struct{}),
		closeStarted: make(chan struct{}),
		allowClose:   make(chan struct{}),
		readDone:     make(chan struct{}),
	}
}

func (c *blockedCloseConn) Read([]byte) (int, error) {
	c.readOnce.Do(func() { close(c.readStarted) })
	<-c.readDone
	return 0, io.EOF
}

func (c *blockedCloseConn) Write(buffer []byte) (int, error) { return len(buffer), nil }

func (c *blockedCloseConn) Close() error {
	c.closeOnce.Do(func() {
		close(c.closeStarted)
		<-c.allowClose
		close(c.readDone)
	})
	return nil
}

func (c *blockedCloseConn) LocalAddr() net.Addr              { return testNetAddr("local") }
func (c *blockedCloseConn) RemoteAddr() net.Addr             { return testNetAddr("remote") }
func (c *blockedCloseConn) SetDeadline(time.Time) error      { return nil }
func (c *blockedCloseConn) SetReadDeadline(time.Time) error  { return nil }
func (c *blockedCloseConn) SetWriteDeadline(time.Time) error { return nil }

type testNetAddr string

func (a testNetAddr) Network() string { return "test" }
func (a testNetAddr) String() string  { return string(a) }

type pipeDialer struct {
	peers chan net.Conn
}

func newPipeDialer() *pipeDialer {
	return &pipeDialer{peers: make(chan net.Conn, 16)}
}

func (d *pipeDialer) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	client, server := net.Pipe()
	select {
	case d.peers <- server:
		return client, nil
	case <-ctx.Done():
		_ = client.Close()
		_ = server.Close()
		return nil, ctx.Err()
	}
}

func (d *pipeDialer) Peer(t *testing.T) net.Conn {
	t.Helper()
	select {
	case peer := <-d.peers:
		return peer
	case <-time.After(time.Second):
		t.Fatal("backend connection did not arrive")
		return nil
	}
}

func assertSingleDataFrame(t *testing.T, body []byte, streamID uint32, payload []byte) {
	t.Helper()
	frames, err := ParseBatch(body)
	if err != nil || len(frames) != 1 || frames[0].Type != FrameData ||
		frames[0].StreamID != streamID || !bytes.Equal(frames[0].Payload, payload) {
		t.Fatalf("DATA batch = %#v, %v; want stream %d payload %q", frames, err, streamID, payload)
	}
}

func assertSingleFrameType(t *testing.T, body []byte, frameType FrameType, streamID uint32) {
	t.Helper()
	frames, err := ParseBatch(body)
	if err != nil || len(frames) != 1 || frames[0].Type != frameType || frames[0].StreamID != streamID {
		t.Fatalf("frame batch = %#v, %v; want %d stream %d", frames, err, frameType, streamID)
	}
}

// TestDialBackendDataWaitsForGlobalBudget checks that data that a dial backend
// read waits for global budget that other sessions hold, instead of closing
// its stream.
func TestDialBackendDataWaitsForGlobalBudget(t *testing.T) {
	profiles := testProfiles(t)
	dialer := newPipeDialer()
	manager := testManager(t, profiles, nil, dialer.DialContext)
	session := createTestSession(t, manager, profiles[0]).Session
	if _, err := session.ProcessUp(1, testFrameBatch(t, Frame{Type: FrameOpen, StreamID: 1})); err != nil {
		t.Fatal(err)
	}
	peer := dialer.Peer(t)
	defer peer.Close()
	manager.mu.Lock()
	bytes, items := manager.pendingRoomLocked(pendingDownlink)
	filled := manager.changePendingBudgetLocked(pendingCharge{class: pendingDownlink, cost: int(bytes), items: int(items)})
	manager.mu.Unlock()
	if !filled {
		t.Fatal("cannot fill the global downlink")
	}
	if _, err := peer.Write([]byte("held")); err != nil {
		t.Fatal(err)
	}
	poll := func(cursor uint64) ([]Frame, uint64) {
		body, next, err := session.Poll(context.Background(), cursor)
		if err != nil || len(body) == 0 {
			return nil, next
		}
		frames, err := ParseBatch(body)
		if err != nil {
			t.Fatal(err)
		}
		for _, frame := range frames {
			if frame.Type == FrameClose {
				t.Fatal("full global budget closed the stream")
			}
		}
		return frames, next
	}
	frames, cursor := poll(0)
	if len(frames) != 0 {
		t.Fatalf("frames beyond the global budget: %v", frames)
	}
	eventually(t, 2*time.Second, func() bool {
		manager.mu.Lock()
		defer manager.mu.Unlock()
		return manager.pendingReleased != nil
	})
	manager.mu.Lock()
	manager.changePendingBudgetLocked(pendingCharge{class: pendingDownlink, cost: -int(bytes), items: -int(items)})
	manager.mu.Unlock()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		frames, cursor = poll(cursor)
		for _, frame := range frames {
			if frame.Type == FrameData && string(frame.Payload) == "held" {
				return
			}
		}
	}
	t.Fatal("held data not delivered after the global release")
}

// TestDialBackendReadFitsGlobalCapacity checks that a dial backend reads at
// most what the global downlink can ever hold, so its data never waits for a
// release that cannot come.
func TestDialBackendReadFitsGlobalCapacity(t *testing.T) {
	profiles := testProfiles(t)
	dialer := newPipeDialer()
	manager := testManager(t, profiles, func(config *ManagerConfig) {
		// Small bodies keep one maximum upload small, so that the global
		// downlink capacity can be smaller than one backend read.
		config.Limits.MaxBodyBytes = 1024
		config.Limits.CarrierBatchBytes = 1024
		controlCost, _, _ := pendingControlReserve(config.Limits)
		config.Limits.MaxPendingGlobal = controlCost*config.Limits.MaxSessions + 100_000
		config.Limits.MaxPendingPerSession = config.Limits.MaxPendingGlobal
	}, dialer.DialContext)
	if bytes, _ := manager.pendingCapacity(pendingDownlink); bytes >= RelayDataChunk {
		t.Fatalf("global downlink capacity = %d, want less than one read %d", bytes, RelayDataChunk)
	}
	session := createTestSession(t, manager, profiles[0]).Session
	if _, err := session.ProcessUp(1, testFrameBatch(t, Frame{Type: FrameOpen, StreamID: 1})); err != nil {
		t.Fatal(err)
	}
	peer := dialer.Peer(t)
	defer peer.Close()
	go func() { _, _ = peer.Write(make([]byte, RelayDataChunk)) }()
	cursor, received := uint64(0), 0
	deadline := time.Now().Add(2 * time.Second)
	for received < RelayDataChunk && time.Now().Before(deadline) {
		body, next, err := session.Poll(context.Background(), cursor)
		if err != nil {
			t.Fatal(err)
		}
		cursor = next
		if len(body) == 0 {
			continue
		}
		frames, err := ParseBatch(body)
		if err != nil {
			t.Fatal(err)
		}
		for _, frame := range frames {
			switch frame.Type {
			case FrameData:
				received += len(frame.Payload)
			case FrameClose:
				t.Fatalf("stream closed after %d bytes", received)
			}
		}
	}
	if received != RelayDataChunk {
		t.Fatalf("received %d of %d bytes", received, RelayDataChunk)
	}
}

// budgetWalkConfigs are the limits that the budget model tests walk: the
// defaults and small limits, each with and without a backend factory.
var budgetWalkConfigs = []struct {
	name    string
	factory bool
	mutate  func(*ManagerConfig)
}{
	{name: "default dial"},
	{name: "default factory", factory: true},
	{name: "small factory", factory: true, mutate: func(config *ManagerConfig) {
		config.Limits.MaxStreamsPerSession = 2
		config.Limits.MaxPendingPerSession = 320 << 10
		config.Limits.MaxBodyBytes = 4096
		config.Limits.CarrierBatchBytes = 4096
	}},
	{name: "tiny dial", mutate: func(config *ManagerConfig) {
		config.Limits.CarrierBatchBytes = 16
		config.Limits.MaxBodyBytes = 16
		config.Limits.MaxStreamsPerSession = 1
		config.Limits.MaxClosedStreamIDs = 2
		config.Limits.MaxPendingPerSession = 6000
		config.Limits.MaxPendingGlobal = 12000
		config.Limits.MaxPendingItemsPerSession = 30
		config.Limits.MaxPendingItemsGlobal = 60
		config.Limits.MaxSessions = 1
		config.Limits.MaxStreams = 1
		config.Limits.MaxBackendDialsInFlight = 1
	}},
}

// newBudgetWalkSession returns a session with the limits of config.
func newBudgetWalkSession(t *testing.T, factory bool, mutate func(*ManagerConfig)) *Session {
	t.Helper()
	if factory {
		app := newHTTPTestApplicationWithConfig(t, time.Second, func(config *ManagerConfig) {
			config.BackendFactory = func(BackendOpenOptions) (Backend, error) { return nil, ErrClosed }
			if mutate != nil {
				mutate(config)
			}
		}, nil)
		_, session, _ := createOwnerTestSession(t, app)
		return session
	}
	profiles := testProfiles(t)
	return createTestSession(t, testManager(t, profiles, mutate, nil), profiles[0]).Session
}

type budgetWalkCharge struct {
	session     *Session
	class       pendingClass
	cost, items int
}

// randomBudgetCharge reserves a random charge of a random class in session
// and returns it, or reports false. Control mostly stays within its reserve.
func randomBudgetCharge(random *rand.Rand, session *Session) (budgetWalkCharge, bool) {
	class := pendingClass(random.IntN(pendingClassCount))
	cost, items := 1+random.IntN(4<<20), random.IntN(600)
	room, roomItems := session.pendingRoomLocked(class)
	if random.IntN(2) == 0 && room > 0 && roomItems >= 0 {
		cost, items = room, roomItems
	}
	if class == pendingControl && random.IntN(5) != 0 {
		cost = min(cost, session.minimums.cost[pendingControl]-session.usage.cost[pendingControl])
		items = min(items, session.minimums.items[pendingControl]-session.usage.items[pendingControl])
		if cost <= 0 || items < 0 {
			return budgetWalkCharge{}, false
		}
	}
	if !session.reservePendingLocked(cost, items, class) {
		return budgetWalkCharge{}, false
	}
	return budgetWalkCharge{session: session, class: class, cost: cost, items: items}, true
}

// controlWithinReserve reports whether the control charges of session stay
// within its control reserve, which every other class minimum needs.
func controlWithinReserve(session *Session) bool {
	return session.usage.cost[pendingControl] <= session.minimums.cost[pendingControl] &&
		session.usage.items[pendingControl] <= session.minimums.items[pendingControl]
}

// TestSessionClassMinimumsHold reserves and releases random charges of every
// class in one session. After each step the session limit holds, control may
// use all free space, and while control stays within its reserve, every
// other class can reserve its unmet minimum, whatever the others hold.
func TestSessionClassMinimumsHold(t *testing.T) {
	for _, config := range budgetWalkConfigs {
		t.Run(config.name, func(t *testing.T) {
			session := newBudgetWalkSession(t, config.factory, config.mutate)
			session.mu.Lock()
			defer session.mu.Unlock()
			// Only the session level: the manager test covers both levels.
			session.budget = nil
			limits := session.limits
			for seed := range uint64(4) {
				random := rand.New(rand.NewPCG(seed, seed))
				var held []budgetWalkCharge
				guaranteed := 0
				for step := range 20_000 {
					if len(held) != 0 && random.IntN(3) == 0 {
						index := random.IntN(len(held))
						charge := held[index]
						held[index] = held[len(held)-1]
						held = held[:len(held)-1]
						session.releasePendingLocked(charge.class, charge.cost, charge.items)
					} else if charge, ok := randomBudgetCharge(random, session); ok {
						held = append(held, charge)
					}
					freeCost := limits.MaxPendingPerSession - session.pendingCost
					freeItems := limits.MaxPendingItemsPerSession - session.pendingItems
					if freeCost < 0 || freeItems < 0 {
						t.Fatalf("seed %d step %d: pending %d/%d over the session limit", seed, step, session.pendingCost, session.pendingItems)
					}
					if room, roomItems := session.pendingRoomLocked(pendingControl); room != freeCost || roomItems != freeItems {
						t.Fatalf("seed %d step %d: control room %d/%d, free %d/%d", seed, step, room, roomItems, freeCost, freeItems)
					}
					if !controlWithinReserve(session) {
						continue
					}
					guaranteed++
					for class := range pendingClassCount {
						unmetCost := max(0, session.minimums.cost[class]-session.usage.cost[class])
						unmetItems := max(0, session.minimums.items[class]-session.usage.items[class])
						if room, roomItems := session.pendingRoomLocked(pendingClass(class)); room < unmetCost || roomItems < unmetItems {
							t.Fatalf("seed %d step %d: class %d room %d/%d below its unmet minimum %d/%d",
								seed, step, class, room, roomItems, unmetCost, unmetItems)
						}
					}
				}
				for _, charge := range held {
					session.releasePendingLocked(charge.class, charge.cost, charge.items)
				}
				if guaranteed == 0 {
					t.Fatalf("seed %d: control never stayed within its reserve", seed)
				}
			}
			if session.pendingCost != 0 || session.pendingItems != 0 {
				t.Fatalf("released budget: pending %d/%d", session.pendingCost, session.pendingItems)
			}
		})
	}
}

// TestManagerClassMinimumsHold reserves and releases random charges through
// three sessions that share a small global budget. After each step both
// limits hold, the global ledger matches the sessions, and every session can
// reserve its unmet minimum of a session reserved class at both levels while
// its control stays within its reserve.
func TestManagerClassMinimumsHold(t *testing.T) {
	const sessions = 3
	app := newHTTPTestApplicationWithConfig(t, time.Second, func(config *ManagerConfig) {
		config.BackendFactory = func(BackendOpenOptions) (Backend, error) { return nil, ErrClosed }
		config.Limits.MaxSessions = sessions
		config.Limits.MaxStreamsPerSession = 8
		// The global budget binds long before the sessions do.
		config.Limits.MaxPendingPerSession = 4 << 20
		config.Limits.MaxPendingGlobal = 5 << 20
		config.Limits.MaxPendingItemsPerSession = 8192
		config.Limits.MaxPendingItemsGlobal = 10240
		config.Limits.MaxBodyBytes = 64 << 10
		config.Limits.CarrierBatchBytes = 64 << 10
	}, nil)
	m := app.manager
	var all []*Session
	for range sessions {
		_, session, _ := createOwnerTestSession(t, app)
		all = append(all, session)
	}
	lock := func() {
		for _, session := range all {
			session.mu.Lock()
		}
	}
	unlock := func() {
		for _, session := range all {
			session.mu.Unlock()
		}
	}
	for seed := range uint64(4) {
		random := rand.New(rand.NewPCG(seed, seed))
		var held []budgetWalkCharge
		pressure := 0
		for step := range 20_000 {
			session := all[random.IntN(sessions)]
			session.mu.Lock()
			// Release less often than the session walk, so that the global
			// budget stays nearly full.
			if len(held) != 0 && random.IntN(5) == 0 {
				index := random.IntN(len(held))
				charge := held[index]
				held[index] = held[len(held)-1]
				held = held[:len(held)-1]
				session.mu.Unlock()
				session = charge.session
				session.mu.Lock()
				session.releasePendingLocked(charge.class, charge.cost, charge.items)
			} else if charge, ok := randomBudgetCharge(random, session); ok {
				held = append(held, charge)
			}
			session.mu.Unlock()

			lock()
			m.mu.Lock()
			failure := checkBudgetWalk(m, all)
			// Count steps where the space that sessions share is nearly gone.
			unmetBytes, _ := m.minimums.unmet(m.usage, func(pendingClass) bool { return true })
			if int64(m.limits.MaxPendingGlobal)-m.pendingBytes-int64(unmetBytes) < int64(m.limits.MaxPendingGlobal)/100 {
				pressure++
			}
			m.mu.Unlock()
			unlock()
			if failure != "" {
				t.Fatalf("seed %d step %d: %s", seed, step, failure)
			}
		}
		lock()
		for _, charge := range held {
			charge.session.releasePendingLocked(charge.class, charge.cost, charge.items)
		}
		unlock()
		if pressure < 500 {
			t.Fatalf("seed %d: %d steps without shared global space", seed, pressure)
		}
	}
}

// checkBudgetWalk checks the budget model of manager m and its sessions
// all, which the caller locks, and describes the first violation.
func checkBudgetWalk(m *Manager, all []*Session) string {
	var want classCharges
	wantBytes, wantItems := 0, 0
	for _, session := range all {
		if session.pendingCost > session.limits.MaxPendingPerSession || session.pendingItems > session.limits.MaxPendingItemsPerSession {
			return fmt.Sprintf("session pending %d/%d over its limit", session.pendingCost, session.pendingItems)
		}
		wantBytes += session.pendingCost
		wantItems += session.pendingItems
		for class := range pendingClassCount {
			cost, items := session.usage.cost[class], session.usage.items[class]
			if sessionReservedClass(pendingClass(class)) {
				cost, items = min(cost, session.minimums.cost[class]), min(items, session.minimums.items[class])
			}
			want.add(pendingClass(class), cost, items)
		}
	}
	if m.pendingBytes != int64(wantBytes) || m.pendingItems != int64(wantItems) || m.usage != want {
		return fmt.Sprintf("global ledger %d/%d %+v, sessions %d/%d %+v", m.pendingBytes, m.pendingItems, m.usage, wantBytes, wantItems, want)
	}
	if m.pendingBytes > int64(m.limits.MaxPendingGlobal) || m.pendingItems > int64(m.limits.MaxPendingItemsGlobal) {
		return fmt.Sprintf("global pending %d/%d over its limit", m.pendingBytes, m.pendingItems)
	}
	for index, session := range all {
		if !controlWithinReserve(session) {
			continue
		}
		for class := range pendingClassCount {
			if !sessionReservedClass(pendingClass(class)) {
				continue
			}
			unmetCost := max(0, session.minimums.cost[class]-session.usage.cost[class])
			unmetItems := max(0, session.minimums.items[class]-session.usage.items[class])
			room, roomItems := session.pendingRoomLocked(pendingClass(class))
			charge := session.chargeLocked(pendingClass(class), unmetCost, unmetItems)
			if room < unmetCost || roomItems < unmetItems || !m.fitsPendingLocked(charge) {
				unmetBytes, unmetGlobalItems := m.minimums.unmet(m.usage, sessionReservedClass)
				return fmt.Sprintf("session %d class %d cannot reserve its unmet minimum %d/%d (session room %d/%d, global free %d/%d, reserved unmet %d/%d, global usage %+v, sessions %+v %+v %+v)",
					index, class, unmetCost, unmetItems, room, roomItems,
					int64(m.limits.MaxPendingGlobal)-m.pendingBytes, int64(m.limits.MaxPendingItemsGlobal)-m.pendingItems,
					unmetBytes, unmetGlobalItems, m.usage, all[0].usage, all[1].usage, all[2].usage)
			}
		}
	}
	return ""
}

// TestManagerControlFloodKeepsOtherSessionReserves lets one session queue
// control charges until its session budget rejects them, as a client that
// sends rejected OPEN frames and never polls does. Another session must
// still reserve its control, handoff and backend input minimums.
func TestManagerControlFloodKeepsOtherSessionReserves(t *testing.T) {
	app := newHTTPTestApplicationWithConfig(t, time.Second, func(config *ManagerConfig) {
		config.BackendFactory = func(BackendOpenOptions) (Backend, error) { return nil, ErrClosed }
		config.Limits.MaxSessions = 3
		config.Limits.MaxPendingItemsGlobal = 2 * config.Limits.MaxPendingItemsPerSession
	}, nil)
	_, flooding, _ := createOwnerTestSession(t, app)
	_, flooding2, _ := createOwnerTestSession(t, app)
	_, honest, _ := createOwnerTestSession(t, app)
	for _, session := range []*Session{flooding, flooding2} {
		session.mu.Lock()
		for session.reservePendingLocked(FrameHeaderSize+queueItemCost, 1, pendingControl) {
		}
		session.mu.Unlock()
	}
	honest.mu.Lock()
	defer honest.mu.Unlock()
	for _, class := range []pendingClass{pendingControl, pendingHandoff, pendingBackendInput} {
		if !honest.reservePendingLocked(honest.minimums.cost[class], honest.minimums.items[class], class) {
			t.Fatalf("control floods of other sessions took the class %d minimum %d/%d",
				class, honest.minimums.cost[class], honest.minimums.items[class])
		}
	}
}
