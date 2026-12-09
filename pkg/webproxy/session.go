package webproxy

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"net"
	"sync"
	"time"

	"github.com/panjf2000/gnet/v2"
	"github.com/zeebo/xxh3"
)

type pendingClass uint8

const (
	pendingUplink pendingClass = iota
	pendingDownlink
	pendingControl
	pendingHandoff
	pendingBackendInput
)

type uplinkApplicationReservation interface {
	transferApplicationLocked(cost, items int) bool
}

type sessionOptions struct {
	profile               Profile
	carrier               CarrierMode
	downFrameBytes        int
	fairDown              bool
	padFirstFrames        bool
	clientIP              string
	backendNet            string
	backend               string
	limits                Limits
	timeouts              Timeouts
	dialBackend           BackendDialContextFunc
	backendFactory        BackendFactory
	owner                 gnet.EventLoop
	budget                func(int, int, pendingClass) bool
	manager               *Manager
	onFinished            func(*Session, sessionCloseReason)
	onCarrierRetry        func(carrierOperation)
	onBackpressure        func(carrierOperation)
	acquireStream         func() bool
	onBackendDialFinished func()
	onStreamFinished      func()
}

type streamState struct {
	backend           *backendStream
	receiveWindow     uint32
	sendCredit        uint64
	pendingWriteBytes int
	pendingWriteCost  int
	pendingWriteItems int
	writes            [][]byte
	writeNotify       chan struct{}
	creditNotify      chan struct{}
	writeOffset       int
}

type streamSnapshot struct {
	receiveWindow uint32
	sendCredit    uint64
	live          bool
	used          bool
}

type queuedFrame struct {
	encoded   []byte
	frameType FrameType
	streamID  uint32
	cost      int
}

type downBatch struct {
	body  []byte
	cost  int
	items int
}

type carrierLane struct {
	closeOrigin     string // protected by Session.mu, retained through lease release
	pendingFrames   []queuedFrame
	pendingWindows  map[uint32]int
	unacked         []byte
	unackedCost     int
	unackedItems    int
	unackedBase     uint64
	unackedOwner    *carrierBatchOwnership
	downCursor      uint64
	fairAfter       uint32 // fair scheduling starts after this stream ID
	unackedPadded   bool   // the unacked batch ends with one PAD frame
	lastUpSequence  uint64
	lastUpDigest    [16]byte
	upHistory       [httpUpWindow]upCommit
	upActive        bool
	downActive      bool
	websocketActive bool
	superseded      chan struct{}
	downSlot        chan struct{}
	notify          chan struct{}
}

func newCarrierLane() *carrierLane {
	lane := &carrierLane{
		pendingWindows: make(map[uint32]int),
		downSlot:       make(chan struct{}, 1),
		notify:         make(chan struct{}),
	}
	lane.downSlot <- struct{}{}
	return lane
}

// Session is one authenticated HTTPS carrier session. The serialized carrier
// permits one uplink and downlink. The lanes carrier permits one pair per lane.
type Session struct {
	token          sessionBearer // immutable after manager publication
	diagnostic     *bridgeDiagnosticState
	profile        Profile
	carrier        CarrierMode
	downFrameBytes int // 0 keeps the default DATA frame sizes
	fairDown       bool
	padBatches     int // remaining new downlink batches that get a PAD frame
	clientIP       string
	backendNet     string
	backend        string
	limits         Limits
	timeouts       Timeouts
	dialBackend    BackendDialContextFunc
	backendFactory BackendFactory
	owner          gnet.EventLoop
	ownerStopped   bool
	pumpQueued     bool
	pumpPending    []*backendStream
	pumpDirty      bool
	budget         func(int, int, pendingClass) bool
	manager        *Manager

	mu                sync.Mutex
	streams           map[uint32]*streamState
	backends          map[*backendStream]struct{}
	usedStreams       streamIDHistory
	tombstones        boundedSet[uint32]
	carrierLanes      map[uint32]*carrierLane
	websocketActive   bool
	httpUpLanes       map[uint32]*httpUpLane
	httpUpDiscards    int
	httpApplication   httpApplicationPool
	carrierOwnedCost  int
	carrierOwnedItems int
	// carrierDown counts the downlink batches inside carrierOwned.
	carrierDownCost  int
	carrierDownItems int
	pendingCost      int
	pendingItems     int
	// upCost and upItems count the uplink share of pendingCost and
	// pendingItems: carrier input, its backend writes, backend input
	// buffers, and stream history. The rest belongs to the downlink and
	// control. Each direction leaves the other one maximum batch.
	upCost         int
	upItems        int
	closed         bool
	closeReason    sessionCloseReason
	lastActivity   time.Time
	budgetNotify   chan struct{}
	budgetWaiting  bool // a waiter holds budgetNotify
	done           chan struct{}
	finishNotified chan struct{}
	finishOnce     sync.Once
	backendWG      sync.WaitGroup

	onFinished            func(*Session, sessionCloseReason)
	onCarrierRetry        func(carrierOperation)
	onBackpressure        func(carrierOperation)
	acquireStream         func() bool
	onBackendDialFinished func()
	onStreamFinished      func()
}

// WebSocketLaneLease owns one WebSocket-lanes attachment. Its identity keeps
// stale cleanup from affecting a later attachment that reuses the same ID.
type WebSocketLaneLease struct {
	session     *Session
	laneID      uint32
	lane        *carrierLane
	releaseOnce sync.Once
}

// webSocketInputReservation charges one decoder-owned or worker-queued
// WebSocket message against the same bounded session and manager budgets used
// by carrier and backend queues.
type webSocketInputReservation struct {
	// Session.mu protects all reservation fields, including application transfer.
	session                     *Session
	cost, items                 int
	size, copyCost              int
	applyCost, applyItems       int
	coalesced, sealed, released bool
}

func newSession(options sessionOptions) *Session {
	carrier := options.carrier
	if carrier == "" {
		carrier = CarrierHTTPS
	}
	// Fair scheduling applies only to the multiplexed WebSocket. Its messages
	// are delivered whole, so it also caps each DATA frame at one message.
	fairDown := options.fairDown && carrier == CarrierWebSocket
	downFrameBytes := options.downFrameBytes
	if limit := options.limits.fairMessageBytes(); fairDown && limit > FrameHeaderSize &&
		(downFrameBytes == 0 || downFrameBytes > limit) {
		downFrameBytes = limit
	}
	padBatches := 0
	if options.padFirstFrames && !carrier.usesLanes() {
		padBatches = padDownlinkBatches
	}
	carrierLanes := make(map[uint32]*carrierLane)
	if carrier != CarrierWebSocketLanes {
		carrierLanes[0] = newCarrierLane()
	}
	session := &Session{
		profile:               options.profile,
		carrier:               carrier,
		downFrameBytes:        downFrameBytes,
		fairDown:              fairDown,
		padBatches:            padBatches,
		clientIP:              options.clientIP,
		backendNet:            options.backendNet,
		backend:               options.backend,
		limits:                options.limits,
		timeouts:              options.timeouts,
		dialBackend:           options.dialBackend,
		backendFactory:        options.backendFactory,
		owner:                 options.owner,
		budget:                options.budget,
		manager:               options.manager,
		streams:               make(map[uint32]*streamState),
		backends:              make(map[*backendStream]struct{}),
		tombstones:            newBoundedSet[uint32](options.limits.MaxClosedStreamIDs),
		carrierLanes:          carrierLanes,
		lastActivity:          time.Now(),
		budgetNotify:          make(chan struct{}),
		done:                  make(chan struct{}),
		finishNotified:        make(chan struct{}),
		onFinished:            options.onFinished,
		onCarrierRetry:        options.onCarrierRetry,
		onBackpressure:        options.onBackpressure,
		acquireStream:         options.acquireStream,
		onBackendDialFinished: options.onBackendDialFinished,
		onStreamFinished:      options.onStreamFinished,
	}
	return session
}

// Profile returns the immutable WEB credential associated with the session.
func (s *Session) Profile() Profile { return s.profile }

// CarrierMode returns the immutable transport selected for this session.
func (s *Session) CarrierMode() CarrierMode { return s.carrier }

func (s *Session) doneChannel() <-chan struct{} { return s.done }

func (s *Session) webSocketInputPayloadBound(size int) int {
	return min(size, s.limits.MaxBodyBytes, maxWebSocketMessageBytes)
}

func (s *Session) webSocketInputCharges(size int) (cost, items, copyCost, applyCost int) {
	return webSocketInputCharges(s.limits, size)
}

func (s *Session) reserveWebSocketInput(size int) (*webSocketInputReservation, bool) {
	maxOwned := 2 * min(s.limits.MaxBodyBytes, maxWebSocketMessageBytes)
	if size < 0 || size > maxOwned {
		return nil, false
	}
	cost, items, copyCost, applyCost := s.webSocketInputCharges(size)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || !s.reservePendingLocked(cost, items, pendingUplink) {
		return nil, false
	}
	s.carrierOwnedCost += cost
	s.carrierOwnedItems += items
	return &webSocketInputReservation{session: s, cost: cost, items: items, size: size,
		copyCost: copyCost, applyCost: applyCost, applyItems: items - 1}, true
}

func (r *webSocketInputReservation) resize(size int) bool {
	if r == nil || r.session == nil {
		return false
	}
	// A chunked message is coalesced by the uplink worker. The payload,
	// linked fragment metadata, and contiguous body coexist only during that
	// ownership transfer.
	maxOwned := 3 * min(r.session.limits.MaxBodyBytes, maxWebSocketMessageBytes)
	if size < 0 || size > maxOwned {
		return false
	}
	r.session.mu.Lock()
	defer r.session.mu.Unlock()
	if r.released || r.coalesced || r.sealed || r.session.closed {
		return false
	}
	newCost, newItems, copyCost, applyCost := r.session.webSocketInputCharges(size)
	delta, deltaItems := newCost-r.cost, newItems-r.items
	if delta > 0 && !r.session.reservePendingLocked(delta, deltaItems, pendingUplink) {
		return false
	}
	if delta < 0 {
		r.session.releaseUpPendingLocked(-delta, -deltaItems)
	}
	r.session.carrierOwnedCost += delta
	r.session.carrierOwnedItems += deltaItems
	r.cost, r.items, r.size = newCost, newItems, size
	r.copyCost, r.applyCost, r.applyItems = copyCost, applyCost, newItems-1
	return true
}

func (r *webSocketInputReservation) sealApplication(cost, items int) bool {
	r.session.mu.Lock()
	defer r.session.mu.Unlock()
	if r.released || r.sealed || r.session.closed || cost > r.applyCost || items > r.applyItems {
		return false
	}
	unusedCost, unusedItems := r.applyCost-cost, r.applyItems-items
	r.session.carrierOwnedCost -= unusedCost
	r.session.carrierOwnedItems -= unusedItems
	r.session.releaseUpPendingLocked(unusedCost, unusedItems)
	r.cost -= unusedCost
	r.items -= unusedItems
	r.applyCost, r.applyItems, r.sealed = cost, items, true
	return true
}

// consumeCopy moves prepaid coalescing capacity to actual contiguous storage.
// It must succeed without requiring capacity that queued messages could own.
func (r *webSocketInputReservation) consumeCopy(size int) bool {
	if r == nil || r.session == nil {
		return false
	}
	r.session.mu.Lock()
	defer r.session.mu.Unlock()
	if r.released || r.coalesced || r.session.closed || size < 0 || size > r.copyCost {
		return false
	}
	r.size += size
	r.copyCost -= size
	r.coalesced = true
	return true
}

// processUp uses the digest of body, which the caller owns and computes once
// for all backpressure retries of the same message.
func (r *webSocketInputReservation) processUp(sequence uint64, body []byte, lane *WebSocketLaneLease, digest [16]byte) (uint64, error) {
	if r == nil || r.session == nil {
		return 0, ErrClosed
	}
	if lane != nil {
		if lane.session != r.session || lane.lane == nil {
			return 0, ErrClosed
		}
		return r.session.processUpWithDigest(lane.laneID, sequence, body, true, lane.lane, r, digest)
	}
	if r.session.carrier.usesLanes() {
		return 0, ErrProtocol
	}
	return r.session.processUpWithDigest(0, sequence, body, false, nil, r, digest)
}

func (r *webSocketInputReservation) transferApplicationLocked(cost, items int) bool {
	if r.released || cost > r.applyCost || items > r.applyItems {
		return false
	}
	s := r.session
	s.carrierOwnedCost -= r.applyCost
	s.carrierOwnedItems -= r.applyItems
	s.releaseUpPendingQuietLocked(r.applyCost-cost, r.applyItems-items)
	r.cost -= r.applyCost
	r.items -= r.applyItems
	r.applyCost, r.applyItems = 0, 0
	return true
}

func (r *webSocketInputReservation) Release() {
	if r == nil || r.session == nil {
		return
	}
	r.session.mu.Lock()
	defer r.session.mu.Unlock()
	if r.released {
		return
	}
	r.released = true
	r.session.carrierOwnedCost -= r.cost
	r.session.carrierOwnedItems -= r.items
	r.session.releaseUpPendingLocked(r.cost, r.items)
	r.cost = 0
	r.items = 0
}

// AcquireWebSocket reserves the single multiplexed WebSocket for this session.
func (s *Session) AcquireWebSocket() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.carrier != CarrierWebSocket || s.websocketActive {
		return false
	}
	s.websocketActive = true
	return true
}

// AcquireWebSocketLane reserves one nonzero stream lane for a WebSocket.
func (s *Session) AcquireWebSocketLane(laneID uint32) *WebSocketLaneLease {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.carrier != CarrierWebSocketLanes || laneID == 0 || laneID > MaxStreamID {
		return nil
	}
	if s.usedStreams.Contains(laneID) {
		return nil
	}
	lane := s.carrierLanes[laneID]
	if lane == nil {
		if len(s.carrierLanes) >= s.limits.MaxStreamsPerSession {
			return nil
		}
		lane = newCarrierLane()
		s.carrierLanes[laneID] = lane
	}
	if lane.websocketActive {
		return nil
	}
	lane.websocketActive = true
	s.lastActivity = time.Now()
	return &WebSocketLaneLease{session: s, laneID: laneID, lane: lane}
}

// ProcessUp applies one uplink message through this acquired lane.
func (l *WebSocketLaneLease) ProcessUp(sequence uint64, body []byte) (uint64, error) {
	if l == nil || l.session == nil || l.lane == nil {
		return 0, ErrClosed
	}
	return l.session.processUp(l.laneID, sequence, body, true, l.lane, nil)
}

// Poll acknowledges and polls downlink through this acquired lane.
func (l *WebSocketLaneLease) Poll(
	ctx context.Context,
	cursor uint64,
) ([]byte, uint64, bool, error) {
	body, next, closed, pollLease, err := l.PollCarrier(ctx, cursor)
	pollLease.Release()
	return body, next, closed, err
}

// PollCarrier retains the downlink claim until the caller releases it. The
// caller owns the returned body and can change it.
func (l *WebSocketLaneLease) PollCarrier(
	ctx context.Context,
	cursor uint64,
) ([]byte, uint64, bool, *PollLease, error) {
	body, next, closed, lease, err := l.pollCarrierShared(ctx, cursor)
	return bytes.Clone(body), next, closed, lease, err
}

// pollCarrierShared returns the immutable shared batch; see Session.pollCarrierShared.
func (l *WebSocketLaneLease) pollCarrierShared(
	ctx context.Context,
	cursor uint64,
) ([]byte, uint64, bool, *PollLease, error) {
	if l == nil || l.session == nil || l.lane == nil {
		return nil, cursor, false, nil, ErrClosed
	}
	return l.session.pollCarrier(ctx, l.laneID, cursor, true, l.lane)
}

// Release idempotently detaches this lane and closes only its backend stream.
func (l *WebSocketLaneLease) Release() {
	if l == nil || l.session == nil || l.lane == nil {
		return
	}
	l.releaseOnce.Do(func() {
		l.session.mu.Lock()
		backend := l.session.releaseWebSocketLaneLocked(l.laneID, l.lane)
		l.session.mu.Unlock()
		if backend != nil {
			requestBackendCloses([]*backendStream{backend})
		}
	})
}

func (s *Session) releaseWebSocketLaneLocked(laneID uint32, expected *carrierLane) *backendStream {
	if s.carrier != CarrierWebSocketLanes || expected == nil || s.carrierLanes[laneID] != expected {
		return nil
	}
	lane := expected
	lane.websocketActive = false
	var backend *backendStream
	if state := s.streams[laneID]; state != nil {
		s.releaseStreamWritesLocked(state)
		state.backend.cancelContext()
		delete(s.streams, laneID)
		s.rememberClosedLocked(laneID)
		backend = state.backend
	}
	s.releaseCarrierLaneLocked(laneID)
	s.lastActivity = time.Now()
	return backend
}

// ProcessUp applies the next serialized uplink batch or acknowledges a
// byte-identical retry of the last committed sequence.
func (s *Session) ProcessUp(sequence uint64, body []byte) (uint64, error) {
	if s.carrier.usesLanes() {
		return 0, ErrProtocol
	}
	return s.processUp(0, sequence, body, false, nil, nil)
}

// ProcessUpLane applies one uplink batch to an independent stream lane.
func (s *Session) ProcessUpLane(laneID uint32, sequence uint64, body []byte) (uint64, error) {
	if s.carrier != CarrierHTTPSLanes || laneID > MaxStreamID {
		return 0, ErrProtocol
	}
	return s.processUp(laneID, sequence, body, true, nil, nil)
}

func (s *Session) processUp(
	laneID uint32,
	sequence uint64,
	body []byte,
	lanes bool,
	expected *carrierLane,
	prepaid uplinkApplicationReservation,
) (uint64, error) {
	return s.processUpWithDigest(laneID, sequence, body, lanes, expected, prepaid, xxh3.Hash128(body).Bytes())
}

// processUpWithDigest reuses the digest of a body owned by the caller until
// this call returns. Each received retry must still hash its own body.
func (s *Session) processUpWithDigest(
	laneID uint32,
	sequence uint64,
	body []byte,
	lanes bool,
	expected *carrierLane,
	prepaid uplinkApplicationReservation,
	digest [16]byte,
) (uint64, error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return 0, ErrClosed
	}
	lane := s.carrierLanes[laneID]
	if expected != nil && lane != expected {
		s.mu.Unlock()
		return 0, ErrClosed
	}
	s.lastActivity = time.Now()
	if sequence == 0 || len(body) > s.limits.MaxBodyBytes {
		backends := s.laneProtocolFailureLocked(laneID, expected)
		s.mu.Unlock()
		requestBackendCloses(backends)
		return 0, ErrProtocol
	}
	if lane == nil {
		if !lanes || laneID == 0 || !batchStartsWithOpen(body, laneID) {
			s.mu.Unlock()
			frames, err := parseUplinkBatch(body, laneID, lanes)
			if lanes && err == nil && onlyLateLaneFrames(frames) {
				s.recordCarrierRetry(carrierOperationUplink)
				return sequence, nil
			}
			s.laneProtocolFailure(laneID, expected)
			return 0, ErrProtocol
		}
		lane = newCarrierLane()
		s.carrierLanes[laneID] = lane
	}
	if sequence == lane.lastUpSequence {
		matches := bytes.Equal(digest[:], lane.lastUpDigest[:])
		s.mu.Unlock()
		if !matches {
			s.laneProtocolFailure(laneID, expected)
			return 0, ErrProtocol
		}
		s.recordCarrierRetry(carrierOperationUplink)
		return sequence, nil
	}
	if sequence != lane.lastUpSequence+1 {
		backends := s.laneProtocolFailureLocked(laneID, expected)
		s.mu.Unlock()
		requestBackendCloses(backends)
		return 0, ErrProtocol
	}
	if lane.upActive {
		s.mu.Unlock()
		s.recordBackpressure(carrierOperationUplink)
		return 0, ErrBackpressure
	}
	lane.upActive = true
	s.mu.Unlock()

	frames, parseErr := parseUplinkBatch(body, laneID, lanes)

	s.mu.Lock()
	if current := s.carrierLanes[laneID]; current != lane {
		s.mu.Unlock()
		return 0, ErrClosed
	}
	lane.upActive = false
	if s.closed {
		s.mu.Unlock()
		return 0, ErrClosed
	}
	if parseErr != nil || !s.validateBatchLocked(frames) {
		backends := s.laneProtocolFailureLocked(laneID, expected)
		s.mu.Unlock()
		requestBackendCloses(backends)
		return 0, ErrProtocol
	}
	// Stream-ID history keeps its chunks until the session closes. closeLocked
	// releases this charge because it is not part of the retained storage.
	historyCost := s.usedStreams.chargedGrowth(frames)
	if !s.reservePendingLocked(historyCost, 0, pendingUplink) {
		s.mu.Unlock()
		s.recordBackpressure(carrierOperationUplink)
		return 0, ErrBackpressure
	}
	reservedCost, reservedItems, ok := s.backendWriteReservationLocked(frames)
	if ok && prepaid != nil {
		ok = prepaid.transferApplicationLocked(reservedCost, reservedItems)
	} else if ok && (reservedCost != 0 || reservedItems != 0) {
		ok = s.reservePendingLocked(reservedCost, reservedItems, pendingUplink)
	}
	if !ok {
		s.releaseUpPendingLocked(historyCost, 0)
		s.mu.Unlock()
		s.recordBackpressure(carrierOperationUplink)
		return 0, ErrBackpressure
	}
	opened, closed, unusedCost, unusedItems, applied := s.applyBatchLocked(
		frames,
		reservedCost,
		reservedItems,
	)
	if unusedCost != 0 || unusedItems != 0 {
		s.releaseUplinkPendingLocked(unusedCost, unusedItems)
	}
	s.backendWG.Add(len(opened))
	if applied {
		lane.lastUpSequence = sequence
		lane.lastUpDigest = digest
		lane.upHistory[sequence%httpUpWindow] = upCommit{sequence: sequence, digest: digest}
		if conveyor := s.httpUpLanes[laneID]; conveyor != nil {
			s.releaseHTTPUpEscrowLocked(laneID, conveyor)
		}
	}
	s.mu.Unlock()

	requestBackendCloses(closed)
	for _, backend := range opened {
		if s.backendFactory == nil {
			go s.runBackend(backend)
		}
	}
	if s.backendFactory != nil {
		s.scheduleBackendPump()
	}
	if !applied {
		s.closeWithReason(sessionCloseResource)
		return 0, ErrClosed
	}
	return sequence, nil
}

func parseUplinkBatch(body []byte, laneID uint32, lanes bool) ([]Frame, error) {
	frames, err := ParseBatch(body)
	if err != nil {
		return nil, err
	}
	for _, frame := range frames {
		if lanes && frame.StreamID != laneID {
			return nil, ErrInvalidFrame
		}
		if err := ValidateClientFrame(frame); err != nil {
			return nil, err
		}
	}
	return frames, nil
}

func batchStartsWithOpen(body []byte, laneID uint32) bool {
	return len(body) >= FrameHeaderSize && FrameType(body[0]) == FrameOpen &&
		uint32(body[1])<<16|uint32(body[2])<<8|uint32(body[3]) == laneID
}

func onlyLateLaneFrames(frames []Frame) bool {
	if len(frames) == 0 {
		return false
	}
	for _, frame := range frames {
		if frame.Type != FrameData && frame.Type != FrameWindow && frame.Type != FrameClose {
			return false
		}
	}
	return true
}

// PollLease keeps one completed carrier response as the active downlink poll
// until the HTTP layer has drained that response. A newer poll supersedes it.
type PollLease struct {
	session   *Session
	lane      *carrierLane
	claim     chan struct{}
	ownsSlot  bool
	once      sync.Once
	bodyOwner *carrierBatchOwnership
	// fresh marks a lease whose body is a new batch rather than a replay.
	// Only a fresh batch can grow into a streamed response.
	fresh bool
}

// Replay storage and its serialized response share the established logical
// batch charge. A response still owns that charge after replay is discarded.
// Session.mu protects both the references and the carrier-owned ledger.
type carrierBatchOwnership struct {
	session     *Session
	cost, items int
	refs        int
}

func (o *carrierBatchOwnership) releaseLocked() {
	if o == nil {
		return
	}
	if o.refs <= 0 {
		panic("invalid WEB carrier batch ownership release")
	}
	o.refs--
	if o.refs == 0 {
		o.session.carrierOwnedCost -= o.cost
		o.session.carrierOwnedItems -= o.items
		o.session.carrierDownCost -= o.cost
		o.session.carrierDownItems -= o.items
		o.session.releasePendingLocked(o.cost, o.items)
	}
}

func (l *PollLease) retainBodyLocked() {
	l.bodyOwner = l.lane.unackedOwner
	l.bodyOwner.refs++
}

// Superseded reports whether a newer downlink poll replaced this response.
func (l *PollLease) Superseded() bool {
	if l == nil || l.claim == nil {
		return false
	}
	select {
	case <-l.claim:
		return true
	default:
		return false
	}
}

// Release ends this response's claim if it is still the newest poll.
func (l *PollLease) Release() {
	if l == nil || l.session == nil || l.claim == nil {
		return
	}
	l.session.mu.Lock()
	l.releaseLocked()
	l.session.mu.Unlock()
}

// releaseLocked ends this lease while the caller holds the session mutex.
func (l *PollLease) releaseLocked() {
	if l == nil || l.session == nil || l.claim == nil {
		return
	}
	l.once.Do(func() {
		l.bodyOwner.releaseLocked()
		l.bodyOwner = nil
		if l.lane.superseded == l.claim {
			l.lane.downActive = false
			l.lane.superseded = nil
		}
		if l.ownsSlot {
			l.lane.downSlot <- struct{}{}
			l.ownsSlot = false
		}
	})
}

// Poll acknowledges cursor, replays any unacknowledged batch, or waits for the
// next batch. Direct callers release the response claim before Poll returns.
func (s *Session) Poll(ctx context.Context, cursor uint64) ([]byte, uint64, error) {
	body, next, lease, err := s.PollCarrier(ctx, cursor)
	lease.Release()
	return body, next, err
}

// PollLane acknowledges and polls one independent stream lane.
func (s *Session) PollLane(ctx context.Context, laneID uint32, cursor uint64) ([]byte, uint64, bool, error) {
	body, next, closed, lease, err := s.PollCarrierLane(ctx, laneID, cursor)
	lease.Release()
	return body, next, closed, err
}

// PollCarrier retains the newest-poll claim until the returned lease is
// released by the carrier after its HTTP response drains. The caller owns the
// returned body and can change it.
func (s *Session) PollCarrier(ctx context.Context, cursor uint64) ([]byte, uint64, *PollLease, error) {
	body, next, lease, err := s.pollCarrierShared(ctx, cursor)
	return bytes.Clone(body), next, lease, err
}

// pollCarrierShared returns the retained replay batch itself. The caller must
// not change it. A new batch is allocated for every take, and nothing writes
// to a batch after takeDownBatchLocked returns it.
func (s *Session) pollCarrierShared(ctx context.Context, cursor uint64) ([]byte, uint64, *PollLease, error) {
	if s.carrier.usesLanes() {
		return nil, cursor, nil, ErrProtocol
	}
	body, next, _, lease, err := s.pollCarrier(ctx, 0, cursor, false, nil)
	return body, next, lease, err
}

// PollCarrierLane retains the per-lane response claim until HTTP drains it.
// The caller owns the returned body and can change it.
func (s *Session) PollCarrierLane(
	ctx context.Context,
	laneID uint32,
	cursor uint64,
) ([]byte, uint64, bool, *PollLease, error) {
	body, next, closed, lease, err := s.pollCarrierLaneShared(ctx, laneID, cursor)
	return bytes.Clone(body), next, closed, lease, err
}

// pollCarrierLaneShared is PollCarrierLane with the immutable shared batch.
func (s *Session) pollCarrierLaneShared(
	ctx context.Context,
	laneID uint32,
	cursor uint64,
) ([]byte, uint64, bool, *PollLease, error) {
	if s.carrier != CarrierHTTPSLanes || laneID > MaxStreamID {
		return nil, cursor, false, nil, ErrProtocol
	}
	return s.pollCarrier(ctx, laneID, cursor, true, nil)
}

func (s *Session) pollCarrier(
	ctx context.Context,
	laneID uint32,
	cursor uint64,
	lanes bool,
	expected *carrierLane,
) ([]byte, uint64, bool, *PollLease, error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, cursor, false, nil, ErrClosed
	}
	lane := s.carrierLanes[laneID]
	if expected != nil && lane != expected {
		s.mu.Unlock()
		return nil, cursor, false, nil, ErrClosed
	}
	if lane == nil {
		closed := lanes && s.usedStreams.Contains(laneID)
		if !closed {
			backends := s.laneProtocolFailureLocked(laneID, expected)
			s.mu.Unlock()
			requestBackendCloses(backends)
			return nil, cursor, false, nil, ErrProtocol
		}
		s.mu.Unlock()
		return nil, cursor, true, nil, nil
	}
	s.lastActivity = time.Now()
	// Claim newest-poll ownership before cursor replay. Otherwise every
	// concurrent old-cursor request can bypass downActive and independently
	// materialize the same replay response.
	if lane.downActive && lane.superseded != nil {
		close(lane.superseded)
	}
	mine := make(chan struct{})
	lane.superseded = mine
	lane.downActive = true
	lease := &PollLease{session: s, lane: lane, claim: mine}
	s.mu.Unlock()

	// Only the lease holding downSlot may materialize or wait on a carrier
	// response. A newer poll claims ownership immediately, but it cannot replay
	// an unacknowledged batch until the superseded response has drained and
	// released this slot.
	select {
	case <-lane.downSlot:
		lease.ownsSlot = true
	case <-ctx.Done():
		lease.Release()
		return nil, cursor, false, nil, ctx.Err()
	case <-mine:
		lease.Release()
		return nil, cursor, false, nil, nil
	case <-s.done:
		lease.Release()
		return nil, cursor, false, nil, ErrClosed
	}

	s.mu.Lock()
	if lane.superseded != mine {
		lease.releaseLocked()
		s.mu.Unlock()
		return nil, cursor, false, nil, nil
	}
	if s.closed {
		lease.releaseLocked()
		s.mu.Unlock()
		return nil, cursor, false, nil, ErrClosed
	}
	if s.carrierLanes[laneID] != lane {
		lease.releaseLocked()
		s.mu.Unlock()
		return nil, cursor, lanes, nil, nil
	}
	timer := time.NewTimer(s.timeouts.LongPoll)
	defer timer.Stop()
	if len(lane.unacked) != 0 {
		if cursor == lane.unackedBase {
			body := lane.unacked
			lease.retainBodyLocked()
			next := lane.downCursor
			s.mu.Unlock()
			s.recordCarrierRetry(carrierOperationDownlink)
			return body, next, false, lease, nil
		}
		if cursor != lane.downCursor {
			backends := s.laneProtocolFailureLocked(laneID, expected)
			lease.releaseLocked()
			s.mu.Unlock()
			requestBackendCloses(backends)
			return nil, cursor, false, nil, ErrProtocol
		}
		lane.unackedOwner.releaseLocked()
		lane.unackedOwner = nil
		lane.unacked = nil
		lane.unackedCost = 0
		lane.unackedItems = 0
	} else if cursor != lane.downCursor {
		backends := s.laneProtocolFailureLocked(laneID, expected)
		lease.releaseLocked()
		s.mu.Unlock()
		requestBackendCloses(backends)
		return nil, cursor, false, nil, ErrProtocol
	}

	for {
		if lane.superseded != mine {
			lease.releaseLocked()
			s.mu.Unlock()
			return nil, cursor, false, nil, nil
		}
		if len(lane.pendingFrames) != 0 {
			if lane.downCursor == math.MaxUint64 {
				backends := s.laneProtocolFailureLocked(laneID, expected)
				lease.releaseLocked()
				s.mu.Unlock()
				requestBackendCloses(backends)
				return nil, cursor, false, nil, ErrProtocol
			}
			var batch downBatch
			if s.fairDown {
				batch = s.takeFairDownBatchLocked(lane, s.limits.fairMessageBytes())
			} else {
				batch = s.takeDownBatchLocked(lane)
			}
			lane.unackedPadded = s.padDownBatchLocked(&batch)
			lane.downCursor++
			lane.unackedBase = cursor
			lane.unacked = batch.body
			lane.unackedCost = batch.cost
			lane.unackedItems = batch.items
			lane.unackedOwner = &carrierBatchOwnership{session: s, cost: batch.cost, items: batch.items, refs: 1}
			s.carrierOwnedCost += batch.cost
			s.carrierOwnedItems += batch.items
			s.carrierDownCost += batch.cost
			s.carrierDownItems += batch.items
			next := lane.downCursor
			body := batch.body
			lease.retainBodyLocked()
			lease.fresh = true
			s.mu.Unlock()
			return body, next, false, lease, nil
		}
		if lanes && laneID != 0 && s.streams[laneID] == nil && s.tombstones.Contains(laneID) {
			lease.releaseLocked()
			s.mu.Unlock()
			return nil, cursor, true, nil, nil
		}
		if s.closed {
			lease.releaseLocked()
			s.mu.Unlock()
			return nil, cursor, false, nil, ErrClosed
		}
		pollNotify := lane.notify
		s.mu.Unlock()

		select {
		case <-ctx.Done():
			s.mu.Lock()
			lease.releaseLocked()
			s.mu.Unlock()
			return nil, cursor, false, nil, ctx.Err()
		case <-mine:
			s.mu.Lock()
			lease.releaseLocked()
			s.mu.Unlock()
			return nil, cursor, false, nil, nil
		case <-s.done:
			lease.Release()
			return nil, cursor, false, nil, ErrClosed
		case <-timer.C:
			s.mu.Lock()
			if lane.superseded != mine {
				lease.releaseLocked()
				s.mu.Unlock()
				return nil, cursor, false, nil, nil
			}
			if s.carrierLanes[laneID] != lane {
				lease.releaseLocked()
				s.mu.Unlock()
				return nil, cursor, lanes, nil, nil
			}
			if len(lane.pendingFrames) != 0 {
				continue
			}
			if lanes && laneID != 0 && s.streams[laneID] == nil && s.tombstones.Contains(laneID) {
				lease.releaseLocked()
				s.mu.Unlock()
				return nil, cursor, true, nil, nil
			}
			s.lastActivity = time.Now()
			s.mu.Unlock()
			return nil, cursor, false, lease, nil
		case <-pollNotify:
			s.mu.Lock()
		}
	}
}

// LastActivity returns the last carrier activity used for reconnect expiry.
func (s *Session) LastActivity() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastActivity
}

// Close aborts all logical streams and wakes parked carrier operations.
func (s *Session) Close() {
	s.closeWithReason(sessionCloseClient)
}

func (s *Session) closeWithReason(reason sessionCloseReason) {
	s.mu.Lock()
	backends := s.closeLocked(reason)
	s.mu.Unlock()
	requestBackendCloses(backends)
}

func (s *Session) wait() {
	<-s.finishNotified
}

func (s *Session) validateBatchLocked(frames []Frame) bool {
	// Simulate only streams touched by this batch. Closed entries stay in the
	// overlay so later frames cannot fall back to the original live state.
	changed := make(map[uint32]streamSnapshot)
	for _, frame := range frames {
		if frame.StreamID == 0 {
			// The bridge can pad any uplink batch. Padding is discarded.
			if frame.Type != FramePong && frame.Type != FramePad {
				return false
			}
			continue
		}
		state, overridden := changed[frame.StreamID]
		if !overridden {
			state.used = s.usedStreams.Contains(frame.StreamID)
			if current := s.streams[frame.StreamID]; current != nil {
				state.receiveWindow = current.receiveWindow
				state.sendCredit = current.sendCredit
				state.live = true
			}
		}
		switch frame.Type {
		case FrameOpen:
			if state.live || state.used {
				return false
			}
			state = streamSnapshot{
				receiveWindow: InitialStreamWindow,
				sendCredit:    InitialStreamWindow,
				live:          true,
				used:          true,
			}
		case FrameData:
			if !state.live {
				if state.used {
					continue
				}
				return false
			}
			if uint32(len(frame.Payload)) > state.receiveWindow {
				return false
			}
			state.receiveWindow -= uint32(len(frame.Payload))
		case FrameWindow:
			if !state.live {
				if state.used {
					continue
				}
				return false
			}
			delta, _ := WindowDelta(frame.Payload)
			state.sendCredit = min(uint64(math.MaxUint32), state.sendCredit+uint64(delta))
		case FrameClose:
			if !state.live {
				if state.used {
					continue
				}
				return false
			}
			state.live = false
		default:
			return false
		}
		changed[frame.StreamID] = state
	}
	return true
}

func (s *Session) backendWriteReservationLocked(frames []Frame) (int, int, bool) {
	var changed map[uint32]bool
	cost := 0
	items := 0
	for _, frame := range frames {
		if frame.StreamID == 0 {
			continue
		}
		switch frame.Type {
		case FrameOpen, FrameClose:
			if changed == nil {
				changed = make(map[uint32]bool)
			}
			changed[frame.StreamID] = frame.Type == FrameOpen
		case FrameData:
			live, overridden := changed[frame.StreamID]
			if !overridden {
				live = s.streams[frame.StreamID] != nil
			}
			if !live {
				continue
			}
			itemCost, ok := checkedAddInt(len(frame.Payload), queueItemCost)
			if !ok {
				return 0, 0, false
			}
			cost, ok = checkedAddInt(cost, itemCost)
			if !ok || items == math.MaxInt {
				return 0, 0, false
			}
			items++
		}
	}
	return cost, items, true
}

func (s *Session) applyBatchLocked(frames []Frame, reservedCost, reservedItems int) (
	opened []*backendStream,
	closed []*backendStream,
	unusedCost int,
	unusedItems int,
	applied bool,
) {
	unusedCost = reservedCost
	unusedItems = reservedItems
	for _, frame := range frames {
		if frame.StreamID == 0 {
			continue
		}
		state := s.streams[frame.StreamID]
		wasUsed := s.usedStreams.Contains(frame.StreamID)
		switch frame.Type {
		case FrameOpen:
			s.usedStreams.Add(frame.StreamID)
			if len(s.streams) >= s.limits.MaxStreamsPerSession ||
				(s.acquireStream != nil && !s.acquireStream()) {
				s.noteLaneCloseLocked(frame.StreamID, "stream_limit")
				s.rememberClosedLocked(frame.StreamID)
				if !s.queueFrameLocked(FrameClose, frame.StreamID, nil) {
					return opened, closed, unusedCost, unusedItems, false
				}
				continue
			}
			backend := newBackendStream(s, frame.StreamID)
			state = &streamState{
				backend:       backend,
				receiveWindow: InitialStreamWindow,
				sendCredit:    InitialStreamWindow,
				writeNotify:   make(chan struct{}, 1),
				creditNotify:  make(chan struct{}, 1),
			}
			s.streams[frame.StreamID] = state
			opened = append(opened, backend)
		case FrameData:
			if state == nil && wasUsed {
				continue
			}
			cost, items := s.appendBackendWriteLocked(state, frame.Payload)
			unusedCost -= cost
			unusedItems -= items
			state.receiveWindow -= uint32(len(frame.Payload))
			signal(state.writeNotify)
		case FrameWindow:
			if state == nil && wasUsed {
				continue
			}
			delta, _ := WindowDelta(frame.Payload)
			state.sendCredit = min(uint64(math.MaxUint32), state.sendCredit+uint64(delta))
			signal(state.creditNotify)
		case FrameClose:
			if state == nil && wasUsed {
				continue
			}
			s.noteLaneCloseLocked(frame.StreamID, "client_frame")
			s.dropPendingStreamFramesLocked(frame.StreamID)
			s.releaseStreamWritesLocked(state)
			state.backend.cancelContext()
			delete(s.streams, frame.StreamID)
			s.rememberClosedLocked(frame.StreamID)
			closed = append(closed, state.backend)
		}
	}
	return opened, closed, unusedCost, unusedItems, true
}

func (s *Session) appendBackendWriteLocked(state *streamState, payload []byte) (int, int) {
	cost := len(payload) + queueItemCost
	items := 1
	coalesce := s.backendFactory == nil && len(state.writes) != 0 && len(state.writes[len(state.writes)-1])+len(payload) <= RelayDataChunk
	if coalesce {
		cost = len(payload)
		items = 0
		last := len(state.writes) - 1
		state.writes[last] = append(state.writes[last], payload...)
	} else {
		owned := make([]byte, len(payload))
		copy(owned, payload)
		state.writes = append(state.writes, owned)
	}
	state.pendingWriteBytes += len(payload)
	state.pendingWriteCost += cost
	state.pendingWriteItems += items
	return cost, items
}

func (s *Session) nextWrite(streamID uint32, streamDone <-chan struct{}) ([]byte, bool) {
	for {
		s.mu.Lock()
		state := s.streams[streamID]
		if s.closed || state == nil {
			s.mu.Unlock()
			return nil, false
		}
		if len(state.writes) != 0 {
			data := state.writes[0]
			state.writes[0] = nil
			state.writes = state.writes[1:]
			s.mu.Unlock()
			return data, true
		}
		notify := state.writeNotify
		s.mu.Unlock()
		select {
		case <-notify:
		case <-s.done:
			return nil, false
		case <-streamDone:
			return nil, false
		}
	}
}

func (s *Session) backendDrained(streamID uint32, amount int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	state := s.streams[streamID]
	if s.closed || state == nil || amount <= 0 || amount > state.pendingWriteBytes ||
		amount > state.pendingWriteCost || uint64(state.receiveWindow)+uint64(amount) > InitialStreamWindow {
		return false
	}
	state.pendingWriteBytes -= amount
	state.pendingWriteCost -= amount
	s.releaseUplinkPendingLocked(amount, 0)
	state.receiveWindow += uint32(amount)
	payload, err := WindowPayload(uint32(amount))
	return err == nil && s.queueFrameLocked(FrameWindow, streamID, payload)
}

func (s *Session) backendWriteFinished(streamID uint32) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	state := s.streams[streamID]
	if s.closed || state == nil || state.pendingWriteItems == 0 || state.pendingWriteCost < queueItemCost {
		return false
	}
	state.pendingWriteItems--
	state.pendingWriteCost -= queueItemCost
	s.releaseUplinkPendingLocked(queueItemCost, 1)
	return true
}

func (s *Session) nextReadAllowance(streamID uint32, streamDone <-chan struct{}) (int, bool) {
	for {
		s.mu.Lock()
		state := s.streams[streamID]
		if s.closed || state == nil {
			s.mu.Unlock()
			return 0, false
		}
		if state.sendCredit != 0 {
			allowance := min(int(state.sendCredit), s.downPayloadLimit(RelayDataChunk))
			allowance = s.dataFrameAllowanceLocked(allowance)
			if allowance != 0 {
				s.mu.Unlock()
				return allowance, true
			}
		}
		creditNotify := state.creditNotify
		budgetNotify := s.budgetWaitLocked()
		s.mu.Unlock()
		select {
		case <-creditNotify:
		case <-budgetNotify:
		case <-s.done:
			return 0, false
		case <-streamDone:
			return 0, false
		}
	}
}

// backendData queues data that a dial backend read within its allowance.
// Other owners can take the session or global budget after the allowance.
// The frame then waits for a release, as the read waits for an allowance,
// instead of closing the stream.
func (s *Session) backendData(streamID uint32, data []byte, streamDone <-chan struct{}) bool {
	for {
		s.mu.Lock()
		state := s.streams[streamID]
		if s.closed || state == nil || len(data) == 0 || uint64(len(data)) > state.sendCredit {
			s.mu.Unlock()
			return false
		}
		queued := s.queueFrameLocked(FrameData, streamID, data)
		var released <-chan struct{}
		if !queued && s.manager != nil && s.dataFrameAllowanceLocked(len(data)) == len(data) {
			// The session has room, so the global budget is short. Wait for
			// global releases from now on, then retry the release that came
			// before.
			s.manager.mu.Lock()
			released = s.manager.pendingReleaseWaitLocked()
			s.manager.mu.Unlock()
			queued = s.queueFrameLocked(FrameData, streamID, data)
		}
		if queued {
			state.sendCredit -= uint64(len(data))
			s.mu.Unlock()
			return true
		}
		budgetNotify := s.budgetWaitLocked()
		s.mu.Unlock()
		select {
		case <-budgetNotify:
		case <-released:
		case <-s.done:
			return false
		case <-streamDone:
			return false
		}
	}
}

func (s *Session) backendClosed(streamID uint32, backend *backendStream) {
	var detached []*backendStream
	s.mu.Lock()
	state := s.streams[streamID]
	if !s.closed && state != nil && state.backend == backend {
		s.noteLaneCloseLocked(streamID, "backend_close")
		s.dropPendingStreamFramesLocked(streamID)
		s.releaseStreamWritesLocked(state)
		backend.cancelContext()
		delete(s.streams, streamID)
		s.rememberClosedLocked(streamID)
		if !s.queueFrameLocked(FrameClose, streamID, nil) {
			detached = s.closeLocked(sessionCloseResource)
		}
	}
	s.mu.Unlock()
	requestBackendCloses(detached)
	backend.close()
}

func (s *Session) noteLaneCloseLocked(laneID uint32, origin string) {
	if s.diagnostic != nil && s.carrier.usesLanes() {
		if lane := s.carrierLanes[laneID]; lane != nil && lane.closeOrigin == "" {
			lane.closeOrigin = origin
		}
	}
}

func (s *Session) queueFrameLocked(frameType FrameType, streamID uint32, payload []byte) bool {
	laneID := uint32(0)
	if s.carrier.usesLanes() {
		laneID = streamID
	}
	lane := s.carrierLanes[laneID]
	if lane == nil {
		return false
	}
	if frameType == FrameWindow {
		if index, exists := lane.pendingWindows[streamID]; exists {
			queued := &lane.pendingFrames[index]
			previous, _ := WindowDelta(queued.encoded[FrameHeaderSize:])
			delta, _ := WindowDelta(payload)
			total := uint64(previous) + uint64(delta)
			if total <= math.MaxUint32 {
				binary.BigEndian.PutUint32(queued.encoded[FrameHeaderSize:], uint32(total))
				s.signalPollLocked(lane)
				return true
			}
		}
	}
	if len(lane.pendingFrames) != 0 {
		last := &lane.pendingFrames[len(lane.pendingFrames)-1]
		if last.frameType == FrameData && frameType == FrameData && last.streamID == streamID &&
			len(last.encoded)-FrameHeaderSize+len(payload) <= s.downPayloadLimit(MaxFramePayload) {
			if !s.reservePendingLocked(len(payload), 0, pendingDownlink) {
				return false
			}
			last.encoded = append(last.encoded, payload...)
			last.cost += len(payload)
			binary.BigEndian.PutUint32(last.encoded[4:FrameHeaderSize], uint32(len(last.encoded)-FrameHeaderSize))
			s.signalPollLocked(lane)
			return true
		}
	}
	encoded, err := EncodeFrame(Frame{Type: frameType, StreamID: streamID, Payload: payload})
	if err != nil {
		return false
	}
	cost, ok := checkedAddInt(len(encoded), queueItemCost)
	if !ok {
		return false
	}
	class := pendingControl
	if frameType == FrameData {
		class = pendingDownlink
	}
	if !s.reservePendingLocked(cost, 1, class) {
		return false
	}
	lane.pendingFrames = append(lane.pendingFrames, queuedFrame{
		encoded:   encoded,
		frameType: frameType,
		streamID:  streamID,
		cost:      cost,
	})
	if frameType == FrameWindow {
		lane.pendingWindows[streamID] = len(lane.pendingFrames) - 1
	}
	s.signalPollLocked(lane)
	return true
}

// downPayloadLimit applies the optional downlink frame limit to a DATA payload
// bound. Without that limit, the bound is unchanged.
func (s *Session) downPayloadLimit(limit int) int {
	if s.downFrameBytes == 0 {
		return limit
	}
	return min(limit, s.downFrameBytes-FrameHeaderSize)
}

func (s *Session) uplinkPendingLimits() (int, int) {
	return sessionPendingBase(s.limits, s.backendFactory != nil)
}

// directionPendingLimits returns the most that carrier input may hold of the
// uplink share, and the most that the downlink may hold of its share. Each
// direction leaves the other one maximum batch, so a full downlink cannot
// stop the next uplink message, and full carrier input cannot stop the
// downlink. See directionReserves for small configurations.
func (s *Session) directionPendingLimits() (upCost, upItems, downCost, downItems int) {
	baseCost, baseItems := s.uplinkPendingLimits()
	upReserveCost, downReserveCost, upReserveItems, downReserveItems := directionReserves(s.limits, baseCost, baseItems, 0, 0)
	upCost, upItems = subtractReserve(baseCost, baseItems, upReserveCost, upReserveItems)
	downCost, downItems = subtractReserve(baseCost, baseItems, downReserveCost, downReserveItems)
	return upCost, upItems, downCost, downItems
}

// isUplinkPendingClass reports a class whose charges count as uplink usage:
// carrier input and the backend input that drains it. Only carrier input
// admission is limited by that usage; backend input keeps its headroom so
// that queued uplink data can always reach the backend.
func isUplinkPendingClass(class pendingClass) bool {
	return class == pendingUplink || class == pendingBackendInput
}

func subtractReserve(cost, items, reserveCost, reserveItems int) (int, int) {
	cost = max(0, cost-reserveCost)
	items = max(0, items-reserveItems)
	return cost, items
}

func (s *Session) dataFrameAllowanceLocked(limit int) int {
	roomCost, roomItems := s.pendingRoomLocked(pendingDownlink)
	if s.manager != nil {
		// A frame over the global downlink capacity could never queue.
		capacity, _ := s.manager.pendingCapacity(pendingDownlink)
		roomCost = int(min(int64(roomCost), capacity))
	}
	if roomItems < 1 {
		return 0
	}
	available := roomCost - queueItemCost - FrameHeaderSize
	if available <= 0 {
		return 0
	}
	return min(limit, available)
}

func (s *Session) reservePendingLocked(cost, items int, class pendingClass) bool {
	return s.reserveBackendPendingLocked(nil, cost, items, class)
}

// pendingRoomLocked is what class can reserve now in this session, before the
// global budget: its class limit on all pending charges, and for carrier
// input, downlink, and handoff admission also a direction limit.
//
// Handoff and control charges can take the downlink over its limit, handoff
// by at most its reserve and control within its reserve. Both reserves are
// outside the base, so carrier input does not count that excess against the
// base: a full downlink always leaves it one maximum message, and the session
// limit still holds.
func (s *Session) pendingRoomLocked(class pendingClass) (int, int) {
	costLimit, itemLimit := s.classPendingLimits(class)
	cost, items := costLimit-s.pendingCost, itemLimit-s.pendingItems
	upCost, upItems, downCost, downItems := s.directionPendingLimits()
	downUsedCost, downUsedItems := s.pendingCost-s.upCost, s.pendingItems-s.upItems
	switch class {
	case pendingUplink:
		cost = min(upCost-s.upCost, costLimit-s.upCost-min(downUsedCost, downCost),
			s.limits.MaxPendingPerSession-s.pendingCost)
		items = min(upItems-s.upItems, itemLimit-s.upItems-min(downUsedItems, downItems),
			s.limits.MaxPendingItemsPerSession-s.pendingItems)
	case pendingDownlink:
		cost, items = min(cost, downCost-downUsedCost), min(items, downItems-downUsedItems)
	case pendingHandoff:
		handoffCost, handoffItems := backendHandoffReserve(s.limits)
		cost = min(cost, downCost+handoffCost-downUsedCost)
		items = min(items, downItems+handoffItems-downUsedItems)
	}
	return cost, items
}

// classPendingLimits limits all pending charges when class reserves. Control
// may use everything. Other classes leave the control reserve, and carrier
// and downlink admission also leave the backend handoff reserve.
func (s *Session) classPendingLimits(class pendingClass) (int, int) {
	costLimit := s.limits.MaxPendingPerSession
	itemLimit := s.limits.MaxPendingItemsPerSession
	switch class {
	case pendingUplink, pendingDownlink:
		costLimit, itemLimit = s.uplinkPendingLimits()
	case pendingHandoff:
		reserveCost, reserveItems, _ := pendingControlReserve(s.limits)
		costLimit, itemLimit = subtractReserve(costLimit, itemLimit, reserveCost, reserveItems)
	case pendingBackendInput:
		reserveCost, reserveItems, _ := pendingControlReserve(s.limits)
		handoffCost, handoffItems := backendHandoffReserve(s.limits)
		costLimit, itemLimit = subtractReserve(costLimit, itemLimit, reserveCost+handoffCost/2, reserveItems+handoffItems/2)
	}
	return costLimit, itemLimit
}

func (s *Session) reserveBackendPendingLocked(backend *backendStream, cost, items int, class pendingClass) bool {
	if cost == 0 && items == 0 {
		return true
	}
	roomCost, roomItems := s.pendingRoomLocked(class)
	if cost < 0 || items < 0 || cost > roomCost || items > roomItems {
		return false
	}
	if backend != nil && s.manager != nil {
		if !s.manager.reserveBackendPending(backend, cost, items, class) {
			return false
		}
	} else if s.budget != nil {
		if !s.budget(cost, items, class) {
			return false
		}
	}
	s.pendingCost += cost
	s.pendingItems += items
	if isUplinkPendingClass(class) {
		s.upCost += cost
		s.upItems += items
	}
	return true
}

// releasePendingLocked releases a downlink or control charge.
func (s *Session) releasePendingLocked(cost, items int) {
	s.releasePendingQuietLocked(cost, items)
	s.scheduleBackendPumpLocked()
}

func (s *Session) releasePendingQuietLocked(cost, items int) {
	s.releaseDirectionQuietLocked(cost, items, false)
}

// releaseUpPendingLocked releases a charge that an uplink class reserved.
func (s *Session) releaseUpPendingLocked(cost, items int) {
	s.releaseUpPendingQuietLocked(cost, items)
	s.scheduleBackendPumpLocked()
}

func (s *Session) releaseUpPendingQuietLocked(cost, items int) {
	s.releaseDirectionQuietLocked(cost, items, true)
}

func (s *Session) releaseDirectionQuietLocked(cost, items int, up bool) {
	if cost == 0 && items == 0 {
		return
	}
	if cost < 0 || items < 0 || cost > s.pendingCost || items > s.pendingItems ||
		up && (cost > s.upCost || items > s.upItems) ||
		!up && (cost > s.pendingCost-s.upCost || items > s.pendingItems-s.upItems) {
		panic("invalid WEB session pending budget release")
	}
	s.pendingCost -= cost
	s.pendingItems -= items
	class := pendingDownlink
	if up {
		s.upCost -= cost
		s.upItems -= items
		class = pendingUplink
	}
	if s.budget != nil {
		s.budget(-cost, -items, class)
	}
	s.notifyBudgetLocked()
}

// budgetWaitLocked returns the channel that the next budget change closes.
func (s *Session) budgetWaitLocked() chan struct{} {
	s.budgetWaiting = true
	return s.budgetNotify
}

// notifyBudgetLocked wakes budget waiters. Without a waiter, a release
// allocates no replacement channel.
func (s *Session) notifyBudgetLocked() {
	if !s.budgetWaiting {
		return
	}
	s.budgetWaiting = false
	close(s.budgetNotify)
	s.budgetNotify = make(chan struct{})
}

func (s *Session) takeDownBatchLocked(lane *carrierLane) downBatch {
	return s.takeDownFramesLocked(lane, s.limits.CarrierBatchBytes, MaxBatchFrames, false)
}

// takeDownFramesLocked removes a queue prefix of at most frameLimit frames
// and byteLimit encoded bytes. Unless mustFit is set, the first frame is
// always taken, even when it alone exceeds byteLimit.
func (s *Session) takeDownFramesLocked(lane *carrierLane, byteLimit, frameLimit int, mustFit bool) downBatch {
	size := 0
	cost := 0
	count := 0
	for count < len(lane.pendingFrames) && count < frameLimit {
		next := len(lane.pendingFrames[count].encoded)
		if (count != 0 || mustFit) && size+next > byteLimit {
			break
		}
		size += next
		cost += lane.pendingFrames[count].cost
		count++
	}
	body := make([]byte, 0, size)
	for index := range count {
		frame := lane.pendingFrames[index]
		if frame.frameType == FrameWindow && lane.pendingWindows[frame.streamID] == index {
			delete(lane.pendingWindows, frame.streamID)
		}
		body = append(body, frame.encoded...)
		lane.pendingFrames[index] = queuedFrame{}
	}
	lane.pendingFrames = lane.pendingFrames[count:]
	for streamID, index := range lane.pendingWindows {
		lane.pendingWindows[streamID] = index - count
	}
	if len(lane.pendingFrames) == 0 {
		lane.pendingFrames = nil
	}
	return downBatch{body: body, cost: cost, items: count}
}

// nextStreamChunk appends queued frames to the fresh batch that lease is
// sending as a streamed response. It returns only the appended bytes. It
// returns nil when the stream must end: the batch is full, the deadline or
// ctx expired, a newer poll superseded the lease, or the batch is no longer
// the lane's replay batch. A later poll for the same cursor replays the whole
// batch: the first body plus every chunk that this function returned.
func (s *Session) nextStreamChunk(ctx context.Context, lease *PollLease, deadline time.Time) []byte {
	if lease == nil || !lease.fresh || lease.claim == nil {
		return nil
	}
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	lane := lease.lane
	s.mu.Lock()
	for {
		if s.closed || lane.superseded != lease.claim || !lease.ownsSlot || lease.bodyOwner == nil ||
			lane.unackedOwner != lease.bodyOwner || s.carrierLanes[0] != lane || !time.Now().Before(deadline) {
			s.mu.Unlock()
			return nil
		}
		if len(lane.pendingFrames) != 0 {
			start := len(lane.unacked)
			frames := lane.unackedItems
			if lane.unackedPadded {
				frames++
			}
			batch := s.takeDownFramesLocked(lane, s.limits.CarrierBatchBytes-start, MaxBatchFrames-frames, true)
			if batch.items == 0 {
				s.mu.Unlock()
				return nil
			}
			// Append writes only past the length of earlier slices, so queued
			// owned writes of earlier chunks keep their bytes.
			lane.unacked = append(lane.unacked, batch.body...)
			lane.unackedCost += batch.cost
			lane.unackedItems += batch.items
			lease.bodyOwner.cost += batch.cost
			lease.bodyOwner.items += batch.items
			s.carrierOwnedCost += batch.cost
			s.carrierOwnedItems += batch.items
			s.carrierDownCost += batch.cost
			s.carrierDownItems += batch.items
			s.lastActivity = time.Now()
			chunk := lane.unacked[start:len(lane.unacked):len(lane.unacked)]
			s.mu.Unlock()
			return chunk
		}
		notify := lane.notify
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil
		case <-lease.claim:
			return nil
		case <-s.done:
			return nil
		case <-timer.C:
			return nil
		case <-notify:
		}
		s.mu.Lock()
	}
}

func (s *Session) rememberClosedLocked(streamID uint32) {
	evicted, ok := s.tombstones.Add(streamID)
	if s.carrier.usesLanes() {
		if ok {
			s.releaseCarrierLaneLocked(evicted)
		}
		if lane := s.carrierLanes[streamID]; lane != nil {
			s.signalPollLocked(lane)
		}
	}
}

func (s *Session) dropPendingStreamFramesLocked(streamID uint32) {
	laneID := uint32(0)
	if s.carrier.usesLanes() {
		laneID = streamID
	}
	lane := s.carrierLanes[laneID]
	if lane == nil {
		return
	}
	kept := lane.pendingFrames[:0]
	releasedCost := 0
	releasedItems := 0
	for index := range lane.pendingFrames {
		frame := lane.pendingFrames[index]
		if frame.streamID == streamID {
			releasedCost += frame.cost
			releasedItems++
			lane.pendingFrames[index] = queuedFrame{}
			continue
		}
		kept = append(kept, frame)
	}
	clear(lane.pendingFrames[len(kept):])
	lane.pendingFrames = kept
	clear(lane.pendingWindows)
	for index := range lane.pendingFrames {
		frame := lane.pendingFrames[index]
		if frame.frameType == FrameWindow {
			lane.pendingWindows[frame.streamID] = index
		}
	}
	if len(lane.pendingFrames) == 0 {
		lane.pendingFrames = nil
	}
	if releasedCost != 0 || releasedItems != 0 {
		s.releasePendingLocked(releasedCost, releasedItems)
	}
}

func (s *Session) releaseCarrierLaneLocked(laneID uint32) {
	if laneID == 0 {
		return
	}
	lane := s.carrierLanes[laneID]
	if lane == nil {
		return
	}
	if conveyor := s.httpUpLanes[laneID]; conveyor != nil {
		conveyor.signal()
	}
	delete(s.carrierLanes, laneID)
	lane.unackedOwner.releaseLocked()
	lane.unackedOwner = nil
	cost, items := 0, 0
	for index := range lane.pendingFrames {
		cost += lane.pendingFrames[index].cost
		items++
		lane.pendingFrames[index] = queuedFrame{}
	}
	lane.pendingFrames = nil
	lane.pendingWindows = nil
	lane.unacked = nil
	lane.unackedCost = 0
	lane.unackedItems = 0
	s.signalPollLocked(lane)
	if cost != 0 || items != 0 {
		s.releasePendingLocked(cost, items)
	}
}

func (s *Session) releaseStreamWritesLocked(state *streamState) {
	if state == nil {
		return
	}
	if state.pendingWriteCost != 0 || state.pendingWriteItems != 0 {
		s.releaseUplinkPendingLocked(state.pendingWriteCost, state.pendingWriteItems)
	}
	state.pendingWriteBytes = 0
	state.pendingWriteCost = 0
	state.pendingWriteItems = 0
	state.writes = nil
}

func (s *Session) laneProtocolFailure(laneID uint32, expected *carrierLane) {
	s.mu.Lock()
	backends := s.laneProtocolFailureLocked(laneID, expected)
	s.mu.Unlock()
	requestBackendCloses(backends)
}

func (s *Session) laneProtocolFailureLocked(laneID uint32, expected *carrierLane) []*backendStream {
	if s.carrier != CarrierWebSocketLanes {
		return s.closeLocked(sessionCloseProtocol)
	}
	backend := s.releaseWebSocketLaneLocked(laneID, expected)
	if backend == nil {
		return nil
	}
	return []*backendStream{backend}
}

func (s *Session) closeLocked(reason sessionCloseReason) []*backendStream {
	if s.closed {
		return nil
	}
	s.closed = true
	s.closeReason = reason
	close(s.done)
	s.releaseHTTPApplicationPoolLocked()
	backends := make([]*backendStream, 0, len(s.streams))
	for _, state := range s.streams {
		state.backend.cancelContext()
		backends = append(backends, state.backend)
	}
	s.streams = nil
	for _, lane := range s.carrierLanes {
		lane.unackedOwner.releaseLocked()
		lane.unackedOwner = nil
	}
	// Owner backends and HTTP handlers retain charges until they release the
	// actual storage. Other sessions cannot reuse their capacity early.
	upCost, upItems := s.carrierOwnedCost-s.carrierDownCost, s.carrierOwnedItems-s.carrierDownItems
	downCost, downItems := s.carrierDownCost, s.carrierDownItems
	for backend := range s.backends {
		upCost += backend.inputCost
		upItems += backend.inputItems
		downCost += backend.outputCost
		downItems += backend.outputItems
	}
	if s.budget != nil {
		if upCost != s.upCost || upItems != s.upItems {
			s.budget(upCost-s.upCost, upItems-s.upItems, pendingUplink)
		}
		oldDownCost, oldDownItems := s.pendingCost-s.upCost, s.pendingItems-s.upItems
		if downCost != oldDownCost || downItems != oldDownItems {
			s.budget(downCost-oldDownCost, downItems-oldDownItems, pendingDownlink)
		}
	}
	s.upCost, s.upItems = upCost, upItems
	s.pendingCost, s.pendingItems = upCost+downCost, upItems+downItems
	for _, lane := range s.carrierLanes {
		lane.pendingFrames = nil
		lane.pendingWindows = nil
		lane.unacked = nil
		lane.unackedCost = 0
		lane.unackedItems = 0
		s.signalPollLocked(lane)
	}
	s.carrierLanes = nil
	closeReason := s.closeReason
	s.finishOnce.Do(func() {
		go func() {
			s.backendWG.Wait()
			if s.onFinished != nil {
				s.onFinished(s, closeReason)
			}
			close(s.finishNotified)
		}()
	})
	return backends
}

func (s *Session) recordCarrierRetry(operation carrierOperation) {
	if s.onCarrierRetry != nil {
		s.onCarrierRetry(operation)
	}
}

func (s *Session) recordBackpressure(operation carrierOperation) {
	if s.onBackpressure != nil {
		s.onBackpressure(operation)
	}
}

func (s *Session) signalPollLocked(lane *carrierLane) {
	close(lane.notify)
	lane.notify = make(chan struct{})
}

func (s *Session) runBackend(backend *backendStream) {
	defer s.backendWG.Done()
	if s.onStreamFinished != nil {
		defer s.onStreamFinished()
	}
	backend.run()
}

func signal(channel chan struct{}) {
	select {
	case channel <- struct{}{}:
	default:
	}
}

func requestBackendCloses(backends []*backendStream) {
	for _, backend := range backends {
		if backend.session.backendFactory != nil {
			backend.close()
		} else {
			go backend.close()
		}
	}
}

type backendStream struct {
	session                 *Session
	id                      uint32
	ctx                     context.Context
	cancel                  context.CancelFunc
	connMu                  sync.Mutex
	conn                    net.Conn
	closeOnce               sync.Once
	openOnce                sync.Once
	finishOnce              sync.Once
	logical                 Backend
	started                 bool
	opened                  bool
	terminal                bool
	inputCost, inputItems   int
	outputCost, outputItems int
}

func newBackendStream(session *Session, id uint32) *backendStream {
	ctx, cancel := context.WithCancel(context.Background())
	backend := &backendStream{
		session: session,
		id:      id,
		ctx:     ctx,
		cancel:  cancel,
	}
	if session.backendFactory != nil {
		session.backends[backend] = struct{}{}
	}
	return backend
}

func (b *backendStream) run() {
	defer b.session.backendClosed(b.id, b)

	dialCtx, cancel := context.WithTimeout(b.ctx, b.session.timeouts.BackendDial)
	connection, err := b.session.dialBackend(
		dialCtx,
		b.session.backendNet,
		b.session.backend,
		b.session.clientIP,
	)
	cancel()
	if b.session.onBackendDialFinished != nil {
		b.session.onBackendDialFinished()
	}
	if err != nil {
		return
	}
	b.connMu.Lock()
	if b.ctx.Err() != nil {
		b.connMu.Unlock()
		_ = connection.Close()
		return
	}
	b.conn = connection
	b.connMu.Unlock()

	writeDone := make(chan struct{})
	go func() {
		defer close(writeDone)
		b.writeLoop(connection)
		b.close()
	}()
	b.readLoop(connection)
	b.close()
	<-writeDone
}

func (b *backendStream) writeLoop(connection net.Conn) {
	for {
		data, ok := b.session.nextWrite(b.id, b.ctx.Done())
		if !ok {
			return
		}
		for len(data) != 0 {
			written, err := connection.Write(data)
			if written > 0 {
				if !b.session.backendDrained(b.id, written) {
					return
				}
				data = data[written:]
			}
			if err != nil || written == 0 {
				return
			}
		}
		if !b.session.backendWriteFinished(b.id) {
			return
		}
	}
}

func (b *backendStream) readLoop(connection net.Conn) {
	buffer := make([]byte, RelayDataChunk)
	for {
		allowance, ok := b.session.nextReadAllowance(b.id, b.ctx.Done())
		if !ok {
			return
		}
		read, err := connection.Read(buffer[:allowance])
		if read > 0 && !b.session.backendData(b.id, buffer[:read], b.ctx.Done()) {
			return
		}
		if err != nil || read == 0 {
			if err != nil && !errors.Is(err, io.EOF) && b.ctx.Err() == nil {
				return
			}
			return
		}
	}
}

func (b *backendStream) close() {
	if b.session.backendFactory != nil {
		b.cancelContext()
		b.session.scheduleBackendPump()
		return
	}
	b.closeOnce.Do(func() {
		b.cancel()
		b.connMu.Lock()
		if b.conn != nil {
			_ = b.conn.Close()
			b.conn = nil
		}
		b.connMu.Unlock()
	})
}

func (b *backendStream) cancelContext() {
	b.cancel()
	if b.session.manager != nil {
		b.session.manager.cancelBackendBudgetWait(b)
	}
}
