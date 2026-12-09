package webproxy

import (
	"context"
	"encoding/binary"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/gobwas/ws"
	"github.com/panjf2000/gnet/v2"
	"github.com/zeebo/xxh3"
)

const (
	maxWebSocketOutboundMessages = 16
	// Telegram Desktop can place up to 512 frames in its WebView boundary.
	// Decode those frames into the existing session/global budgets instead of
	// letting gnet accumulate uncharged socket bytes while one uplink runs.
	maxWebSocketInboundItemsPerSocket = 512
	// The private gnet server reads and the decoder transforms one 64 KiB
	// quantum at a time. Past one unread quantum when frame-count, rather
	// than payload work, exhausts the decoder callback, or after a control
	// frame is emitted, socket reads stop until the owner decodes the
	// retained input. Without read control, the connection closes.
	maxWebSocketControlInputBytes = maxWebSocketPayloadBytesPerTraffic
	webSocketBackpressureTimeout  = 30 * time.Second
	webSocketBackpressureRetry    = 50 * time.Millisecond
)

type webSocketPhase uint8

const (
	webSocketHandshake webSocketPhase = iota + 1
	webSocketOpen
	webSocketClosing
)

type webSocketInbound struct {
	body         []byte
	fragments    *webSocketFragment
	payloadBytes int
	chunked      bool
	reservation  *webSocketOwnedInput
}

// applicationBound skips payloads without copying the message. Counting all
// DATA frames covers application even when earlier OPEN/CLOSE frames change
// which streams are live. The worker still validates the complete batch.
func (input webSocketInbound) applicationBound() (cost, items int, ok bool) {
	chunk, next := input.body, input.fragments
	remaining := len(chunk)
	for fragment := next; fragment != nil; fragment = fragment.next {
		remaining += len(fragment.payload)
	}
	consume := func(size int, header []byte) bool {
		for size != 0 {
			if len(chunk) == 0 {
				if next == nil {
					return false
				}
				chunk, next = next.payload, next.next
				continue
			}
			n := min(size, len(chunk))
			if header != nil {
				copy(header, chunk[:n])
				header = header[n:]
			}
			chunk = chunk[n:]
			size -= n
		}
		return true
	}
	for frames := 0; remaining != 0; frames++ {
		if frames == MaxBatchFrames || remaining < FrameHeaderSize {
			return 0, 0, false
		}
		var header [FrameHeaderSize]byte
		if !consume(FrameHeaderSize, header[:]) {
			return 0, 0, false
		}
		payloadSize := binary.BigEndian.Uint32(header[4:])
		if payloadSize > MaxFramePayload {
			return 0, 0, false
		}
		payload := int(payloadSize)
		remaining -= FrameHeaderSize
		if payload > remaining || !consume(payload, nil) {
			return 0, 0, false
		}
		remaining -= payload
		if FrameType(header[0]) == FrameData {
			cost += payload + queueItemCost
			items++
		}
	}
	return cost, items, true
}

type webSocketUplinkResult struct {
	code ws.StatusCode
}

type webSocketOutbound struct {
	message    webSocketMessage
	lease      *PollLease
	done       chan error
	writeBatch [][]byte
	control    bool
	heartbeat  bool
	closeAfter bool
}

type webSocketFailure struct {
	code   ws.StatusCode
	reason string
}

type webSocketInboundBuffer interface {
	InboundBuffered() int
	Discard(int) (int, error)
}

type webSocketInboundBudget struct {
	mu       sync.Mutex
	bytes    int
	rawBytes int
	items    int
	maxBytes int
	maxItems int
	copies   map[*webSocketOwnedInput]int
	// copyMax is the largest live copy size; copyMaxCount owners have it.
	copyMax      int
	copyMaxCount int
}

type webSocketOwnedInput struct {
	mu        sync.Mutex
	session   *webSocketInputReservation
	local     *webSocketInboundBudget
	size      int
	localSize int
	released  bool
}

func (b *webSocketInboundBudget) reserve(owner *webSocketOwnedInput, size, copyBytes int) bool {
	if b == nil || size < 0 {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	copyLimit := b.copyLimit(nil)
	if b.items >= b.maxItems || size+max(copyLimit, copyBytes) > b.maxBytes-b.rawBytes {
		return false
	}
	if b.copies == nil {
		b.copies = make(map[*webSocketOwnedInput]int)
	}
	b.copies[owner] = copyBytes
	b.addCopy(copyBytes)
	b.rawBytes += size
	b.bytes = b.rawBytes + max(copyLimit, copyBytes)
	b.items++
	return true
}

func (b *webSocketInboundBudget) resize(owner *webSocketOwnedInput, previous, next, copyBytes int) bool {
	if b == nil || previous < 0 || next < 0 {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	current, owned := b.copies[owner]
	if !owned || previous > b.rawBytes {
		return false
	}
	// Growth needs no scan: the live maximum already includes current.
	copyLimit := max(b.copyMax, copyBytes)
	if copyBytes < current {
		copyLimit = max(b.copyLimit(owner), copyBytes)
	}
	rawBytes := b.rawBytes + next - previous
	if rawBytes+copyLimit > b.maxBytes {
		return false
	}
	b.copies[owner] = copyBytes
	b.addCopy(copyBytes)
	b.dropCopy(current)
	b.rawBytes = rawBytes
	b.bytes = rawBytes + copyLimit
	return true
}

func (b *webSocketInboundBudget) release(owner *webSocketOwnedInput, size int) {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	copyBytes, owned := b.copies[owner]
	if size < 0 || !owned || size > b.rawBytes {
		panic("invalid WEB WebSocket local budget release")
	}
	delete(b.copies, owner)
	b.dropCopy(copyBytes)
	b.rawBytes -= size
	b.bytes = b.rawBytes + b.copyLimit(nil)
	b.items--
}

// Only the serial worker coalesces. All live inputs share one local spare
// sized for the largest possible copy, while each prepays its global copy.
// Only the exclusion of the single largest copy requires a scan.
func (b *webSocketInboundBudget) copyLimit(exclude *webSocketOwnedInput) int {
	if size, ok := b.copies[exclude]; !ok || size != b.copyMax || b.copyMaxCount > 1 {
		return b.copyMax
	}
	limit := 0
	for owner, size := range b.copies {
		if owner != exclude {
			limit = max(limit, size)
		}
	}
	return limit
}

func (b *webSocketInboundBudget) addCopy(size int) {
	switch {
	case size > b.copyMax:
		b.copyMax, b.copyMaxCount = size, 1
	case size == b.copyMax:
		b.copyMaxCount++
	}
}

// dropCopy runs after the copies map no longer holds size for its owner.
func (b *webSocketInboundBudget) dropCopy(size int) {
	if size != b.copyMax {
		return
	}
	if b.copyMaxCount--; b.copyMaxCount != 0 {
		return
	}
	b.copyMax = 0
	for _, live := range b.copies {
		b.addCopy(live)
	}
}

func (b *webSocketInboundBudget) snapshot() (int, int) {
	if b == nil {
		return 0, 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.bytes, b.items
}

// newWebSocketOwnedInput charges size bytes to the socket budget and
// sessionSize bytes, at least size, to the session and global budgets.
func newWebSocketOwnedInput(
	session *Session,
	local *webSocketInboundBudget,
	size, sessionSize int,
) (*webSocketOwnedInput, bool) {
	owner := &webSocketOwnedInput{local: local, size: size, localSize: size}
	if !local.reserve(owner, size, session.webSocketInputPayloadBound(size)) {
		return nil, false
	}
	reserved, ok := session.reserveWebSocketInput(max(size, sessionSize))
	if !ok {
		local.release(owner, size)
		return nil, false
	}
	owner.session = reserved
	return owner, true
}

func (r *webSocketOwnedInput) resize(size int) bool {
	if r == nil || size < 0 {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.resizeLocked(size)
}

func (r *webSocketOwnedInput) grow(delta int) bool {
	if r == nil || delta < 0 {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	size, ok := checkedAddInt(r.size, delta)
	if !ok || r.released || !r.session.consumeCopy(delta) {
		return false
	}
	r.size = size
	return true
}

func (r *webSocketOwnedInput) resizeLocked(size int) bool {
	if r.released || size == r.size {
		return !r.released
	}
	previous := r.localSize
	if !r.local.resize(r, previous, size, r.session.session.webSocketInputPayloadBound(size)) {
		return false
	}
	// A fragmented message prepaid its worst case to the session at its
	// first frame, so later fragments grow only the socket budget.
	if size > r.session.size && !r.session.resize(size) {
		if !r.local.resize(r, size, previous, r.session.session.webSocketInputPayloadBound(previous)) {
			panic("failed to roll back WEB WebSocket local budget")
		}
		return false
	}
	r.size = size
	r.localSize = size
	return true
}

// settle returns the unused worst-case prepay of a completed message to the
// session and global budgets.
func (r *webSocketOwnedInput) settle() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.released {
		return false
	}
	return r.session.size == r.localSize || r.session.resize(r.localSize)
}

func (r *webSocketOwnedInput) Release() {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.released {
		return
	}
	r.released = true
	r.session.Release()
	r.local.release(r, r.localSize)
	r.size = 0
	r.localSize = 0
}

type webSocketConnection struct {
	diagnostic *webSocketDiagnostic
	session    *Session
	lane       *WebSocketLaneLease
	decoder    *webSocketDecoder
	manager    *Manager

	ctx    context.Context
	cancel context.CancelFunc

	phase               webSocketPhase
	handshakeWritten    bool
	asyncWritePending   bool
	uplinkPending       int
	livenessExpired     bool
	readPaused          bool // owner-only: the next frame waits for input budget
	inputOverLimit      bool // owner-only: a frame exceeds decoderOwnedLimit; closes with 1009
	budgetWaitSince     time.Time
	budgetRetry         *time.Timer
	controlInputBytes   int
	controlOutputItems  int
	current             *webSocketOutbound
	fragmentReservation *webSocketOwnedInput
	inboundBudget       *webSocketInboundBudget
	decoderOwnedLimit   int
	inbound             chan webSocketInbound
	uplinkResults       chan webSocketUplinkResult
	outbound            chan *webSocketOutbound
	failures            chan webSocketFailure
	liveness            *time.Timer
	livenessID          uint64
	livenessAt          time.Time
	heartbeat           *time.Timer
	heartbeatID         uint64
	heartbeatDue        bool
	heartbeatPending    bool
	workers             sync.WaitGroup
	closeOnce           sync.Once
	queueMu             sync.Mutex
	closed              bool
	metricsActive       bool
	closeReason         string // first noteClose reason; owner-only
	backpressureTimeout time.Duration
	backpressureRetry   time.Duration
}

func newWebSocketConnection(
	session *Session,
	lane *WebSocketLaneLease,
	manager *Manager,
) (*webSocketConnection, error) {
	messageLimit := min(session.limits.MaxBodyBytes, maxWebSocketMessageBytes)
	ctx, cancel := context.WithCancel(context.Background())
	connection := &webSocketConnection{
		session: session,
		lane:    lane,
		manager: manager,
		ctx:     ctx,
		cancel:  cancel,
		phase:   webSocketHandshake,
		inboundBudget: &webSocketInboundBudget{
			// Chunked messages are coalesced off the event loop. During that
			// transition, payload, linked metadata, and contiguous body coexist.
			maxBytes: 3 * messageLimit,
			maxItems: maxWebSocketInboundItemsPerSocket,
		},
		decoderOwnedLimit:   webSocketMessageOwnedLimit(session.limits),
		inbound:             make(chan webSocketInbound, maxWebSocketInboundItemsPerSocket),
		uplinkResults:       make(chan webSocketUplinkResult, maxWebSocketInboundItemsPerSocket),
		outbound:            make(chan *webSocketOutbound, maxWebSocketOutboundMessages),
		failures:            make(chan webSocketFailure, 1),
		backpressureTimeout: webSocketBackpressureTimeout,
		backpressureRetry:   webSocketBackpressureRetry,
	}
	decoder, err := newWebSocketDecoder(messageLimit, connection.reserveDecodedPayload)
	if err != nil {
		cancel()
		return nil, err
	}
	connection.decoder = decoder
	return connection, nil
}

func (w *webSocketConnection) reserveDecodedPayload(size int, final bool) bool {
	if w == nil || w.session == nil || w.inboundBudget == nil {
		return false
	}
	if size > w.decoderOwnedLimit {
		// No released budget can admit this frame.
		w.inputOverLimit = true
		return false
	}
	if w.fragmentReservation == nil {
		sessionSize := size
		if !final {
			// A fragmented message does not announce its length. Its first
			// frame prepays the worst case to the session, so a later
			// fragment never waits for budget while it holds part of the
			// message: lanes cannot deadlock on partial messages.
			sessionSize = w.decoderOwnedLimit
		}
		reservation, ok := newWebSocketOwnedInput(w.session, w.inboundBudget, size, sessionSize)
		if !ok {
			return false
		}
		w.fragmentReservation = reservation
		return true
	}
	return w.fragmentReservation.resize(size)
}

func (w *webSocketConnection) resetControlBurstIfDrained(connection webSocketInboundBuffer) {
	if connection.InboundBuffered() == 0 && w.controlOutputItems == 0 {
		w.controlInputBytes = 0
	}
}

func (w *webSocketConnection) canDecodeWhileUplinkPending(input []byte) bool {
	if w.uplinkPending == 0 || w.decoder.pending != nil {
		return true
	}
	header, _, complete, err := decodeWebSocketHeader(input)
	if err != nil || !complete || ws.CheckHeader(header, w.decoder.state) != nil {
		return false
	}
	return header.OpCode == ws.OpBinary || header.OpCode == ws.OpContinuation
}

func (w *webSocketConnection) boundUnreadInput(
	connection webSocketInboundBuffer,
	work webSocketDecodeWork,
	message webSocketMessage,
	emitted bool,
	emittedControl bool,
	denseControlSuffix bool,
) (bool, error) {
	if (emitted && message.typeID == webSocketMessageBinary) || (work.transformed != 0 && !emittedControl) {
		w.controlInputBytes = 0
	}
	if emittedControl {
		controlBytes, ok := checkedAddInt(ws.MinHeaderSize+4, len(message.payload))
		if !ok {
			return true, nil
		}
		w.controlInputBytes, ok = checkedAddInt(w.controlInputBytes, controlBytes)
		if !ok || w.controlInputBytes >= maxWebSocketControlInputBytes {
			_, err := connection.Discard(connection.InboundBuffered())
			return true, err
		}
		if denseControlSuffix {
			_, err := connection.Discard(connection.InboundBuffered())
			return true, err
		}
	}
	if !emittedControl && (work.limit != webSocketDecodeFrameLimit || !w.decoder.fragmentedMessageOpen()) {
		return false, nil
	}
	buffered := connection.InboundBuffered()
	if emittedControl && buffered >= maxWebSocketControlInputBytes-w.controlInputBytes {
		// The limits above close control floods. Other input behind one control
		// frame waits without new socket reads until the owner decodes it.
		if w.pauseRead(connection) {
			return false, nil
		}
		_, err := connection.Discard(buffered)
		return true, err
	}
	if buffered <= maxWebSocketControlInputBytes {
		return false, nil
	}
	// Small fragments are not a flood by themselves: Chromium splits large
	// messages and can send fragments of about 100 bytes. The owner decodes
	// them at the armDrainWake pace while socket reads wait.
	if w.pauseRead(connection) {
		return false, nil
	}
	_, err := connection.Discard(buffered)
	return true, err
}

// pauseRead stops socket reads while the owner still has retained input to
// decode or a frame waits for input budget. One flag covers every reason:
// the owner continues through its own wakes (continuation, armDrainWake,
// uplink results, the budget retry timer) and resumes reads only after a
// callback in which the decoder needs more input. gnet's ResumeRead then
// finds no work and enables reads without a decode loop of its own.
func (w *webSocketConnection) pauseRead(connection any) bool {
	controller, ok := connection.(gnet.ReadController)
	if !ok || controller.PauseRead() != nil {
		return false
	}
	w.readPaused = true
	return true
}

func (w *webSocketConnection) resumeRead(connection gnet.Conn) error {
	if !w.readPaused {
		return nil
	}
	w.readPaused = false
	return connection.(gnet.ReadController).ResumeRead()
}

// pauseReadForUplink holds a deferred frame while uplinks are pending. Each
// uplink result wakes the owner, which then retries the frame.
func (w *webSocketConnection) pauseReadForUplink(connection gnet.Conn) bool {
	return w.uplinkPending != 0 && w.pauseRead(connection)
}

// pauseReadForInput holds a frame that the input budgets cannot admit. With a
// pending uplink, its result retries the frame. Otherwise other lanes, other
// sessions, or the session's own queues hold the budget and do not wake this
// connection, so it retries like a blocked uplink: every backpressureRetry,
// until backpressureTimeout passes without decoding progress. Then, for a
// frame that no budget can admit, or without read control, it returns false
// and the caller closes the connection.
func (w *webSocketConnection) pauseReadForInput(connection gnet.Conn) bool {
	if w.inputOverLimit {
		return false
	}
	if w.uplinkPending != 0 {
		return w.pauseRead(connection)
	}
	now := time.Now()
	if w.budgetWaitSince.IsZero() {
		w.budgetWaitSince = now
	} else if now.Sub(w.budgetWaitSince) >= w.backpressureTimeout {
		return false
	}
	if !w.pauseRead(connection) {
		return false
	}
	w.stopBudgetRetry()
	// A late timer only adds a harmless retry.
	w.budgetRetry = time.AfterFunc(w.backpressureRetry, func() { _ = connection.Wake(nil) })
	return true
}

// clearBudgetWait ends a budget wait once the held frame is admitted or
// fails for another reason. A later failure starts a new wait.
func (w *webSocketConnection) clearBudgetWait(connection gnet.Conn) {
	if w.budgetWaitSince.IsZero() {
		return
	}
	w.budgetWaitSince = time.Time{}
	w.stopBudgetRetry()
	w.refreshDeferredLiveness(connection)
}

func (w *webSocketConnection) stopBudgetRetry() {
	if w.budgetRetry != nil {
		w.budgetRetry.Stop()
		w.budgetRetry = nil
	}
}

// inputWaiting reports a pending uplink or a budget wait. Either one holds
// the client's later frames, including pongs, behind earlier input.
func (w *webSocketConnection) inputWaiting() bool {
	return w.uplinkPending != 0 || !w.budgetWaitSince.IsZero()
}

// refreshDeferredLiveness gives a fresh liveness period after a liveness
// expiry that a pending uplink or a budget wait deferred.
func (w *webSocketConnection) refreshDeferredLiveness(connection gnet.Conn) {
	if w.livenessExpired && !w.inputWaiting() && w.phase == webSocketOpen {
		w.touchLiveness(connection)
	}
}

func (w *webSocketConnection) hasDenseControlSuffix(input []byte) bool {
	for range maxWebSocketOutboundMessages {
		header, headerBytes, complete, err := decodeWebSocketHeader(input)
		if err != nil || !complete || header.OpCode != ws.OpPing && header.OpCode != ws.OpPong ||
			ws.CheckHeader(header, w.decoder.state) != nil {
			return false
		}
		frameBytes := headerBytes + int(header.Length)
		if frameBytes > len(input) {
			return false
		}
		input = input[frameBytes:]
	}
	return true
}

func (w *webSocketConnection) start(connection gnet.Conn) {
	w.phase = webSocketOpen
	if w.manager != nil {
		w.manager.webSocketsActive.Add(1)
		w.metricsActive = true
	}
	w.touchLiveness(connection)
	w.armHeartbeat(connection)
	w.workers.Go(func() { w.uplinkLoop(connection) })
	w.workers.Go(func() { w.downlinkLoop(connection) })
	w.workers.Go(func() {
		select {
		case <-w.session.doneChannel():
			w.fail(connection, ws.StatusNormalClosure, "session_closed")
		case <-w.ctx.Done():
		}
	})
}

func (w *webSocketConnection) uplinkLoop(connection gnet.Conn) {
	sequence := uint64(1)
	for {
		select {
		case input := <-w.inbound:
			code := w.processUplink(sequence, input)
			if w.ctx.Err() != nil {
				return
			}
			select {
			case w.uplinkResults <- webSocketUplinkResult{code: code}:
				_ = connection.Wake(nil)
			case <-w.ctx.Done():
				return
			}
			if code != 0 {
				return
			}
			sequence++
		case <-w.ctx.Done():
			return
		}
	}
}

func (w *webSocketConnection) processUplink(
	sequence uint64,
	input webSocketInbound,
) ws.StatusCode {
	defer func() {
		input.body = nil
		input.fragments = nil
		input.reservation.Release()
	}()
	if input.chunked {
		size := input.payloadBytes
		if !input.reservation.grow(size) {
			if w.sessionClosed() {
				return ws.StatusNormalClosure
			}
			return ws.StatusInternalServerError
		}
		first := input.body
		input.body = make([]byte, size)
		offset := copy(input.body, first)
		for input.fragments != nil {
			offset += copy(input.body[offset:], input.fragments.payload)
			input.fragments = input.fragments.next
		}
		if offset != size {
			return ws.StatusInternalServerError
		}
	}
	deadline := time.NewTimer(w.backpressureTimeout)
	defer deadline.Stop()
	retry := time.NewTicker(w.backpressureRetry)
	defer retry.Stop()
	digest := xxh3.Hash128(input.body).Bytes()
	for {
		acknowledged, err := input.reservation.session.processUp(sequence, input.body, w.lane, digest)
		if err == nil && acknowledged == sequence {
			return 0
		}
		if errors.Is(err, ErrClosed) && w.sessionClosed() {
			return ws.StatusNormalClosure
		}
		if err == nil || !errors.Is(err, ErrBackpressure) {
			return ws.StatusProtocolError
		}
		select {
		case <-w.ctx.Done():
			return ws.StatusNormalClosure
		case <-deadline.C:
			return ws.StatusInternalServerError
		case <-retry.C:
		}
	}
}

// sessionClosed separates a session close from a lane failure with the same
// error. The uplink worker reports only a session close as a normal closure.
func (w *webSocketConnection) sessionClosed() bool {
	select {
	case <-w.session.doneChannel():
		return true
	default:
		return false
	}
}

func (w *webSocketConnection) downlinkLoop(connection gnet.Conn) {
	cursor := uint64(0)
	for {
		var body []byte
		var next uint64
		var laneClosed bool
		var lease *PollLease
		var err error
		if w.lane != nil {
			body, next, laneClosed, lease, err = w.lane.pollCarrierShared(w.ctx, cursor)
		} else {
			body, next, lease, err = w.session.pollCarrierShared(w.ctx, cursor)
		}
		if err != nil {
			if w.ctx.Err() == nil {
				if errors.Is(err, ErrClosed) {
					// session_closed can race this failure for the one slot.
					reason := "session_closed"
					if !w.sessionClosed() {
						reason = "lane_closed"
					}
					w.fail(connection, ws.StatusNormalClosure, reason)
				} else {
					w.fail(connection, ws.StatusProtocolError, "downlink_error")
				}
			}
			return
		}
		if laneClosed {
			w.fail(connection, ws.StatusNormalClosure, "lane_closed")
			return
		}
		if len(body) == 0 {
			lease.Release()
			continue
		}
		message := webSocketMessage{typeID: webSocketMessageBinary, payload: body}
		cursor = next
		item := &webSocketOutbound{message: message, lease: lease, done: make(chan error, 1)}
		if !w.sendOutbound(connection, item) {
			return
		}
	}
}

func (w *webSocketConnection) sendOutbound(connection gnet.Conn, item *webSocketOutbound) bool {
	if w.enqueueOutbound(item) {
		_ = connection.Wake(nil)
	} else {
		item.lease.Release()
		if w.ctx.Err() == nil {
			w.fail(connection, ws.StatusInternalServerError, "output_capacity")
		}
		return false
	}
	select {
	case err := <-item.done:
		return err == nil
	case <-w.ctx.Done():
		return false
	}
}

func (w *webSocketConnection) enqueueOutbound(item *webSocketOutbound) bool {
	w.queueMu.Lock()
	defer w.queueMu.Unlock()
	if w.closed {
		return false
	}
	select {
	case w.outbound <- item:
		return true
	default:
		return false
	}
}

func (w *webSocketConnection) fail(connection gnet.Conn, code ws.StatusCode, reason string) {
	if w.ctx.Err() != nil {
		return
	}
	select {
	case w.failures <- webSocketFailure{code: code, reason: reason}:
	default:
	}
	_ = connection.Wake(nil)
}

// touchLiveness reuses one timer. The owner loop compares the newest expiry
// time, so a stale timer callback cannot close a refreshed connection.
func (w *webSocketConnection) touchLiveness(connection gnet.Conn) {
	if w.phase != webSocketOpen {
		return
	}
	w.livenessID++
	w.livenessExpired = false
	idle := 2 * w.session.timeouts.LongPoll
	w.livenessAt = time.Now().Add(idle)
	if w.liveness == nil {
		w.liveness = time.AfterFunc(idle, func() { w.livenessTimerFired(connection) })
		return
	}
	w.liveness.Reset(idle)
}

func (w *webSocketConnection) livenessTimerFired(connection gnet.Conn) {
	_ = connection.EventLoop().Execute(context.Background(), gnet.RunnableFunc(func(context.Context) error {
		if w.phase != webSocketOpen || time.Now().Before(w.livenessAt) {
			return nil
		}
		if w.inputWaiting() {
			w.livenessExpired = true
			return nil
		}
		w.noteClose("liveness_timeout", 0)
		return connection.EventLoop().Close(connection)
	}))
}

func (w *webSocketConnection) armHeartbeat(connection gnet.Conn) {
	if w.phase != webSocketOpen {
		return
	}
	if w.heartbeat != nil {
		w.heartbeat.Stop()
	}
	w.heartbeatID++
	id := w.heartbeatID
	w.heartbeat = time.AfterFunc(w.session.timeouts.LongPoll, func() {
		_ = connection.EventLoop().Execute(context.Background(), gnet.RunnableFunc(func(context.Context) error {
			if w.phase != webSocketOpen || w.heartbeatID != id {
				return nil
			}
			if !w.heartbeatPending {
				w.heartbeatDue = true
				w.enqueueHeartbeat(connection)
			}
			w.armHeartbeat(connection)
			return nil
		}))
	})
}

func (w *webSocketConnection) enqueueHeartbeat(connection gnet.Conn) {
	if w.phase != webSocketOpen || !w.heartbeatDue || w.heartbeatPending {
		return
	}
	item := &webSocketOutbound{message: webSocketMessage{typeID: webSocketMessagePing}, heartbeat: true}
	if w.enqueueOutbound(item) {
		w.heartbeatDue = false
		w.heartbeatPending = true
		_ = connection.Wake(nil)
	}
}

func (w *webSocketConnection) stopHeartbeat() {
	w.heartbeatID++
	w.heartbeatDue = false
	if w.heartbeat != nil {
		w.heartbeat.Stop()
		w.heartbeat = nil
	}
}

func (w *webSocketConnection) beginClose(
	connection gnet.Conn,
	code ws.StatusCode,
	payload []byte,
) bool {
	if w.phase == webSocketClosing {
		return true
	}
	w.noteClose("server_close", code)
	w.phase = webSocketClosing
	w.cancel()
	w.stopHeartbeat()
	w.stopBudgetRetry()
	// The closing phase discards input without decoding it. Read it again,
	// so unread input does not turn the close into a TCP reset. ResumeRead
	// fails only for a closed connection.
	_ = w.resumeRead(connection)
	w.livenessID++
	if w.liveness != nil {
		w.liveness.Stop()
		w.liveness = nil
	}
	w.releaseInbound()
	closePayload := payload
	if len(closePayload) == 0 && code != 0 {
		closePayload = make([]byte, 2)
		binary.BigEndian.PutUint16(closePayload, uint16(code))
	}
	item := &webSocketOutbound{
		message:    webSocketMessage{typeID: webSocketMessageClose, payload: closePayload},
		done:       make(chan error, 1),
		closeAfter: true,
	}
	if w.enqueueOutbound(item) {
		_ = connection.Wake(nil)
		return true
	}
	return false
}

func (w *webSocketConnection) releaseInbound() {
	if w.decoder != nil {
		w.decoder.Reset()
	}
	if w.fragmentReservation != nil {
		w.fragmentReservation.Release()
		w.fragmentReservation = nil
	}
	for {
		select {
		case input := <-w.inbound:
			input.reservation.Release()
		default:
			return
		}
	}
}

func (w *webSocketConnection) close() {
	w.closeOnce.Do(func() {
		w.reportClose()
		if w.metricsActive {
			w.manager.webSocketsActive.Add(-1)
			w.manager.webSocketCloses[webSocketCloseReasonFor(w.closeReason)].Add(1)
			w.metricsActive = false
		}
		w.queueMu.Lock()
		w.closed = true
		w.cancel()
		w.stopHeartbeat()
		w.stopBudgetRetry()
		w.livenessID++
		if w.liveness != nil {
			w.liveness.Stop()
		}
		w.releaseInbound()
		w.finishCurrent(errors.New("WebSocket connection closed"))
		for {
			select {
			case item := <-w.outbound:
				if item.heartbeat {
					w.heartbeatPending = false
				}
				item.lease.Release()
				select {
				case item.done <- ErrClosed:
				default:
				}
			default:
				w.queueMu.Unlock()
				if w.lane != nil {
					w.lane.Release()
				} else {
					w.session.Close()
				}
				return
			}
		}
	})
}

func (w *webSocketConnection) finishCurrent(err error) bool {
	if w.current == nil {
		return false
	}
	item := w.current
	w.current = nil
	w.asyncWritePending = false
	item.writeBatch = nil
	if item.heartbeat {
		w.heartbeatPending = false
	}
	if item.control {
		if w.controlOutputItems <= 0 {
			panic("invalid WEB WebSocket control output count")
		}
		w.controlOutputItems--
	}
	item.lease.Release()
	select {
	case item.done <- err:
	default:
	}
	return item.closeAfter
}

func webSocketHandshakeResponse(upgrade webSocketUpgrade) []byte {
	var response strings.Builder
	response.Grow(256)
	response.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ")
	response.WriteString(upgrade.accept)
	response.WriteString("\r\nSec-WebSocket-Protocol: ")
	response.WriteString(upgrade.protocol)
	response.WriteString("\r\n\r\n")
	return []byte(response.String())
}

func (h *httpEventHandler) upgradeWebSocket(
	connection gnet.Conn,
	state *httpConnectionState,
	request *preparedRequest,
) gnet.Action {
	transport, err := newWebSocketConnection(request.session, request.webSocketLane, h.server.config.Manager)
	if err != nil {
		request.releaseWebSocket()
		return h.writeImmediate(connection, state, h.sanitizedFallback())
	}
	transport.backpressureTimeout = h.server.config.webSocketBackpressureTimeout
	if request.session.diagnostic != nil && h.server.config.OnWebSocketClose != nil {
		transport.diagnostic = &webSocketDiagnostic{
			createdAt: time.Now(),
			onClose:   h.server.config.OnWebSocketClose,
		}
	}
	transport.backpressureRetry = h.server.config.webSocketBackpressureRetry
	request.webSocketLane = nil
	request.webSocketMultiplex = false
	state.beginWebSocket(connection, transport, h.server.config.WriteTimeout)
	err = asyncWriteOwned(connection, [][]byte{webSocketHandshakeResponse(request.webSocket)}, func(current gnet.Conn, writeErr error) error {
		if writeErr != nil {
			return current.EventLoop().Close(current)
		}
		transport.handshakeWritten = true
		return current.Wake(nil)
	})
	if err != nil {
		state.close()
		return gnet.Close
	}
	return gnet.None
}

func (h *httpEventHandler) onWebSocketTraffic(
	connection gnet.Conn,
	state *httpConnectionState,
	transport *webSocketConnection,
) gnet.Action {
	if transport.phase == webSocketHandshake {
		if !transport.handshakeWritten {
			if connection.InboundBuffered() != 0 {
				return gnet.Close
			}
			return gnet.None
		}
		if connection.OutboundBuffered() != 0 {
			if connection.InboundBuffered() != 0 {
				return gnet.Close
			}
			// The owned output release wakes this connection after the drain.
			return gnet.None
		}
		state.invalidateDeadline()
		transport.start(connection)
	}
	select {
	case failure := <-transport.failures:
		transport.noteClose(failure.reason, failure.code)
		if !transport.beginClose(connection, failure.code, nil) {
			return gnet.Close
		}
	default:
	}
uplinkResults:
	for {
		select {
		case result := <-transport.uplinkResults:
			if transport.uplinkPending <= 0 {
				return gnet.Close
			}
			transport.uplinkPending--
			if result.code != 0 {
				reason := "uplink_error"
				if result.code == ws.StatusNormalClosure {
					reason = "session_closed"
				}
				transport.noteClose(reason, result.code)
				if !transport.beginClose(connection, result.code, nil) {
					return gnet.Close
				}
			}
		default:
			break uplinkResults
		}
	}
	transport.refreshDeferredLiveness(connection)
	if transport.phase == webSocketClosing {
		// A blocked close write can span many read callbacks. Drop each read
		// without decoding it; the existing write deadline still bounds close.
		if _, err := connection.Discard(connection.InboundBuffered()); err != nil {
			return gnet.Close
		}
	}
	if action := h.pumpWebSocketWrites(connection, state, transport); action != gnet.None {
		return action
	}
	transport.resetControlBurstIfDrained(connection)
	if transport.phase != webSocketOpen {
		return gnet.None
	}

	buffered := connection.InboundBuffered()
	if buffered == 0 {
		if err := transport.resumeRead(connection); err != nil {
			return gnet.Close
		}
		return gnet.None
	}
	peeked, err := connection.Peek(min(buffered, maxWebSocketPayloadBytesPerTraffic))
	if err != nil {
		return gnet.Close
	}
	if !transport.canDecodeWhileUplinkPending(peeked) {
		// Deferred control or invalid frames, or an incomplete header, still
		// occupy gnet's input buffer while the uplink worker retries
		// backpressure. Socket reads continue up to one quantum and stop past
		// it until an uplink result.
		if buffered <= maxWebSocketControlInputBytes {
			if err := transport.resumeRead(connection); err != nil {
				return gnet.Close
			}
			return gnet.None
		}
		if transport.pauseReadForUplink(connection) {
			return gnet.None
		}
		if _, err := connection.Discard(buffered); err != nil {
			return gnet.Close
		}
		transport.noteClose("input_capacity", ws.StatusInternalServerError)
		if !transport.beginClose(connection, ws.StatusInternalServerError, nil) {
			return gnet.Close
		}
		return h.pumpWebSocketWrites(connection, state, transport)
	}
	// A close frame must not overtake queued uplink messages, so every
	// control frame waits for them, also after a fragment in this window.
	transport.decoder.deferControl = transport.uplinkPending != 0
	consumed, work, message, emitted, decodeErr := transport.decoder.decodeWindow(
		peeked,
		maxWebSocketPayloadBytesPerTraffic,
	)
	if !errors.Is(decodeErr, errWebSocketResource) {
		transport.clearBudgetWait(connection)
	}
	emittedControl := emitted && (message.typeID == webSocketMessagePing ||
		message.typeID == webSocketMessagePong || message.typeID == webSocketMessageClose)
	denseControlSuffix := emittedControl && transport.hasDenseControlSuffix(peeked[consumed:])
	if consumed != 0 {
		if _, err := connection.Discard(consumed); err != nil {
			return gnet.Close
		}
	}
	unreadOverflow, boundErr := transport.boundUnreadInput(
		connection,
		work,
		message,
		emitted,
		emittedControl,
		denseControlSuffix,
	)
	if boundErr != nil {
		return gnet.Close
	}
	if unreadOverflow {
		transport.noteClose("input_capacity", ws.StatusInternalServerError)
		if !transport.beginClose(connection, ws.StatusInternalServerError, nil) {
			return gnet.Close
		}
		action := h.pumpWebSocketWrites(connection, state, transport)
		transport.resetControlBurstIfDrained(connection)
		return action
	}
	if decodeErr != nil {
		if !errors.Is(decodeErr, errWebSocketResource) || !transport.pauseReadForInput(connection) {
			code := ws.StatusProtocolError
			switch {
			case errors.Is(decodeErr, errWebSocketTooLarge) || transport.inputOverLimit:
				code = ws.StatusMessageTooBig
			case errors.Is(decodeErr, errWebSocketResource):
				code = ws.StatusInternalServerError
			}
			transport.noteClose("decode_error", code)
			if !transport.beginClose(connection, code, nil) {
				return gnet.Close
			}
		}
	} else if emitted {
		switch message.typeID {
		case webSocketMessageBinary:
			if d := transport.diagnostic; d != nil {
				d.receivedBytes += uint64(message.payloadBytes)
			}
			input := webSocketInbound{
				body:         message.payload,
				fragments:    message.fragments,
				payloadBytes: message.payloadBytes,
				chunked:      message.chunked,
				reservation:  transport.fragmentReservation,
			}
			transport.fragmentReservation = nil
			admitted := input.reservation.settle()
			// Keep worst-case prepay while decoding. A complete, bounded frame
			// walk returns surplus before this body joins the Desktop burst queue.
			if cost, items, valid := input.applicationBound(); admitted && valid {
				admitted = input.reservation.session.sealApplication(cost, items)
			}
			if !admitted {
				// Settling and sealing fail only after the session closed.
				input.reservation.Release()
				transport.noteClose("session_closed", ws.StatusNormalClosure)
				if !transport.beginClose(connection, ws.StatusNormalClosure, nil) {
					return gnet.Close
				}
				break
			}
			select {
			case transport.inbound <- input:
				transport.uplinkPending++
				transport.touchLiveness(connection)
			default:
				input.reservation.Release()
				transport.noteClose("input_capacity", 0)
				return gnet.Close
			}
		case webSocketMessagePing:
			if !h.enqueueWebSocketControl(transport, webSocketMessage{typeID: webSocketMessagePong, payload: message.payload}, false) {
				return gnet.Close
			}
		case webSocketMessagePong:
			transport.touchLiveness(connection)
		case webSocketMessageClose:
			var peerCloseCode uint16
			if len(message.payload) >= 2 {
				peerCloseCode = binary.BigEndian.Uint16(message.payload)
				if peerCloseCode == bridgeFailureCloseCode && transport.session.diagnostic != nil && h.server.config.OnBridgeFailure != nil {
					if failure, valid := parseBridgeFailureClose(message.payload[2:]); valid {
						transport.session.diagnostic.report(failure, transport.session.carrier, "websocket_close", h.server.config.OnBridgeFailure)
					}
				}
			}
			if d := transport.diagnostic; d != nil {
				d.peerCloseCode = peerCloseCode
			}
			transport.noteClose("peer_close", ws.StatusCode(peerCloseCode))
			if !transport.beginClose(connection, 0, message.payload) {
				return gnet.Close
			}
		}
	}
	if consumed != 0 && connection.InboundBuffered() != 0 && transport.phase == webSocketOpen {
		buffered := connection.InboundBuffered()
		peeked, peekErr := connection.Peek(min(buffered, maxWebSocketPayloadBytesPerTraffic))
		if peekErr != nil {
			return gnet.Close
		}
		if transport.canDecodeWhileUplinkPending(peeked) {
			if work.limit == webSocketDecodeFrameLimit {
				state.armDrainWake(connection)
			} else {
				_ = connection.Wake(nil)
			}
		}
	}
	// Socket reads continue once the decoder needs more input: nothing is
	// buffered, or it stopped without a limit or an event in a window that
	// held all buffered input.
	if transport.readPaused && transport.phase == webSocketOpen && decodeErr == nil &&
		(connection.InboundBuffered() == 0 ||
			(!emitted && work.limit == webSocketDecodeNoLimit && len(peeked) == buffered)) {
		if err := transport.resumeRead(connection); err != nil {
			return gnet.Close
		}
	}
	action := h.pumpWebSocketWrites(connection, state, transport)
	transport.resetControlBurstIfDrained(connection)
	return action
}

func (h *httpEventHandler) enqueueWebSocketControl(
	transport *webSocketConnection,
	message webSocketMessage,
	closeAfter bool,
) bool {
	item := &webSocketOutbound{
		message: message, done: make(chan error, 1), control: true, closeAfter: closeAfter,
	}
	if !transport.enqueueOutbound(item) {
		return false
	}
	transport.controlOutputItems++
	return true
}

func (h *httpEventHandler) pumpWebSocketWrites(
	connection gnet.Conn,
	state *httpConnectionState,
	transport *webSocketConnection,
) gnet.Action {
	if transport.current != nil {
		if transport.asyncWritePending {
			return gnet.None
		}
		if connection.OutboundBuffered() != 0 {
			// The owned output release wakes this connection after the drain.
			return gnet.None
		}
		state.invalidateDeadline()
		if transport.finishCurrent(nil) {
			return gnet.Close
		}
	}
	item := (*webSocketOutbound)(nil)
	select {
	case item = <-transport.outbound:
	default:
		return gnet.None
	}
	// A full queue defers heartbeat admission until the writer frees a slot.
	transport.enqueueHeartbeat(connection)
	header, payload, err := encodeWebSocketServerParts(item.message)
	if err != nil {
		if item.heartbeat {
			transport.heartbeatPending = false
		}
		item.lease.Release()
		transport.noteClose("encode_error", 0)
		select {
		case item.done <- err:
		default:
		}
		return gnet.Close
	}
	item.writeBatch = [][]byte{header}
	if len(payload) != 0 {
		item.writeBatch = append(item.writeBatch, payload)
	}
	transport.current = item
	transport.asyncWritePending = true
	state.armWriteDeadline(connection, h.server.config.WriteTimeout)
	if err := asyncWriteOwned(connection, item.writeBatch, func(current gnet.Conn, writeErr error) error {
		transport.asyncWritePending = false
		if writeErr != nil {
			transport.noteClose("write_error", 0)
			if d := transport.diagnostic; d != nil {
				d.closeError = diagnosticNetworkError(writeErr)
			}
			transport.finishCurrent(writeErr)
			return current.EventLoop().Close(current)
		}
		if d := transport.diagnostic; d != nil && item.message.typeID == webSocketMessageBinary {
			d.sentBytes += uint64(len(item.message.payload))
		}
		return current.Wake(nil)
	}); err != nil {
		transport.noteClose("write_error", 0)
		if d := transport.diagnostic; d != nil {
			d.closeError = diagnosticNetworkError(err)
		}
		transport.finishCurrent(err)
		return gnet.Close
	}
	return gnet.None
}
