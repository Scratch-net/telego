package webproxy

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	queueItemCost                = 256
	controlReserveExtraItems     = 16
	controlReserveItemsPerStream = 3
	maxCarrierBatchBytes         = 2 * 1024 * 1024
)

var ErrInvalidManagerConfig = errors.New("invalid WEB session manager configuration")

// DialContextFunc opens the fixed backend connection for one WEB stream.
type DialContextFunc func(ctx context.Context, network, address string) (net.Conn, error)

// BackendDialContextFunc opens one WEB backend stream with its validated client
// IP. Integrations use this seam to prepend a trusted internal PROXY header.
type BackendDialContextFunc func(ctx context.Context, network, address, clientIP string) (net.Conn, error)

// Limits bounds every resource owned by the serialized HTTPS session manager.
// Start with DefaultLimits and change only values that an operator needs to tune.
type Limits struct {
	CarrierBatchBytes         int
	MaxBodyBytes              int
	MaxStreamsPerSession      int
	MaxClosedStreamIDs        int
	MaxPendingPerSession      int
	MaxPendingGlobal          int
	MaxPendingItemsPerSession int
	MaxPendingItemsGlobal     int
	MaxBootstraps             int
	MaxSessions               int
	MaxClosedTokens           int
	MaxStreams                int
	MaxBackendDialsInFlight   int
}

// DefaultLimits returns the protocol reference defaults for serialized HTTPS.
func DefaultLimits() Limits {
	return Limits{
		CarrierBatchBytes:         2 * 1024 * 1024,
		MaxBodyBytes:              2 * 1024 * 1024,
		MaxStreamsPerSession:      128,
		MaxClosedStreamIDs:        4096,
		MaxPendingPerSession:      32 * 1024 * 1024,
		MaxPendingGlobal:          512 * 1024 * 1024,
		MaxPendingItemsPerSession: 16 * 1024,
		MaxPendingItemsGlobal:     256 * 1024,
		MaxBootstraps:             512,
		MaxSessions:               128,
		MaxClosedTokens:           2048,
		MaxStreams:                4096,
		MaxBackendDialsInFlight:   256,
	}
}

// Timeouts controls backend establishment, long polling, and disconnected
// session retention.
type Timeouts struct {
	BackendDial       time.Duration
	LongPoll          time.Duration
	ReconnectGrace    time.Duration
	BootstrapLifetime time.Duration
}

// DefaultTimeouts returns the protocol reference defaults.
func DefaultTimeouts() Timeouts {
	return Timeouts{
		BackendDial:       5 * time.Second,
		LongPoll:          25 * time.Second,
		ReconnectGrace:    2 * time.Minute,
		BootstrapLifetime: 2 * time.Minute,
	}
}

// ManagerConfig supplies the already-derived WEB profiles and the one local
// backend accepted for every logical stream. Backend can be numeric loopback
// TCP or an absolute Unix-socket path, with an optional unix:// prefix.
type ManagerConfig struct {
	// DebugDiagnostics enables bounded reconnect diagnostics. Disabled by default.
	DebugDiagnostics bool
	// DownlinkFrameBytes caps each encoded downlink DATA frame. Zero keeps
	// 64 KiB backend reads and 1 MiB frame coalescing. Set it with a small
	// CarrierBatchBytes so that one frame cannot exceed the batch target.
	DownlinkFrameBytes int
	// StreamDownload lets the https carrier keep one downlink response open
	// and append frames to it. The bridge must ask for it on each poll.
	// DefaultManagerConfig turns it on; other carriers ignore it.
	StreamDownload bool
	// WebSocketFairQueue schedules multiplexed WebSocket downlink messages
	// fairly across streams and caps each message at 160 KiB.
	// DefaultManagerConfig turns it on; other carriers ignore it.
	WebSocketFairQueue bool
	// PadFirstFrames adds one PAD frame to each of the first downlink
	// batches of https and websocket sessions. Lanes carriers ignore it.
	PadFirstFrames     bool
	Profiles           []Profile
	Backend            string
	Carrier            CarrierMode
	Limits             Limits
	Timeouts           Timeouts
	DialContext        DialContextFunc
	BackendDialContext BackendDialContextFunc
	BackendFactory     BackendFactory
}

// DefaultManagerConfig constructs a complete configuration using the protocol
// reference limits and the standard library TCP dialer.
func DefaultManagerConfig(profiles []Profile, backend string) ManagerConfig {
	return ManagerConfig{
		StreamDownload:     true,
		WebSocketFairQueue: true,
		Profiles:           profiles,
		Backend:            backend,
		Carrier:            CarrierHTTPS,
		Limits:             DefaultLimits(),
		Timeouts:           DefaultTimeouts(),
	}
}

func validateManagerConfig(config ManagerConfig) error {
	if len(config.Profiles) == 0 {
		return fmt.Errorf("%w: at least one profile is required", ErrInvalidManagerConfig)
	}
	capabilities := make(map[Capability]struct{}, len(config.Profiles))
	for _, profile := range config.Profiles {
		capability := profile.Capability()
		if _, exists := capabilities[capability]; exists {
			return fmt.Errorf("%w: duplicate capability for profile %q", ErrInvalidManagerConfig, profile.Name())
		}
		capabilities[capability] = struct{}{}
	}
	if config.Backend != "" || config.BackendFactory == nil {
		if _, _, err := parseLocalBackend(config.Backend); err != nil {
			return fmt.Errorf("%w: backend: %v", ErrInvalidManagerConfig, err)
		}
	}
	if !config.Carrier.valid() {
		return fmt.Errorf("%w: unsupported carrier mode %q", ErrInvalidManagerConfig, config.Carrier)
	}
	if config.DownlinkFrameBytes != 0 &&
		(config.DownlinkFrameBytes <= FrameHeaderSize || config.DownlinkFrameBytes > maxCarrierBatchBytes) {
		return fmt.Errorf("%w: downlink frame limit must be 0 or hold a header and payload within 2 MiB", ErrInvalidManagerConfig)
	}

	limits := config.Limits
	positive := []int{
		limits.CarrierBatchBytes,
		limits.MaxBodyBytes,
		limits.MaxStreamsPerSession,
		limits.MaxClosedStreamIDs,
		limits.MaxPendingPerSession,
		limits.MaxPendingGlobal,
		limits.MaxPendingItemsPerSession,
		limits.MaxPendingItemsGlobal,
		limits.MaxBootstraps,
		limits.MaxSessions,
		limits.MaxClosedTokens,
		limits.MaxStreams,
		limits.MaxBackendDialsInFlight,
	}
	for _, value := range positive {
		if value <= 0 {
			return fmt.Errorf("%w: all limits must be positive", ErrInvalidManagerConfig)
		}
	}
	if limits.CarrierBatchBytes > maxCarrierBatchBytes || limits.CarrierBatchBytes > limits.MaxBodyBytes {
		return fmt.Errorf("%w: carrier batch exceeds the configured body limit or 2 MiB protocol cap", ErrInvalidManagerConfig)
	}
	if limits.MaxPendingGlobal < limits.MaxPendingPerSession ||
		limits.MaxPendingItemsGlobal < limits.MaxPendingItemsPerSession ||
		limits.MaxStreams < limits.MaxStreamsPerSession ||
		limits.MaxStreams < limits.MaxBackendDialsInFlight {
		return fmt.Errorf("%w: global limits must not be smaller than their local limits", ErrInvalidManagerConfig)
	}
	if _, _, ok := httpUpDiscardLimits(limits); !ok {
		return fmt.Errorf("%w: HTTP upload discard limits overflow", ErrInvalidManagerConfig)
	}
	reserveCost, reserveItems, ok := pendingControlReserve(limits)
	if !ok || reserveCost > limits.MaxPendingPerSession || reserveItems > limits.MaxPendingItemsPerSession {
		return fmt.Errorf("%w: per-session pending limits cannot hold control-frame reserve", ErrInvalidManagerConfig)
	}
	globalReserveCost, okCost := checkedMulInt(reserveCost, limits.MaxSessions)
	globalReserveItems, okItems := checkedMulInt(reserveItems, limits.MaxSessions)
	if !okCost || !okItems || globalReserveCost >= limits.MaxPendingGlobal || globalReserveItems >= limits.MaxPendingItemsGlobal {
		return fmt.Errorf("%w: session control reserves exhaust global pending limits", ErrInvalidManagerConfig)
	}
	if _, _, ok := pendingUplinkReserve(limits); !ok {
		return fmt.Errorf("%w: uplink reserve overflows", ErrInvalidManagerConfig)
	}
	// The backend read of a dial backend waits for downlink room, so the
	// downlink of one session and of all sessions must hold one data frame.
	frameCost := FrameHeaderSize + queueItemCost + 1
	_, _, sessionDownCost, sessionDownItems := sessionDirectionLimits(limits, config.BackendFactory != nil)
	_, _, globalDownBytes, globalDownItems := globalDirectionLimits(limits, config.BackendFactory != nil)
	if sessionDownCost < frameCost || sessionDownItems < 1 || globalDownBytes < int64(frameCost) || globalDownItems < 1 {
		return fmt.Errorf("%w: pending limits cannot hold one downlink data frame", ErrInvalidManagerConfig)
	}
	if config.Carrier.usesWebSocket() {
		// The first frame of a fragmented message prepays a maximum
		// message. Without room for it beside one downlink batch, a
		// fragmented message could never start while the downlink is full.
		upCost, upItems := maxUplinkBatchCharges(limits)
		downCost, downItems, _ := pendingUplinkReserve(limits)
		factory := config.BackendFactory != nil
		sessionCost, sessionItems := sessionPendingBase(limits, factory)
		globalCost, globalItems := globalPendingLimits(limits, factory, pendingUplink)
		if min(sessionCost, globalCost) < upCost+downCost || min(sessionItems, globalItems) < upItems+downItems {
			return fmt.Errorf("%w: WebSocket pending limits cannot hold one maximum message beside one downlink batch", ErrInvalidManagerConfig)
		}
	}

	timeouts := config.Timeouts
	if timeouts.BackendDial <= 0 || timeouts.LongPoll <= 0 ||
		timeouts.ReconnectGrace <= 0 || timeouts.BootstrapLifetime <= 0 {
		return fmt.Errorf("%w: all timeouts must be positive", ErrInvalidManagerConfig)
	}
	return nil
}

func parseLocalBackend(address string) (network, target string, err error) {
	if strings.HasPrefix(address, "unix://") || strings.HasPrefix(address, "/") {
		target = strings.TrimPrefix(address, "unix://")
		if !filepath.IsAbs(target) || target == "/" {
			return "", "", errors.New("unix backend must use an absolute socket path")
		}
		return "unix", target, nil
	}
	address = strings.TrimPrefix(address, "tcp://")
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return "", "", err
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return "", "", errors.New("TCP backend must use a numeric loopback address")
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 1 || portNumber > 65535 {
		return "", "", errors.New("invalid port")
	}
	return "tcp", net.JoinHostPort(host, port), nil
}

// ValidateLocalBackend checks an explicit numeric loopback TCP or Unix target.
func ValidateLocalBackend(address string) error {
	_, _, err := parseLocalBackend(address)
	return err
}

func pendingControlReserve(limits Limits) (int, int, bool) {
	streamItems, ok := checkedMulInt(limits.MaxStreamsPerSession, controlReserveItemsPerStream)
	if !ok {
		return 0, 0, false
	}
	items, ok := checkedAddInt(controlReserveExtraItems, streamItems)
	if !ok {
		return 0, 0, false
	}
	costPerItem := queueItemCost + FrameHeaderSize + 4
	cost, ok := checkedMulInt(items, costPerItem)
	return cost, items, ok
}

func pendingUplinkReserve(limits Limits) (int, int, bool) {
	items := min(limits.MaxBodyBytes/FrameHeaderSize, MaxBatchFrames)
	overhead, ok := checkedMulInt(items, queueItemCost)
	if !ok {
		return 0, 0, false
	}
	cost, ok := checkedAddInt(limits.MaxBodyBytes, overhead)
	return cost, items, ok
}

// webSocketMessageOwnedLimit is the most that one decoded WebSocket message
// owns: its payload and its fragment records. Each of at most MaxBatchFrames
// frames has one record, and one more for each further read quantum of its
// payload. Small message limits cap the records at the message limit.
func webSocketMessageOwnedLimit(limits Limits) int {
	messageLimit := min(limits.MaxBodyBytes, maxWebSocketMessageBytes)
	quanta := (messageLimit + maxWebSocketPayloadBytesPerTraffic - 1) / maxWebSocketPayloadBytesPerTraffic
	return min(2*messageLimit, messageLimit+(MaxBatchFrames+quanta)*webSocketFragmentBytes)
}

// webSocketInputCharges prepays a WebSocket message that owns size bytes:
// its storage, a contiguous copy, and its application to backend queues.
func webSocketInputCharges(limits Limits, size int) (cost, items, copyCost, applyCost int) {
	payload := min(size, limits.MaxBodyBytes, maxWebSocketMessageBytes)
	applyItems := min(payload/FrameHeaderSize, MaxBatchFrames)
	copyCost = payload
	applyCost = payload + applyItems*queueItemCost
	return size + queueItemCost + copyCost + applyCost, 1 + applyItems, copyCost, applyCost
}

// maxUplinkBatchCharges is the largest carrier input reservation that the
// next uplink message needs: a WebSocket message at its owned limit. The next
// HTTP body in sequence costs less.
func maxUplinkBatchCharges(limits Limits) (int, int) {
	cost, items, _, _ := webSocketInputCharges(limits, webSocketMessageOwnedLimit(limits))
	return cost, items
}

// directionReserves splits a base that both directions share. The uplink
// leaves upReserve to the downlink, at least one maximum downlink batch
// (pendingUplinkReserve), and the downlink leaves downReserve to the uplink,
// at least one maximum uplink message. share raises both reserves. A
// direction never leaves so much that it cannot hold one maximum batch of its
// own. A base that holds both maximum batches, which WebSocket carriers
// require, keeps both full reserves.
func directionReserves(
	limits Limits,
	baseCost, baseItems, shareCost, shareItems int,
) (upReserveCost, downReserveCost, upReserveItems, downReserveItems int) {
	upCost, upItems := maxUplinkBatchCharges(limits)
	downCost, downItems, _ := pendingUplinkReserve(limits)
	upReserveCost = min(max(shareCost, downCost), max(0, baseCost-upCost))
	downReserveCost = min(max(shareCost, upCost), max(0, baseCost-downCost))
	upReserveItems = min(max(shareItems, downItems), max(0, baseItems-upItems))
	downReserveItems = min(max(shareItems, upItems), max(0, baseItems-downItems))
	return upReserveCost, downReserveCost, upReserveItems, downReserveItems
}

// sessionDirectionLimits returns the most that carrier input may hold of the
// uplink share of one session, and the most that the downlink may hold of its
// share. See Session.directionPendingLimits.
func sessionDirectionLimits(limits Limits, factory bool) (upCost, upItems, downCost, downItems int) {
	baseCost, baseItems := sessionPendingBase(limits, factory)
	upReserveCost, downReserveCost, upReserveItems, downReserveItems := directionReserves(limits, baseCost, baseItems, 0, 0)
	upCost, upItems = subtractReserve(baseCost, baseItems, upReserveCost, upReserveItems)
	downCost, downItems = subtractReserve(baseCost, baseItems, downReserveCost, downReserveItems)
	return upCost, upItems, downCost, downItems
}

// globalDirectionLimits returns the same across all sessions. See
// Manager.directionBudgetLimits.
func globalDirectionLimits(limits Limits, factory bool) (upBytes, upItems, downBytes, downItems int64) {
	byteLimit, itemLimit := globalPendingLimits(limits, factory, pendingUplink)
	upReserveBytes, downReserveBytes, upReserveItems, downReserveItems :=
		directionReserves(limits, byteLimit, itemLimit, byteLimit/4, itemLimit/4)
	return int64(byteLimit - upReserveBytes), int64(itemLimit - upReserveItems),
		int64(byteLimit - downReserveBytes), int64(itemLimit - downReserveItems)
}

// handoffMargin is how far handoff charges may take the downlink over its
// limit: half the backend handoff reserve, so that backend input keeps the
// other half as headroom, and at least one data frame of one byte, so that
// the backend pump can always move output.
func handoffMargin(limits Limits) (int, int) {
	cost, items := backendHandoffReserve(limits)
	return max(cost/2, FrameHeaderSize+queueItemCost+1), max(items/2, 1)
}

// downlinkExcessHeld is the part of a downlink excess over its limit that
// lies outside the base: the control reserve and, with a backend factory, the
// handoff margin, both for sessions sessions.
func downlinkExcessHeld(limits Limits, factory bool, excessCost, excessItems, sessions int) (int, int) {
	heldCost, heldItems, _ := pendingControlReserve(limits)
	if factory {
		marginCost, marginItems := handoffMargin(limits)
		heldCost += marginCost
		heldItems += marginItems
	}
	return min(max(0, excessCost), heldCost*sessions), min(max(0, excessItems), heldItems*sessions)
}

// sessionPendingBase limits all pending charges of one session when carrier
// input or the downlink reserves. It leaves the control reserve and, with a
// backend factory, the backend handoff reserve.
func sessionPendingBase(limits Limits, factory bool) (int, int) {
	reserveCost, reserveItems, _ := pendingControlReserve(limits)
	if factory {
		cost, items := backendHandoffReserve(limits)
		reserveCost += cost
		reserveItems += items
	}
	return subtractReserve(
		limits.MaxPendingPerSession,
		limits.MaxPendingItemsPerSession,
		reserveCost,
		reserveItems,
	)
}

// globalPendingLimits limits all pending charges across sessions when class
// reserves. Control may use everything. Other classes leave the control
// reserves of all sessions, and with a backend factory the handoff reserves.
func globalPendingLimits(limits Limits, factory bool, class pendingClass) (int, int) {
	byteLimit := limits.MaxPendingGlobal
	itemLimit := limits.MaxPendingItemsGlobal
	if class != pendingControl {
		reserveBytes, reserveItems, _ := pendingControlReserve(limits)
		reserveBytes, _ = checkedMulInt(reserveBytes, limits.MaxSessions)
		reserveItems, _ = checkedMulInt(reserveItems, limits.MaxSessions)
		byteLimit -= reserveBytes
		itemLimit -= reserveItems
	}
	if factory && class != pendingControl && class != pendingHandoff {
		reserveBytes, reserveItems := backendHandoffReserve(limits)
		if class == pendingBackendInput {
			reserveBytes /= 2
			reserveItems /= 2
		}
		byteLimit -= reserveBytes * limits.MaxSessions
		itemLimit -= reserveItems * limits.MaxSessions
	}
	return byteLimit, itemLimit
}

// backendHandoffReserve leaves room for a complete maximum backend response
// to coexist with its carrier encoding. Ordinary carrier admission cannot
// consume it. Small configurations scale the reserve to their actual limits.
func backendHandoffReserve(limits Limits) (int, int) {
	controlBytes, controlItems, _ := pendingControlReserve(limits)
	localBytes := max(0, limits.MaxPendingPerSession-controlBytes)
	localItems := max(0, limits.MaxPendingItemsPerSession-controlItems)
	globalBytes := max(0, limits.MaxPendingGlobal-controlBytes*limits.MaxSessions)
	globalItems := max(0, limits.MaxPendingItemsGlobal-controlItems*limits.MaxSessions)
	bytes := min(2*MaxFramePayload+2*RelayDataChunk, localBytes/2, (globalBytes/limits.MaxSessions)*3/4)
	items := min(8, localItems/4, globalItems/limits.MaxSessions/4)
	return bytes, items
}

func checkedAddInt(left, right int) (int, bool) {
	if left < 0 || right < 0 || left > math.MaxInt-right {
		return 0, false
	}
	return left + right, true
}

func checkedMulInt(left, right int) (int, bool) {
	if left < 0 || right < 0 || (left != 0 && right > math.MaxInt/left) {
		return 0, false
	}
	return left * right, true
}

type boundedSet[T comparable] struct {
	values map[T]struct{}
	order  []T
	next   int
}

func newBoundedSet[T comparable](capacity int) boundedSet[T] {
	return boundedSet[T]{
		values: make(map[T]struct{}, capacity),
		order:  make([]T, 0, capacity),
	}
}

func (s *boundedSet[T]) Contains(value T) bool {
	_, exists := s.values[value]
	return exists
}

func (s *boundedSet[T]) Add(value T) (evicted T, didEvict bool) {
	if s.Contains(value) {
		return evicted, false
	}
	if len(s.order) < cap(s.order) {
		s.order = append(s.order, value)
	} else {
		evicted = s.order[s.next]
		delete(s.values, evicted)
		s.order[s.next] = value
		s.next = (s.next + 1) % len(s.order)
		didEvict = true
	}
	s.values[value] = struct{}{}
	return evicted, didEvict
}
