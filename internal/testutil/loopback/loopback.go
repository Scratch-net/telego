// Package loopback starts test servers on free loopback TCP ports.
// Production code must not import this test helper.
package loopback

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
)

const (
	attempts = 16
	// lowestPort keeps test listeners away from the well-known and common
	// service ports.
	lowestPort = 20000
	// linuxEphemeralLow is the Linux default start of ip_local_port_range.
	linuxEphemeralLow = 32768
)

// Start calls start with a free loopback TCP address and returns it.
//
// A port from net.Listen("127.0.0.1:0") is in the ephemeral range, and the
// kernel can assign it to any outgoing connection after the probe closes and
// before start binds it. Start uses ports below that range, which the kernel
// does not assign by itself. When another listener binds the same port
// first, start fails with EADDRINUSE and Start retries with another port.
// Other errors from start return at once.
func Start(start func(address string) error) (string, error) {
	err := errors.New("no attempt")
	for range attempts {
		address, probeErr := freeAddress()
		if probeErr != nil {
			return "", probeErr
		}
		if err = start(address); err == nil || !errors.Is(err, syscall.EADDRINUSE) {
			return address, err
		}
	}
	return "", fmt.Errorf("loopback port still in use after %d attempts: %w", attempts, err)
}

// freeAddress returns a loopback address whose port is below the ephemeral
// range and has no listener now.
func freeAddress() (string, error) {
	low := ephemeralLow()
	for range attempts {
		port := lowestPort + rand.IntN(low-lowestPort)
		address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
		listener, err := net.Listen("tcp", address)
		if err != nil {
			continue
		}
		if err := listener.Close(); err != nil {
			return "", err
		}
		return address, nil
	}
	return "", fmt.Errorf("no free loopback port from %d to %d", lowestPort, low-1)
}

// ephemeralLow returns the first port that the kernel assigns automatically.
func ephemeralLow() int {
	data, err := os.ReadFile("/proc/sys/net/ipv4/ip_local_port_range")
	if err == nil {
		if fields := strings.Fields(string(data)); len(fields) == 2 {
			if low, err := strconv.Atoi(fields[0]); err == nil && low > lowestPort {
				return low
			}
		}
	}
	return linuxEphemeralLow
}
