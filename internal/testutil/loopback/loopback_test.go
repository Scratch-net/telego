package loopback

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"syscall"
	"testing"
)

func TestStartUsesPortsBelowTheEphemeralRange(t *testing.T) {
	low := ephemeralLow()
	for range 32 {
		address, err := Start(func(string) error { return nil })
		if err != nil {
			t.Fatal(err)
		}
		_, portText, err := net.SplitHostPort(address)
		if err != nil {
			t.Fatal(err)
		}
		port, err := strconv.Atoi(portText)
		if err != nil || port < lowestPort || port >= low {
			t.Fatalf("port %s outside [%d, %d)", portText, lowestPort, low)
		}
	}
}

func TestStartRetriesOnlyBindConflicts(t *testing.T) {
	conflicts := 0
	address, err := Start(func(string) error {
		if conflicts < 3 {
			conflicts++
			return fmt.Errorf("bind: %w", os.NewSyscallError("bind", syscall.EADDRINUSE))
		}
		return nil
	})
	if err != nil || address == "" || conflicts != 3 {
		t.Fatalf("after conflicts: address=%q conflicts=%d err=%v", address, conflicts, err)
	}

	calls := 0
	other := errors.New("configuration error")
	if _, err := Start(func(string) error { calls++; return other }); !errors.Is(err, other) || calls != 1 {
		t.Fatalf("other error: calls=%d err=%v", calls, err)
	}

	calls = 0
	if _, err := Start(func(string) error { calls++; return syscall.EADDRINUSE }); !errors.Is(err, syscall.EADDRINUSE) || calls != attempts {
		t.Fatalf("persistent conflict: calls=%d err=%v", calls, err)
	}
}

func TestStartBindsTheReturnedAddress(t *testing.T) {
	var listener net.Listener
	address, err := Start(func(address string) error {
		var err error
		listener, err = net.Listen("tcp", address)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if listener.Addr().String() != address {
		t.Fatalf("listener %s, returned %s", listener.Addr(), address)
	}
}
