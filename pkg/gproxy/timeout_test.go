package gproxy

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/panjf2000/gnet/v2"

	"github.com/scratch-net/telego/internal/testutil/loopback"
)

func TestHandshakeTimeout_SilentConnection(t *testing.T) {
	cfg := &Config{
		HandshakeTimeout: 2 * time.Second,
		Secrets: []Secret{
			{Name: "test", Key: []byte("0123456789abcdef"), Host: "example.com"},
		},
	}

	logger := &testLogger{}
	handler := NewProxyHandler(cfg, logger)

	var engPtr atomic.Pointer[gnet.Engine]
	address, err := loopback.Start(func(address string) error {
		cfg.BindAddr = address
		ready := make(chan struct{})
		wrapper := &engineCaptureHandler{
			ProxyHandler: handler,
			engPtr:       &engPtr,
			ready:        ready,
		}
		errCh := make(chan error, 1)
		go func() {
			errCh <- gnet.Run(wrapper, "tcp://"+address,
				gnet.WithNumEventLoop(1),
			)
		}()
		select {
		case <-ready:
			return nil
		case err := <-errCh:
			return err
		case <-time.After(5 * time.Second):
			return errors.New("timeout waiting for server to start")
		}
	})
	if err != nil {
		t.Fatalf("server failed to start: %v", err)
	}

	defer func() {
		if eng := engPtr.Load(); eng != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			(*eng).Stop(ctx)
		}
	}()

	// Open a silent connection (no data sent)
	conn, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatalf("failed to connect: %v", err)
	}
	defer conn.Close()

	// Give gnet event loop time to process
	time.Sleep(100 * time.Millisecond)

	active := handler.activeConns.Load()
	if active != 1 {
		t.Fatalf("expected 1 active conn, got %d", active)
	}

	// Wait for handshake timeout (2s + 1s buffer)
	time.Sleep(3 * time.Second)

	active = handler.activeConns.Load()
	if active != 0 {
		t.Fatalf("expected 0 active conns after timeout, got %d (leak!)", active)
	}

	t.Logf("handshake timeout worked: silent connection closed after ~2s")
}
