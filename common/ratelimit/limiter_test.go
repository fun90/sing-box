package ratelimit

import (
	"context"
	"net"
	"testing"

	"github.com/sagernet/sing/common"
	N "github.com/sagernet/sing/common/network"
)

func TestNewLimiterBurst(t *testing.T) {
	// 100 Mbps: burst is ~100ms of traffic, not a full second.
	if got := newLimiter(100).Burst(); got != 1_250_000 {
		t.Fatalf("burst = %d, want 1250000", got)
	}
	// 0.5 Mbps: floor keeps chunking sane.
	if got := newLimiter(0.5).Burst(); got != minBurst {
		t.Fatalf("burst = %d, want %d", got, minBurst)
	}
	if NewLimiters(0, 0) != nil {
		t.Fatal("zero rates must be unlimited")
	}
}

type fakeConn struct {
	net.Conn
	closedWrite bool
	emptyWrites int
}

func (c *fakeConn) CloseWrite() error { c.closedWrite = true; return nil }
func (c *fakeConn) Write(b []byte) (int, error) {
	if len(b) == 0 {
		c.emptyWrites++
	}
	return len(b), nil
}

func TestWrapConnPassthrough(t *testing.T) {
	inner := &fakeConn{}
	conn := WrapConn(context.Background(), inner, nil, newLimiter(1))
	if _, ok := conn.(N.WriteCloser); !ok {
		t.Fatal("CloseWrite must be exposed")
	}
	if _, ok := common.Cast[*fakeConn](conn); !ok {
		t.Fatal("common.Cast must reach the inner conn through Upstream")
	}
	if conn.(N.ReaderWithUpstream).ReaderReplaceable() {
		t.Fatal("limiter must not be unwrapped")
	}
	if _, err := conn.Write(nil); err != nil {
		t.Fatalf("empty write failed: %v", err)
	}
	if inner.emptyWrites != 1 {
		t.Fatalf("empty write not forwarded: got %d, want 1", inner.emptyWrites)
	}
	_ = N.CloseWrite(conn)
	if !inner.closedWrite {
		t.Fatal("CloseWrite not forwarded")
	}
}
