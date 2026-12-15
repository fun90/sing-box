package ratelimit

import (
	"context"
	"net"

	N "github.com/sagernet/sing/common/network"

	"golang.org/x/time/rate"
)

type rateLimitedConn struct {
	net.Conn
	ctx      context.Context
	upload   *rate.Limiter // client→server: throttle Read
	download *rate.Limiter // server→client: throttle Write
}

// WrapConn wraps conn with rate limiting. upload limits reading from conn (client→server),
// download limits writing to conn (server→client). Either may be nil for no limit.
func WrapConn(ctx context.Context, conn net.Conn, upload, download *rate.Limiter) net.Conn {
	return &rateLimitedConn{
		Conn:     conn,
		ctx:      ctx,
		upload:   upload,
		download: download,
	}
}

func (c *rateLimitedConn) Read(b []byte) (n int, err error) {
	n, err = c.Conn.Read(b)
	if n > 0 && c.upload != nil {
		waitN(c.ctx, c.upload, n)
	}
	return
}

func (c *rateLimitedConn) Write(b []byte) (n int, err error) {
	if c.download == nil || len(b) == 0 {
		return c.Conn.Write(b)
	}
	total := 0
	for total < len(b) {
		chunk := c.download.Burst()
		if remaining := len(b) - total; remaining < chunk {
			chunk = remaining
		}
		if err2 := c.download.WaitN(c.ctx, chunk); err2 != nil {
			return total, err2
		}
		written, err2 := c.Conn.Write(b[total : total+chunk])
		total += written
		if err2 != nil {
			return total, err2
		}
	}
	return total, nil
}

func (c *rateLimitedConn) CloseWrite() error {
	return N.CloseWrite(c.Conn)
}

// Upstream exposes the inner conn to common.Cast probes (early-write handshake,
// cached reader, handshake reporting) without letting bufio unwrap past the limiter.
func (c *rateLimitedConn) Upstream() any {
	return c.Conn
}

func (c *rateLimitedConn) ReaderReplaceable() bool {
	return false
}

func (c *rateLimitedConn) WriterReplaceable() bool {
	return false
}

// waitN waits for n tokens, chunking if n > burst to avoid panic.
func waitN(ctx context.Context, l *rate.Limiter, n int) {
	burst := l.Burst()
	for n > 0 {
		chunk := n
		if chunk > burst {
			chunk = burst
		}
		_ = l.WaitN(ctx, chunk)
		n -= chunk
	}
}
