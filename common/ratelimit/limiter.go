package ratelimit

import (
	C "github.com/sagernet/sing-box/constant"

	"golang.org/x/time/rate"
)

type Limiters struct {
	Download *rate.Limiter
	Upload   *rate.Limiter
}

// NewLimiters creates a Limiters pair from Mbps values (SI: 1 Mbps = 125000 bytes/s).
// A zero value means unlimited for that direction.
func NewLimiters(downloadMbps, uploadMbps float64) *Limiters {
	l := &Limiters{}
	if downloadMbps > 0 {
		l.Download = newLimiter(downloadMbps)
	}
	if uploadMbps > 0 {
		l.Upload = newLimiter(uploadMbps)
	}
	if l.Download == nil && l.Upload == nil {
		return nil
	}
	return l
}

const minBurst = 16 * 1024

func newLimiter(mbps float64) *rate.Limiter {
	bytesPerSec := mbps * C.MbpsToBps
	// burst is ~100ms of traffic so idle users cannot drain a full second at line rate.
	burst := int(bytesPerSec / 10)
	if burst < minBurst {
		burst = minBurst
	}
	return rate.NewLimiter(rate.Limit(bytesPerSec), burst)
}
