package main

import (
	"math/rand/v2"
	"time"
)

// Reconnect backoff (KI-12). A fleet that lost its control plane must not
// come back in lockstep: every agent retrying on the same second is a load
// spike on a server that has just restarted. The delay doubles from
// reconnectBackoffMin to reconnectBackoffMax and each delay is spread by
// reconnectBackoffJitter either way.
const (
	reconnectBackoffMin    = time.Second
	reconnectBackoffMax    = 30 * time.Second
	reconnectBackoffJitter = 0.2
)

// jitterBackoff computes bounded, jittered exponential delays. rand returns
// a value in [0, 1); nil uses math/rand/v2.
type jitterBackoff struct {
	min, max time.Duration
	jitter   float64
	rand     func() float64
}

func newReconnectBackoff() jitterBackoff {
	return jitterBackoff{min: reconnectBackoffMin, max: reconnectBackoffMax, jitter: reconnectBackoffJitter}
}

// delay is the wait before retry number attempt (0 for the first retry):
// min doubled attempt times, capped at max, then moved by up to jitter of
// itself either way. The jittered value may exceed max by the jitter.
func (b jitterBackoff) delay(attempt int) time.Duration {
	base := b.max
	if attempt < 0 {
		attempt = 0
	}
	if attempt < 32 {
		base = min(b.min<<attempt, b.max)
	}
	r := b.rand
	if r == nil {
		r = rand.Float64 // #nosec G404 -- reconnect jitter, not a secret
	}
	spread := (r()*2 - 1) * b.jitter
	return time.Duration(float64(base) * (1 + spread))
}
