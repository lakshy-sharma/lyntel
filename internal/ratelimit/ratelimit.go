// Package ratelimit provides a simple token-bucket rate limiter.
// It is a thin stand-in for golang.org/x/time/rate for environments where
// the module proxy is unavailable.
//
// The limiter starts full (burstSize tokens). A background goroutine
// replenishes one token every (window / burstSize) interval, capped at
// burstSize. Wait blocks until a token is available or ctx is cancelled.
// The replenishment goroutine is stopped when the limiter is garbage-collected
// (it exits on Close) or the process exits.
package ratelimit

import (
	"context"
	"time"
)

// Limiter is a token-bucket rate limiter.
type Limiter struct {
	tokens chan struct{}
	stop   chan struct{}
}

// New creates a Limiter that allows at most burstSize events per window.
func New(burstSize int, window time.Duration) *Limiter {
	if burstSize <= 0 {
		burstSize = 1
	}
	l := &Limiter{
		tokens: make(chan struct{}, burstSize),
		stop:   make(chan struct{}),
	}
	// Fill the bucket immediately.
	for i := 0; i < burstSize; i++ {
		l.tokens <- struct{}{}
	}
	// Replenish one token per interval.
	interval := window / time.Duration(burstSize)
	go l.refill(interval)
	return l
}

func (l *Limiter) refill(interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-l.stop:
			return
		case <-t.C:
			select {
			case l.tokens <- struct{}{}:
			default: // bucket full — discard token
			}
		}
	}
}

// Wait blocks until a token is available or ctx is cancelled.
func (l *Limiter) Wait(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-l.tokens:
		return nil
	}
}

// Close stops the background refill goroutine.
func (l *Limiter) Close() {
	close(l.stop)
}
