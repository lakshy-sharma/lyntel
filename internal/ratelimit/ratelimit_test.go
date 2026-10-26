package ratelimit

import (
	"context"
	"testing"
	"time"
)

func TestWait_ConsumesToken(t *testing.T) {
	l := New(5, 30*time.Second)
	defer l.Close()

	ctx := context.Background()
	if err := l.Wait(ctx); err != nil {
		t.Fatalf("Wait: %v", err)
	}
}

func TestWait_ContextCancelled(t *testing.T) {
	// Create a limiter with 0 tokens available by exhausting the burst.
	l := New(1, time.Hour) // 1 token per hour
	defer l.Close()

	// Drain the one token.
	l.Wait(context.Background()) //nolint:errcheck

	// Now the bucket is empty; Wait should block and return ctx.Err() on cancel.
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	start := time.Now()
	err := l.Wait(ctx)
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("expected context error, got nil")
	}
	if elapsed < 40*time.Millisecond {
		t.Errorf("returned too quickly: %v", elapsed)
	}
}

func TestWait_Refills(t *testing.T) {
	// 2 tokens per 100ms = one token every 50ms.
	l := New(2, 100*time.Millisecond)
	defer l.Close()

	ctx := context.Background()
	// Drain both initial tokens.
	l.Wait(ctx) //nolint:errcheck
	l.Wait(ctx) //nolint:errcheck

	// Wait slightly longer than one refill interval.
	time.Sleep(60 * time.Millisecond)

	// Should now have at least one token available.
	if err := l.Wait(ctx); err != nil {
		t.Fatalf("expected token after refill, got: %v", err)
	}
}

func TestNew_ZeroBurst(t *testing.T) {
	// Should not panic; minimum burst is 1.
	l := New(0, time.Second)
	defer l.Close()

	ctx := context.Background()
	if err := l.Wait(ctx); err != nil {
		t.Fatalf("Wait on zero-burst limiter: %v", err)
	}
}
