package sign

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type flaky struct {
	calls atomic.Int32
	err   atomic.Pointer[error]
	// hold, if set, blocks a call until it is closed.
	hold chan struct{}
}

func (f *flaky) Sign(context.Context, []byte) ([]byte, error) {
	f.calls.Add(1)
	if f.hold != nil {
		<-f.hold
	}
	if err := f.err.Load(); err != nil {
		return nil, *err
	}
	return []byte("sig"), nil
}

// Guards: I1
// A key that failed isn't called for a second, then by one call at a time
// until it works; a paused call is refused, never passed unsigned.
func TestBreaker(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	down := errors.New("down")
	f := &flaky{}
	b := Breaker(f, func() time.Time { return now })
	ctx := context.Background()

	if _, err := b.Sign(ctx, nil); err != nil || f.calls.Load() != 1 {
		t.Fatalf("a working key: %v after %d calls", err, f.calls.Load())
	}

	f.err.Store(&down)
	if _, err := b.Sign(ctx, nil); !errors.Is(err, down) {
		t.Fatalf("the failing call: %v", err)
	}
	now = now.Add(breakerWait - time.Nanosecond)
	if sig, err := b.Sign(
		ctx,
		nil,
	); !errors.Is(err, ErrPaused) || sig != nil ||
		f.calls.Load() != 2 {
		t.Fatalf("within the pause: %q, %v after %d calls", sig, err, f.calls.Load())
	}

	// After the pause one call tries the key; the others stay paused.
	now = now.Add(time.Nanosecond)
	f.hold = make(chan struct{})
	var wg sync.WaitGroup
	var paused atomic.Int32
	for range 8 {
		wg.Go(func() {
			if _, err := b.Sign(ctx, nil); errors.Is(err, ErrPaused) {
				paused.Add(1)
			}
		})
	}
	for paused.Load() != 7 {
		time.Sleep(time.Millisecond)
	}
	close(f.hold)
	wg.Wait()
	if f.calls.Load() != 3 {
		t.Fatalf("%d calls, want one probe", f.calls.Load()-2)
	}

	// The probe failed, so the pause starts again; a success ends it.
	f.hold = nil
	f.err.Store(nil)
	if _, err := b.Sign(ctx, nil); !errors.Is(err, ErrPaused) {
		t.Fatalf("after a failed probe: %v", err)
	}
	now = now.Add(breakerWait)
	for range 2 {
		if _, err := b.Sign(ctx, nil); err != nil {
			t.Fatalf("after the key works again: %v", err)
		}
	}
	if f.calls.Load() != 5 {
		t.Errorf("%d calls, want 5", f.calls.Load())
	}
}

// Guards: I1
// An authority first asked for during the pause is refused, and signed as
// soon as the pause is over: the pause isn't remembered as that authority's
// own failure, which would keep it refused for failWait.
func TestBreakerPauseIsNotAFailureOfTheAuthority(t *testing.T) {
	fb, _ := newFake(t)
	now := time.Unix(1795425007, 0)
	clock := func() time.Time { return now }
	s := NewSigner(Breaker(fb, clock), agent, Cover{}, "K", clock)
	ctx := context.Background()

	fb.err = errors.New("down")
	if _, err := s.Headers(ctx, req("example.com")); err == nil {
		t.Fatal("want an error while the key is down")
	}
	if _, err := s.Headers(ctx, req("fresh.example")); !errors.Is(err, ErrPaused) {
		t.Fatalf("within the pause: %v", err)
	}
	if fb.calls.Load() != 1 {
		t.Fatalf("%d calls, want 1", fb.calls.Load())
	}

	fb.err = nil
	now = now.Add(breakerWait)
	if _, err := s.Headers(ctx, req("fresh.example")); err != nil {
		t.Errorf("after the pause: %v", err)
	}
}
