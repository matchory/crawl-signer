package sign

import (
	"context"
	"errors"
	"sync/atomic"
	"time"
)

// breakerWait is how long after a failed call a Breaker's key isn't called.
const breakerWait = time.Second

// ErrPaused is a Breaker's answer while it doesn't call the key.
var ErrPaused = errors.New("sign: the key failed a moment ago and isn't called again yet")

// Breaker returns b with a pause after a failure. Every call asks the same
// key, so one that fails says the next will too: for a second none is made,
// and then one at a time until one succeeds. A crawl of many hosts signs
// once per host; without the pause each new host would wait out a call's
// timeout on a key that is down, and add to its load.
func Breaker(b Backend, now func() time.Time) Backend {
	return &breaker{Backend: b, now: now}
}

type breaker struct {
	Backend

	now func() time.Time
	// failedAt is when the last call failed, in Unix nanoseconds; zero
	// while the key works.
	failedAt atomic.Int64
	probing  atomic.Bool
}

func (b *breaker) Sign(ctx context.Context, msg []byte) ([]byte, error) {
	if at := b.failedAt.Load(); at != 0 {
		if b.now().UnixNano()-at < int64(breakerWait) || !b.probing.CompareAndSwap(false, true) {
			return nil, ErrPaused
		}
		defer b.probing.Store(false)
	}

	sig, err := b.Backend.Sign(ctx, msg)
	if err != nil {
		b.failedAt.Store(b.now().UnixNano())
		return nil, err
	}
	b.failedAt.Store(0)

	return sig, nil
}
