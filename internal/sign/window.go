package sign

import (
	"errors"
	"sync"

	"golang.org/x/sync/singleflight"
)

// failWait is how long, in seconds, a failed mint keeps a key from minting
// again, so a backend that is down costs one call per key per failWait, not
// one per request.
const failWait = 5

// Window caches a signed value per key until shortly before it expires. From
// refresh+early seconds before its expiry a value is made again in the
// background while the cached one is served; from refresh seconds before, a
// caller waits for it. If minting fails, the cached value is still served
// until it expires, and after that the error is returned. Times are Unix
// seconds.
type Window[V any] struct {
	refresh, early int64

	mu        sync.Mutex
	entries   map[string]windowEntry[V]
	failed    map[string]failure
	lastSweep int64
	group     singleflight.Group
}

type windowEntry[V any] struct {
	v       V
	expires int64
}

type failure struct {
	at  int64
	err error
}

// NewWindow returns a Window that makes a value again refresh seconds before
// it expires, and in the background from early seconds before that.
func NewWindow[V any](refresh, early int64) *Window[V] {
	return &Window[V]{
		refresh: refresh,
		early:   early,
		entries: map[string]windowEntry[V]{},
		failed:  map[string]failure{},
	}
}

// Get returns key's value at now. mint returns a new value and when it
// expires; concurrent calls for one key share one call to mint.
func (w *Window[V]) Get(key string, now int64, mint func() (V, int64, error)) (V, error) {
	e, ok, f, failed := w.lookup(key, now)
	if ok && now < e.expires-w.refresh-w.early {
		return e.v, nil
	}
	if failed && now < f.at+failWait {
		if ok {
			return e.v, nil
		}
		var zero V
		return zero, f.err
	}

	do := func() (any, error) {
		v, expires, err := mint()
		w.mu.Lock()
		defer w.mu.Unlock()
		if err != nil {
			// A paused mint called nothing, so it costs nothing to try
			// again: the Breaker's own, shorter pause applies.
			if !errors.Is(err, ErrPaused) {
				w.failed[key] = failure{at: now, err: err}
			}
			return nil, err
		}
		delete(w.failed, key)
		ne := windowEntry[V]{v: v, expires: expires}
		w.entries[key] = ne
		return ne, nil
	}
	if ok && now < e.expires-w.refresh {
		w.group.DoChan(key, do)
		return e.v, nil
	}

	v, err, _ := w.group.Do(key, do)
	if err != nil {
		if ok {
			return e.v, nil
		}
		var zero V
		return zero, err
	}
	ne, _ := v.(windowEntry[V])

	return ne.v, nil
}

// lookup returns key's unexpired entry and its last failure, forgetting, at
// most once a second, the entries that have expired and the failures past
// failWait.
func (w *Window[V]) lookup(key string, now int64) (windowEntry[V], bool, failure, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if now != w.lastSweep {
		w.lastSweep = now
		for k, e := range w.entries {
			if now >= e.expires {
				delete(w.entries, k)
			}
		}
		for k, f := range w.failed {
			if now >= f.at+failWait {
				delete(w.failed, k)
			}
		}
	}
	e, ok := w.entries[key]
	f, failed := w.failed[key]
	return e, ok && now < e.expires, f, failed
}
