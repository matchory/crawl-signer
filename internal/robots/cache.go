package robots

import (
	"container/list"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/matchory/crawl-signer/internal/authority"
)

// Origin is the scheme and authority whose robots.txt governs a request.
type Origin struct {
	Scheme, Authority string
}

// Outcome is the robots.txt decision for one request.
type Outcome int

// The outcomes of a robots.txt check.
const (
	// Unavailable means no usable robots.txt copy exists; the caller must not crawl.
	Unavailable Outcome = iota
	Allowed
	Disallowed
)

func (o Outcome) String() string {
	switch o {
	case Allowed:
		return "allowed"
	case Disallowed:
		return "disallowed"
	}
	return "unavailable"
}

// Fetcher fetches an origin's robots.txt. With the Validator of the copy the
// cache holds, the origin may answer 304 in place of sending the same file
// again. An error means the origin was unreachable.
type Fetcher interface {
	Fetch(ctx context.Context, o Origin, held Validator) (Result, error)
}

// Validator is what a 2xx answer said identifies its robots.txt: the ETag
// and Last-Modified headers, either of which may be empty.
type Validator struct {
	ETag, LastModified string
}

// Result is a fetched robots.txt response. A 304 has no Body: the copy the
// Validator was sent for still holds.
type Result struct {
	Status    int
	MaxAge    time.Duration
	HasMaxAge bool
	Body      []byte
	Validator Validator
}

const (
	minTTL       = time.Hour
	maxTTL       = 24 * time.Hour
	firstBackoff = 5 * time.Minute
	maxBackoff   = time.Hour
	// maxStale is how long a good copy keeps applying while refetches fail.
	maxStale     = 30 * 24 * time.Hour
	fetchTimeout = 30 * time.Second
	maxFetches   = 256
)

// waitTimeout bounds how long Check waits for a fetch; a variable so tests can lower it.
var waitTimeout = 10 * time.Second

// TTL is how long a fetch result is used before the next fetch. failures is
// the number of consecutive failed fetches before this one.
func TTL(r Result, failures int) time.Duration {
	if r.Status >= 200 && r.Status < 300 {
		if !r.HasMaxAge {
			return maxTTL
		}
		return min(max(r.MaxAge, minTTL), maxTTL)
	}
	if usable(r.Status) {
		return maxTTL
	}
	d := firstBackoff
	for range failures {
		d *= 2
		if d >= maxBackoff {
			return maxBackoff
		}
	}
	return d
}

// usable reports whether a status yields rules: 2xx parses the body, other
// 4xx allow everything (RFC 9309 2.3.1.3). 429 is rate limiting, not absence.
func usable(status int) bool {
	return status >= 200 && status < 300 || status >= 400 && status < 500 && status != 429
}

type entry struct {
	key       string
	rules     Rules
	validator Validator // of the answer the rules came from
	good      bool      // rules come from a 2xx fetch and may be used stale
	goodAt    time.Time // when rules were fetched, or last confirmed by a 304
	allowAll  bool      // a 4xx said "no robots.txt"; only valid until expires
	expires   time.Time
	failures  int
	elem      *list.Element
}

// entryOverhead approximates an entry's bytes beyond its key and rules: the
// entry, its list element and its map slot.
const entryOverhead = 200

// entrySize is what an entry with these rules and no Validator counts toward
// the cache bound.
func entrySize(key string, r Rules) int64 {
	return int64(entryOverhead + len(key) + r.Size())
}

func (e *entry) size() int64 {
	return entrySize(e.key, e.rules) + int64(len(e.validator.ETag)+len(e.validator.LastModified))
}

// Cache holds each origin's rules in an LRU bounded by entrySize.
type Cache struct {
	f        Fetcher
	agent    string
	maxBytes int64
	now      func() time.Time
	group    singleflight.Group
	// slots bounds the fetches in flight: each holds a goroutine, an Envoy
	// connection and an internal ext_proc stream for up to fetchTimeout.
	slots chan struct{}

	mu      sync.Mutex
	entries map[string]*entry
	lru     *list.List // front is most recently used
	bytes   int64

	// OnLookup, if set before use, is called per checked request with
	// whether a fresh cached entry answered it.
	OnLookup func(hit bool)
}

// NewCache returns a cache that applies the rules for the product token
// agent, holding rules of at most maxBytes.
func NewCache(f Fetcher, agent string, maxBytes int64, now func() time.Time) *Cache {
	return &Cache{
		f:        f,
		agent:    agent,
		maxBytes: maxBytes,
		now:      now,
		entries:  map[string]*entry{},
		slots:    make(chan struct{}, maxFetches),
		lru:      list.New(),
	}
}

// Check decides whether robots.txt allows path on o. For Disallowed it also
// returns the pattern of the rule that disallows path.
func (c *Cache) Check(ctx context.Context, o Origin, path string) (Outcome, string) {
	if path == robotsPath {
		return Allowed, ""
	}
	o, ok := canonical(o)
	if !ok {
		return Unavailable, ""
	}
	key := o.key()

	e, ok := c.lookup(key)
	hit := ok && c.now().Before(e.expires)
	if c.OnLookup != nil {
		c.OnLookup(hit)
	}
	if hit {
		return c.decide(e, path)
	}

	// Not ctx: the fetch outlives the request that started it, and fills
	// the cache for the next one.
	//nolint:contextcheck // see above
	ch := c.group.DoChan(key, func() (any, error) { return c.refresh(o, key), nil })
	// A good copy within maxStale decides at once while the fetch refreshes
	// it, so an expiry or a failing origin doesn't make requests wait.
	if ok && e.good && c.now().Sub(e.goodAt) <= maxStale {
		return c.decide(e, path)
	}
	timer := time.NewTimer(waitTimeout)
	defer timer.Stop()
	select {
	case res := <-ch:
		e, _ := res.Val.(entry)

		return c.decide(e, path)
	case <-timer.C:
	case <-ctx.Done():
	}
	// The fetch carries on and fills the cache; meanwhile a stale copy beats none.
	if e, ok := c.lookup(key); ok {
		return c.decide(e, path)
	}
	return Unavailable, ""
}

// Delay returns the Crawl-delay of o's cached rules, or zero without a
// cached copy.
func (c *Cache) Delay(o Origin) time.Duration {
	o, ok := canonical(o)
	if !ok {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.entries[o.key()]; ok {
		return e.rules.Delay
	}
	return 0
}

// canonical returns o with a lowercase scheme and canonical authority; false
// if o can't have a robots.txt.
func canonical(o Origin) (Origin, bool) {
	scheme := strings.ToLower(o.Scheme)
	if scheme != schemeHTTP && scheme != schemeHTTPS {
		return Origin{}, false
	}
	auth := authority.Canonical(scheme, o.Authority)
	if auth == "" {
		return Origin{}, false
	}
	return Origin{Scheme: scheme, Authority: auth}, true
}

// key is a canonical origin's cache key.
func (o Origin) key() string { return o.Scheme + "://" + o.Authority }

// Stats returns the number of cached origins and the bytes they count toward
// the bound.
func (c *Cache) Stats() (int, int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries), c.bytes
}

// Fetching returns the number of robots.txt fetches in flight, and the most
// there can be: at the limit, a fetch waits for another to finish.
func (c *Cache) Fetching() (int, int) { return len(c.slots), cap(c.slots) }

// refresh fetches o's robots.txt into the cache and returns its entry.
func (c *Cache) refresh(o Origin, key string) entry {
	// A flight that finished just before this one started has already
	// refreshed the entry.
	if e, ok := c.lookup(key); ok && c.now().Before(e.expires) {
		return e
	}
	ctx, cancel := context.WithTimeout(context.Background(), fetchTimeout)
	defer cancel()
	// Waiting for a slot is crawl-signer's own congestion, not the origin's
	// failure, so it stores nothing and the next request tries again.
	select {
	case c.slots <- struct{}{}:
		defer func() { <-c.slots }()
	case <-ctx.Done():
		e, _ := c.lookup(key)
		return e
	}
	// Only a copy that still decides requests is worth confirming: a 304
	// for one past maxStale would bring back rules nobody has applied.
	var held Validator
	if e, ok := c.lookup(key); ok && e.good && c.now().Sub(e.goodAt) <= maxStale {
		held = e.validator
	}
	r, err := c.f.Fetch(ctx, o, held)
	return c.store(key, r, err, held)
}

func (c *Cache) decide(e entry, path string) (Outcome, string) {
	if e.allowAll && c.now().Before(e.expires) {
		return Allowed, ""
	}
	if !e.good || c.now().Sub(e.goodAt) > maxStale {
		return Unavailable, ""
	}
	if ok, pattern := e.rules.Allowed(path); !ok {
		return Disallowed, pattern
	}
	return Allowed, ""
}

// lookup returns a copy of key's entry and marks it recently used.
func (c *Cache) lookup(key string) (entry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[key]
	if !ok {
		return entry{}, false
	}
	c.lru.MoveToFront(e.elem)
	return *e, true
}

// store folds a fetch result into key's entry and returns a copy of it. held
// is the Validator the fetch was sent with.
func (c *Cache) store(key string, r Result, err error, held Validator) entry {
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[key]
	if !ok {
		e = &entry{key: key}
		e.elem = c.lru.PushFront(e)
		c.entries[key] = e
	} else {
		c.lru.MoveToFront(e.elem)
		c.bytes -= e.size()
	}
	e.fold(r, err, held, now, c.agent)
	c.bytes += e.size()
	for c.bytes > c.maxBytes && c.lru.Back() != e.elem {
		old, _ := c.lru.Remove(c.lru.Back()).(*entry)
		delete(c.entries, old.key)
		c.bytes -= old.size()
	}
	return *e
}

// confirmedBy reports whether a 304 to a fetch sent with held says the
// entry's rules are still the origin's robots.txt. That holds only for the
// copy the fetch named, and only if it named one: a 304 nobody asked for is
// a failure.
func (e *entry) confirmedBy(held Validator) bool {
	return e.good && held != (Validator{}) && e.validator == held
}

// fold applies the result of a fetch at now, sent with held, to the entry:
// new rules, the same rules confirmed, no robots.txt, or a failure.
func (e *entry) fold(r Result, err error, held Validator, now time.Time, agent string) {
	switch {
	case err == nil && r.Status >= 200 && r.Status < 300:
		e.rules, e.good, e.goodAt, e.allowAll, e.failures = Parse(
			r.Body,
			agent,
		), true, now, false, 0
		e.validator = r.Validator
		e.expires = now.Add(TTL(r, 0))
	case err == nil && r.Status == http.StatusNotModified && e.confirmedBy(held):
		e.goodAt, e.failures = now, 0
		if r.Validator != (Validator{}) {
			e.validator = r.Validator
		}
		fresh := Result{Status: http.StatusOK, MaxAge: r.MaxAge, HasMaxAge: r.HasMaxAge}
		e.expires = now.Add(TTL(fresh, 0))
	case err == nil && usable(r.Status):
		e.rules, e.validator, e.good, e.allowAll, e.failures = Rules{}, Validator{}, false, true, 0
		e.expires = now.Add(TTL(r, 0))
	default:
		e.allowAll = false
		if errors.Is(err, ErrRefused) && e.failures == 0 {
			slog.Warn("the gateway refused a robots.txt fetch", "origin", e.key, "err", err)
		}
		if err != nil {
			r = Result{}
		}
		e.expires = now.Add(TTL(r, e.failures))
		e.failures++
	}
}
