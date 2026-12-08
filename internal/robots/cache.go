package robots

import (
	"container/list"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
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

// Fetcher fetches an origin's robots.txt. With the ETag of the copy the cache
// holds, the origin may answer 304 in place of sending the same file again;
// with "", it is asked for the file. An error means the origin was
// unreachable.
type Fetcher interface {
	Fetch(ctx context.Context, o Origin, etag string) (Result, error)
}

// Result is a fetched robots.txt response. ETag is the entity tag of a 2xx
// answer the origin gave itself, not after a redirect, or the one a 304
// repeats. A 304 has no Body: the copy the fetch named still holds.
type Result struct {
	Status    int
	MaxAge    time.Duration
	HasMaxAge bool
	Body      []byte
	ETag      string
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
	// minRefresh is the least time between two Refreshes of an origin's
	// robots.txt, and between two ExpireAlls, so that whoever can ask for
	// one can't make crawl-signer fetch a site's robots.txt over and over.
	minRefresh = time.Minute
)

// The reasons Refresh fetches nothing.
var (
	// ErrOrigin means the origin has no robots.txt to fetch: it isn't an
	// http or https origin with a host.
	ErrOrigin = errors.New("not an http or https origin")
	// ErrTooSoon means the origin's robots.txt, or every one, was
	// refreshed less than a minute ago.
	ErrTooSoon = errors.New("refreshed less than a minute ago")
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
	key    string
	rules  Rules
	etag   string    // of the answer the rules came from, if it had one
	good   bool      // rules come from a 2xx fetch and may be used stale
	goodAt time.Time // when rules were fetched, or last confirmed by a 304
	bodyAt time.Time // when rules were fetched
	// maxAge is the Cache-Control max-age of the answer the rules came
	// from, for a 304 that repeats none.
	maxAge    time.Duration
	hasMaxAge bool
	refreshed time.Time // when Refresh last fetched it, whatever that gave
	allowAll  bool      // a 4xx said "no robots.txt"; only valid until expires
	expires   time.Time
	failures  int
	elem      *list.Element
}

// entryOverhead approximates an entry's bytes beyond its key and rules: the
// entry, its list element and its map slot.
const entryOverhead = 200

// entrySize is what an entry with these rules and no ETag counts toward the
// cache bound.
func entrySize(key string, r Rules) int64 {
	return int64(entryOverhead + len(key) + r.Size())
}

func (e *entry) size() int64 {
	return entrySize(e.key, e.rules) + int64(len(e.etag))
}

// Cache holds each origin's rules in an LRU bounded by the size of its
// entries: each one's rules, key and ETag.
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
	expired time.Time // when ExpireAll last made every copy due
	// generation counts the changes to the copies, so that a saver can tell
	// whether anything is new since it last saved.
	generation uint64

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

// Delay returns the Crawl-delay of o's cached rules; false if the cache has
// neither rules for o nor the answer that it has no robots.txt.
func (c *Cache) Delay(o Origin) (time.Duration, bool) {
	o, ok := canonical(o)
	if !ok {
		return 0, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.entries[o.key()]; ok && (e.good || e.allowAll) {
		return e.rules.Delay, true
	}
	return 0, false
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

// Key is o's key as the cache and the Pacer have it, scheme://authority in
// canonical form, so that a pacer kept elsewhere keys origins alike; false
// for what is no http or https origin.
func Key(o Origin) (string, bool) {
	o, ok := canonical(o)
	if !ok {
		return "", false
	}
	return o.key(), true
}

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

// Refresh fetches o's robots.txt now, whole, and applies what it gives from
// the next request on, as an operator asks for a site that has changed its
// file. It returns why when it fetched nothing or the fetch gave no rules;
// the copy from before then applies as after any failed fetch. The fetch
// runs on a context of its own: ctx only ends the wait for it.
func (c *Cache) Refresh(ctx context.Context, o Origin) error {
	o, ok := canonical(o)
	if !ok {
		return ErrOrigin
	}
	key := o.key()
	if e, ok := c.lookup(key); ok && c.now().Sub(e.refreshed) < minRefresh {
		return fmt.Errorf("robots.txt of %s: %w", key, ErrTooSoon)
	}

	// A key of its own: a refetch under way may be conditional, and this
	// one must not be.
	//nolint:contextcheck // the fetch outlives the request that asked for it
	ch := c.group.DoChan(key+" whole", func() (any, error) {
		_, r, err := c.fetch(o, key, true)
		c.mu.Lock()
		// Not when no slot came free: nothing was fetched.
		if e, ok := c.entries[key]; ok && !errors.Is(err, errBusy) {
			e.refreshed = c.now()
		}
		c.mu.Unlock()
		if err == nil && !usable(r.Status) {
			err = fmt.Errorf("the origin answered %d", r.Status)
		}
		return nil, err
	})
	select {
	case res := <-ch:
		if res.Err != nil {
			return fmt.Errorf("robots.txt of %s: %w", key, res.Err)
		}
		return nil
	case <-ctx.Done():
		return fmt.Errorf("robots.txt of %s: %w", key, ctx.Err())
	}
}

// ExpireAll makes every cached robots.txt due for a fetch at its origin's
// next request, and returns how many there are. Until that fetch answers, a
// copy decides as an expired one does. Within minRefresh of the last time
// it does nothing and returns ErrTooSoon: it also ends the wait after a
// failed fetch, which no caller may do over and over.
func (c *Cache) ExpireAll() (int, error) {
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.expired.IsZero() && now.Sub(c.expired) < minRefresh {
		return 0, fmt.Errorf("every robots.txt: %w", ErrTooSoon)
	}
	c.expired = now
	c.generation++
	for _, e := range c.entries {
		if e.expires.After(now) {
			e.expires = now
		}
	}
	return len(c.entries), nil
}

// Rule is one Allow or Disallow line of a group.
type Rule struct {
	Pattern string `json:"pattern"`
	Allow   bool   `json:"allow,omitempty"`
}

// Copy is a cached robots.txt as a snapshot carries it.
type Copy struct {
	Key       string        `json:"origin"`
	Rules     []Rule        `json:"rules,omitempty"`
	TooMany   bool          `json:"too_many,omitempty"`
	Delay     time.Duration `json:"delay,omitempty"`
	ETag      string        `json:"etag,omitempty"`
	Good      bool          `json:"good,omitempty"`
	GoodAt    time.Time     `json:"good_at"`
	BodyAt    time.Time     `json:"body_at"`
	MaxAge    time.Duration `json:"max_age,omitempty"`
	HasMaxAge bool          `json:"has_max_age,omitempty"`
	AllowAll  bool          `json:"allow_all,omitempty"`
	Expires   time.Time     `json:"expires"`
	Failures  int           `json:"failures,omitempty"`
}

// Generation changes whenever a copy does, and not when one is only read.
func (c *Cache) Generation() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.generation
}

// Snapshot returns every copy, the least recently used first.
func (c *Cache) Snapshot() []Copy {
	// Under the lock only the entries are copied, which requests wait for;
	// their rules are replaced on an update, never changed in place, so they
	// can be read after it.
	c.mu.Lock()
	es := make([]entry, 0, len(c.entries))
	for el := c.lru.Back(); el != nil; el = el.Prev() {
		e, _ := el.Value.(*entry)
		es = append(es, *e)
	}
	c.mu.Unlock()

	out := make([]Copy, 0, len(es))
	for _, e := range es {
		cp := Copy{
			Key: e.key, TooMany: e.rules.tooMany, Delay: e.rules.Delay, ETag: e.etag,
			Good: e.good, GoodAt: e.goodAt, BodyAt: e.bodyAt, MaxAge: e.maxAge,
			HasMaxAge: e.hasMaxAge, AllowAll: e.allowAll, Expires: e.expires,
			Failures: e.failures,
		}
		cp.Rules = make([]Rule, 0, len(e.rules.rules))
		for _, r := range e.rules.rules {
			cp.Rules = append(cp.Rules, Rule{Pattern: r.pattern, Allow: r.allow})
		}
		out = append(out, cp)
	}
	return out
}

// Restore fills the cache from copies, least recently used first, as Snapshot
// returns them, and returns how many it kept. A file is not trusted: keys are
// canonicalised, rules compiled afresh, and times and counts clamped to what a
// fetch can have produced, so that a copy can't outlive what the cache would
// have given it. Of two copies of one origin the later wins. written is when
// the copies were taken: if it is later than now, the clock has gone back
// since, and every copy's times go back as far. A written of zero time
// shifts nothing, and a copy's zero time stays zero.
func (c *Cache) Restore(copies []Copy, written time.Time) int {
	now := c.now()
	var back time.Duration
	if written.After(now) {
		back = written.Sub(now)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.generation++
	for _, cp := range copies {
		key, ok := restoredKey(cp.Key)
		if !ok {
			continue
		}
		rs := make([]rule, len(cp.Rules))
		for i, r := range cp.Rules {
			rs[i] = rule{pattern: r.Pattern, allow: r.Allow}
		}
		rules := compile(rs, min(max(cp.Delay, 0), delayLimit))
		if cp.TooMany {
			rules = Rules{tooMany: true, Delay: rules.Delay}
		}
		e := &entry{
			key: key, rules: rules, etag: cp.ETag, good: cp.Good,
			goodAt: earlierOf(shifted(cp.GoodAt, back), now),
			bodyAt: earlierOf(shifted(cp.BodyAt, back), now),
			maxAge: cp.MaxAge, hasMaxAge: cp.HasMaxAge, allowAll: cp.AllowAll,
			expires:  earlierOf(shifted(cp.Expires, back), now.Add(maxTTL)),
			failures: max(cp.Failures, 0),
		}
		if old, ok := c.entries[key]; ok {
			c.lru.Remove(old.elem)
			c.bytes -= old.size()
		}
		e.elem = c.lru.PushFront(e)
		c.entries[key] = e
		c.bytes += e.size()
	}
	for c.bytes > c.maxBytes && c.lru.Len() > 0 {
		old, _ := c.lru.Remove(c.lru.Back()).(*entry)
		delete(c.entries, old.key)
		c.bytes -= old.size()
	}
	return len(c.entries)
}

// shifted moves t back by back. The zero time means never and stays, and
// nothing goes before the Unix epoch: a year before 0 can't be written to the
// next state file, and a copy that old is past any use anyway.
func shifted(t time.Time, back time.Duration) time.Time {
	if t.IsZero() {
		return t
	}
	return laterOf(t.Add(-back), time.Unix(0, 0))
}

// refresh fetches o's robots.txt into the cache and returns its entry.
func (c *Cache) refresh(o Origin, key string) entry {
	// A flight that finished just before this one started has already
	// refreshed the entry.
	if e, ok := c.lookup(key); ok && c.now().Before(e.expires) {
		return e
	}
	e, _, _ := c.fetch(o, key, false)
	return e
}

// errBusy means every fetch slot stayed taken for fetchTimeout.
var errBusy = errors.New("too many robots.txt fetches are running")

// fetch fetches o's robots.txt into the cache, on a context of its own, and
// returns its entry with what the fetch gave. whole asks for the file even
// when the cache holds a copy the origin could confirm with a 304.
func (c *Cache) fetch(o Origin, key string, whole bool) (entry, Result, error) {
	ctx, cancel := context.WithTimeout(context.Background(), fetchTimeout)
	defer cancel()
	// Waiting for a slot is crawl-signer's own congestion, not the origin's
	// failure, so it stores nothing and the next request tries again.
	select {
	case c.slots <- struct{}{}:
		defer func() { <-c.slots }()
	case <-ctx.Done():
		e, _ := c.lookup(key)
		return e, Result{}, errBusy
	}
	held := ""
	if !whole {
		held = c.held(key)
	}
	r, err := c.f.Fetch(ctx, o, held)
	if held == "" || err != nil {
		return c.store(key, r, err), r, err
	}
	if r.Status == http.StatusNotModified {
		if e, ok := c.confirm(key, r, held); ok {
			return e, r, nil
		}
	}
	// An answer only the condition can have caused says nothing about the
	// file: a 304 for a copy that is gone by now, or a 4xx such as 412,
	// which would otherwise read as "no robots.txt". Ask for the file.
	if r.Status == http.StatusNotModified || r.Status >= 400 && usable(r.Status) {
		r, err = c.f.Fetch(ctx, o, "")
	}
	return c.store(key, r, err), r, err
}

// held returns the ETag to name key's copy by in a refetch, or "" to fetch
// the file. Only a copy that still decides requests is worth confirming: a
// 304 for one past maxStale would bring back rules nobody has applied. And
// 304s alone don't keep a copy for longer than that: the file itself is
// fetched again once it is maxStale old.
func (c *Cache) held(key string) string {
	e, ok := c.lookup(key)
	now := c.now()
	if !ok || !e.good || now.Sub(e.goodAt) > maxStale || now.Sub(e.bodyAt) > maxStale {
		return ""
	}
	return e.etag
}

// confirm applies a 304 to a fetch that named key's copy by held: the rules
// stay and count as fetched now. It reports false, and changes nothing, when
// the cache no longer holds that copy.
func (c *Cache) confirm(key string, r Result, held string) (entry, bool) {
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[key]
	if !ok || !e.good || e.etag != held {
		return entry{}, false
	}
	c.lru.MoveToFront(e.elem)
	c.generation++
	e.goodAt, e.failures = now, 0
	if r.ETag != "" {
		c.bytes += int64(len(r.ETag) - len(e.etag))
		e.etag = r.ETag
	}
	// A 304 need not repeat Cache-Control; the file's own then still holds.
	if r.HasMaxAge {
		e.maxAge, e.hasMaxAge = r.MaxAge, true
	}
	fresh := Result{Status: http.StatusOK, MaxAge: e.maxAge, HasMaxAge: e.hasMaxAge}
	e.expires = now.Add(TTL(fresh, 0))
	return *e, true
}

// ParseOrigin reads an origin as an operator writes it: https://example.com,
// http://example.com:8080, or example.com for https. Anything after the
// authority but a single slash is an error, so a URL of a page isn't taken
// for its site by mistake.
func ParseOrigin(s string) (Origin, bool) {
	if !strings.Contains(s, "://") {
		s = schemeHTTPS + "://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		(u.Path != "" && u.Path != "/") {
		return Origin{}, false
	}
	return canonical(Origin{Scheme: u.Scheme, Authority: u.Host})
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

// store folds a fetch result into key's entry and returns a copy of it.
func (c *Cache) store(key string, r Result, err error) entry {
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.generation++
	e, ok := c.entries[key]
	if !ok {
		e = &entry{key: key}
		e.elem = c.lru.PushFront(e)
		c.entries[key] = e
	} else {
		c.lru.MoveToFront(e.elem)
		c.bytes -= e.size()
	}
	e.fold(r, err, now, c.agent)
	c.bytes += e.size()
	for c.bytes > c.maxBytes && c.lru.Back() != e.elem {
		old, _ := c.lru.Remove(c.lru.Back()).(*entry)
		delete(c.entries, old.key)
		c.bytes -= old.size()
	}
	return *e
}

// fold applies the result of a fetch at now to the entry: new rules, no
// robots.txt, or a failure. A 304 is a failure here: one that confirms a
// copy never gets this far.
func (e *entry) fold(r Result, err error, now time.Time, agent string) {
	switch {
	case err == nil && r.Status >= 200 && r.Status < 300:
		e.rules, e.good, e.goodAt, e.allowAll, e.failures = Parse(
			r.Body,
			agent,
		), true, now, false, 0
		e.etag, e.bodyAt, e.maxAge, e.hasMaxAge = r.ETag, now, r.MaxAge, r.HasMaxAge
		e.expires = now.Add(TTL(r, 0))
	case err == nil && usable(r.Status):
		e.rules, e.etag, e.good, e.allowAll, e.failures = Rules{}, "", false, true, 0
		e.expires = now.Add(TTL(r, 0))
	default:
		// A fetch that fails while a "no robots.txt" answer still holds, as
		// a Refresh can, leaves the answer its time.
		if e.allowAll && now.Before(e.expires) {
			return
		}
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
