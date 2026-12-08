package robots

import (
	"maps"
	"strings"
	"sync"
	"time"
)

// Pacer spaces the requests to each origin by its Crawl-delay, and holds
// them back while the origin has asked for a pause with Retry-After. It keeps
// the time of the last request it let through per origin, apart from the
// robots.txt cache, so neither an origin dropped from the cache nor a request
// that came before robots.txt was fetched escapes it. It knows nothing of the
// requests before it started, so it takes an origin without a last request
// to have had one then, unless RestoreLast gives it the state of an earlier run;
// and until it lets a request through to an origin whose Crawl-delay it
// doesn't know, it takes that delay to be the longest.
type Pacer struct {
	delay   func(Origin) (time.Duration, bool)
	max     time.Duration
	maxHold time.Duration
	now     func() time.Time
	// When an origin absent from last is taken to have had its last request:
	// the start, as nothing is known of the requests before it, unless
	// RestoreLast knows an earlier time.
	unseen time.Time

	mu        sync.Mutex
	last      map[string]time.Time
	until     map[string]time.Time
	lastSweep time.Time
	closed    bool
	// The keys whose last request came from Restore, until this run lets
	// one through: the delay a restored copy would have given may be lost.
	restored map[string]bool
}

// NewPacer returns a Pacer that reads an origin's Crawl-delay from delay,
// such as Cache.Delay, which returns false if it doesn't know it. The Pacer
// caps a delay at maxDelay and a hold at maxHold.
func NewPacer(
	delay func(Origin) (time.Duration, bool),
	maxDelay, maxHold time.Duration,
	now func() time.Time,
) *Pacer {
	return &Pacer{
		delay:    delay,
		max:      maxDelay,
		maxHold:  maxHold,
		now:      now,
		unseen:   now(),
		last:     map[string]time.Time{},
		until:    map[string]time.Time{},
		restored: map[string]bool{},
	}
}

// Hold records that o asked for no request for d, as a Retry-After on a 429
// or 503 does; d is capped at maxHold. A shorter hold doesn't cut a longer
// one short.
func (p *Pacer) Hold(o Origin, d time.Duration) {
	o, ok := canonical(o)
	if !ok || d <= 0 {
		return
	}
	now := p.now()
	until := now.Add(min(d, p.maxHold))

	p.mu.Lock()
	defer p.mu.Unlock()
	// Pace sweeps too, but isn't called with skip_robots_txt set.
	p.sweep(now)
	if until.After(p.until[o.key()]) {
		p.until[o.key()] = until
	}
}

// Held returns how long o's hold has left, zero without one.
func (p *Pacer) Held(o Origin) time.Duration {
	o, ok := canonical(o)
	if !ok {
		return 0
	}
	now := p.now()

	p.mu.Lock()
	defer p.mu.Unlock()
	if until, ok := p.until[o.key()]; ok && now.Before(until) {
		return until.Sub(now)
	}
	return 0
}

// Pace is called for each request robots.txt allows. If the origin's
// Crawl-delay has passed since the last request it let through, it records
// this one and returns zero; otherwise it returns how long until it has
// passed, and records nothing.
func (p *Pacer) Pace(o Origin) time.Duration {
	o, ok := canonical(o)
	if !ok {
		return 0
	}
	key := o.key()
	d, known := p.delay(o)
	d = min(d, p.max)

	p.mu.Lock()
	defer p.mu.Unlock()
	// Read under the lock: a time read before it can be earlier than the
	// last request's, which a request that waited for the lock would then
	// seem to come before, and be refused without any Crawl-delay.
	now := p.now()
	if p.closed {
		return max(p.max, time.Second)
	}
	p.sweep(now)
	last, ok := p.last[key]
	// A /robots.txt request is allowed before robots.txt was fetched, and
	// an earlier run's copy, with its delay, may not have been restored.
	if (!ok || p.restored[key]) && !known {
		d = p.max
	}
	if !ok {
		last = p.unseen
	}
	if now.Before(last.Add(d)) {
		return last.Add(d).Sub(now)
	}
	p.last[key] = now
	delete(p.restored, key)
	return 0
}

// Holds returns a copy of the end of each hold by origin key
// (scheme://authority). Holds that have ended are left out.
func (p *Pacer) Holds() map[string]time.Time {
	now := p.now()

	p.mu.Lock()
	defer p.mu.Unlock()
	until := make(map[string]time.Time, len(p.until))
	for k, t := range p.until {
		if now.Before(t) {
			until[k] = t
		}
	}
	return until
}

// Last returns a copy of the time of the last request let through, by origin
// key (scheme://authority).
func (p *Pacer) Last() map[string]time.Time {
	p.mu.Lock()
	defer p.mu.Unlock()
	return maps.Clone(p.last)
}

// RestoreHolds takes up the holds of an earlier run, as Holds returned them.
// A hold is capped at maxHold, and a key that is no http or https origin is
// dropped. Of two keys for one origin the later time wins. It returns how
// many origins it took up a hold for.
func (p *Pacer) RestoreHolds(until map[string]time.Time) int {
	now := p.now()

	p.mu.Lock()
	defer p.mu.Unlock()
	taken := map[string]bool{}
	for k, t := range until {
		if key, ok := restoredKey(k); ok && now.Before(t) {
			p.until[key] = laterOf(p.until[key], earlierOf(t, now.Add(p.maxHold)))
			taken[key] = true
		}
	}
	return len(taken)
}

// Unseen returns when an origin absent from Last is taken to have had its
// last request.
func (p *Pacer) Unseen() time.Time {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.unseen
}

// RestoreLast takes up the last requests of an earlier run, as Last returned
// them. A time in the future is taken as now, and a key that is no http or
// https origin is dropped. Of two keys for one origin the later time wins.
// unseen is the earlier run's Unseen, when last holds every request that run
// let through: an origin absent from last then waits from unseen, or from the
// cap ago if that is later, instead of from the start. The zero time leaves
// the start-time rule as it is. A restored origin whose Crawl-delay Pace
// doesn't know waits the cap from its last request. It returns how many
// origins it took up a last request for.
func (p *Pacer) RestoreLast(last map[string]time.Time, unseen time.Time) int {
	now := p.now()

	p.mu.Lock()
	defer p.mu.Unlock()
	if !unseen.IsZero() {
		// The earlier run may itself have paced from its start, which a
		// restart within the cap doesn't put behind it.
		p.unseen = earlierOf(laterOf(unseen, now.Add(-p.max)), p.unseen)
	}
	taken := map[string]bool{}
	for k, t := range last {
		if key, ok := restoredKey(k); ok {
			p.last[key] = laterOf(p.last[key], earlierOf(t, now))
			p.restored[key] = true
			taken[key] = true
		}
	}
	return len(taken)
}

// Close makes Pace refuse every request from now on, so that nothing it lets
// through is missing from a final snapshot.
func (p *Pacer) Close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed = true
}

// sweep forgets, at most once a second, the origins whose last request is
// at least the cap ago, and the holds that have ended: neither can refuse
// another request.
func (p *Pacer) sweep(now time.Time) {
	if now.Sub(p.lastSweep) < time.Second {
		return
	}
	p.lastSweep = now
	for k, t := range p.last {
		if now.Sub(t) >= p.max {
			delete(p.last, k)
			delete(p.restored, k)
		}
	}
	for k, t := range p.until {
		if !now.Before(t) {
			delete(p.until, k)
		}
	}
}

// restoredKey canonicalises a key from a state file as the key was made, so
// that every key Holds, Last or Snapshot writes comes back: ParseOrigin's
// url.Parse refuses some authorities canonical keeps, such as a port that
// isn't a number.
func restoredKey(k string) (string, bool) {
	scheme, auth, ok := strings.Cut(k, "://")
	if !ok {
		return "", false
	}
	o, ok := canonical(Origin{Scheme: scheme, Authority: auth})
	if !ok {
		return "", false
	}
	return o.key(), true
}

func laterOf(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

func earlierOf(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}
