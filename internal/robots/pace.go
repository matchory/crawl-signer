package robots

import (
	"sync"
	"time"
)

// Pacer spaces the requests to each origin by its Crawl-delay, and holds
// them back while the origin has asked for a pause with Retry-After. It keeps
// the time of the last request it let through per origin, apart from the
// robots.txt cache, so neither an origin dropped from the cache nor a request
// that came before robots.txt was fetched escapes it. It knows nothing of the
// requests before it started, so it takes an origin without a last request
// to have had one then, and one whose Crawl-delay it doesn't know either to
// have the longest.
type Pacer struct {
	delay   func(Origin) (time.Duration, bool)
	max     time.Duration
	maxHold time.Duration
	now     func() time.Time
	start   time.Time

	mu        sync.Mutex
	last      map[string]time.Time
	until     map[string]time.Time
	lastSweep time.Time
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
		delay:   delay,
		max:     maxDelay,
		maxHold: maxHold,
		now:     now,
		start:   now(),
		last:    map[string]time.Time{},
		until:   map[string]time.Time{},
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
	p.sweep(now)
	last, ok := p.last[key]
	if !ok {
		last = p.start
		// A /robots.txt request is allowed before robots.txt was fetched.
		if !known {
			d = p.max
		}
	}
	if now.Before(last.Add(d)) {
		return last.Add(d).Sub(now)
	}
	p.last[key] = now
	return 0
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
		}
	}
	for k, t := range p.until {
		if !now.Before(t) {
			delete(p.until, k)
		}
	}
}
