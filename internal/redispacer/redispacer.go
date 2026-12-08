// Package redispacer keeps Retry-After holds and Crawl-delay pacing in Redis,
// so that every crawl-signer using the same Redis paces an origin as one.
//
// Redis expires the keys itself: a hold is a key that lives as long as the
// hold, and an origin's slot a key that lives as long as its delay. No
// instance compares its clock with another's.
package redispacer

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/matchory/crawl-signer/internal/robots"
)

// Options is what a Pacer needs from the configuration.
type Options struct {
	// Prefix comes before every key.
	Prefix string
	// MaxDelay caps an origin's Crawl-delay, and is the delay of an origin
	// whose robots.txt isn't known yet.
	MaxDelay time.Duration
	// MaxHold caps a hold.
	MaxHold time.Duration
	// Timeout bounds each call to Redis.
	Timeout time.Duration
}

// CheckEvery is how often Run looks for a Redis that has lost its keys.
const CheckEvery = time.Second

// ErrUnchecked is returned by Pace until a Check has succeeded: until then,
// a Redis that lost its keys can't be told from one without requests.
var ErrUnchecked = errors.New("pacing store not checked yet")

// Pacer paces requests and holds origins in Redis. It implements
// extproc.Pacer.
type Pacer struct {
	c     *redis.Client
	delay func(robots.Origin) (time.Duration, bool)
	o     Options
	now   func() time.Time
	id    string

	mu sync.Mutex
	// checked says that a Check succeeded; freshUntil is when the
	// start-time rule that Check found ends.
	checked    bool
	freshUntil time.Time

	failing atomic.Bool

	// OnCall, if set before use, is called after each call to Redis with
	// the operation (check, held, hold or pace), how long it took and how
	// it ended.
	OnCall func(op string, took time.Duration, err error)
}

// New returns a Pacer on c that reads an origin's Crawl-delay from delay,
// as the in-memory pacer does. id names this instance in the key that tells
// whether Redis lost its keys.
func New(
	c *redis.Client,
	delay func(robots.Origin) (time.Duration, bool),
	o Options,
	id string,
	now func() time.Time,
) *Pacer {
	return &Pacer{c: c, delay: delay, o: o, now: now, id: id}
}

// checkScript sets the epoch key if it is missing, which means Redis has
// lost its keys or never had them, and starts the start-time rule then. It
// returns how long that rule has left. Both keys share a hash tag, so they
// are on one slot in a cluster.
var checkScript = redis.NewScript(`
if redis.call('SET', KEYS[1], ARGV[1], 'NX') then
  redis.call('SET', KEYS[2], '1', 'PX', ARGV[2])
end
return redis.call('PTTL', KEYS[2])
`)

// holdScript sets a hold unless a longer one is there already.
var holdScript = redis.NewScript(`
if redis.call('PTTL', KEYS[1]) < tonumber(ARGV[1]) then
  redis.call('SET', KEYS[1], ARGV[1], 'PX', ARGV[1])
end
return 0
`)

// paceScript returns how long a request to an origin must wait, and takes
// the origin's slot when it needn't. KEYS: the hold, the slot. ARGV: the
// delay, what is left of the start-time rule, the cap, all in milliseconds.
// The slot holds the delay it was taken with: when instances disagree on an
// origin's delay, the larger wins.
var paceScript = redis.NewScript(`
local h = redis.call('PTTL', KEYS[1])
if h > 0 then return h end
local d = tonumber(ARGV[1])
local r = redis.call('PTTL', KEYS[2])
if r < 0 then
  local wait = tonumber(ARGV[2]) - (tonumber(ARGV[3]) - d)
  if wait > 0 then return wait end
  redis.call('SET', KEYS[2], d, 'PX', d)
  return 0
end
local s = tonumber(redis.call('GET', KEYS[2])) or d
if d > s then
  r = r + (d - s)
  redis.call('SET', KEYS[2], d, 'PX', r)
end
return r
`)

// Check looks for a Redis that has lost its keys, and starts the start-time
// rule if it has: every origin then waits its delay as if it had a request
// then.
func (p *Pacer) Check(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, p.o.Timeout)
	defer cancel()
	start := time.Now()
	left, err := checkScript.Run(
		ctx, p.c,
		[]string{p.o.Prefix + "{state}:epoch", p.o.Prefix + "{state}:fresh"},
		p.id, ms(p.o.MaxDelay),
	).Int64()
	if err := p.result("check", start, err); err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.checked = true
	p.freshUntil = time.Time{}
	if left > 0 {
		p.freshUntil = p.now().Add(time.Duration(left) * time.Millisecond)
	}
	return nil
}

// Run checks every CheckEvery until ctx ends. A failed check is logged as
// any failed call is, and the next one tries again.
func (p *Pacer) Run(ctx context.Context) {
	t := time.NewTicker(CheckEvery)
	defer t.Stop()
	for {
		_ = p.Check(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Held returns how long o's hold has left, zero without one.
func (p *Pacer) Held(ctx context.Context, o robots.Origin) (time.Duration, error) {
	key, ok := robots.Key(o)
	if !ok {
		return 0, nil
	}
	ctx, cancel := context.WithTimeout(ctx, p.o.Timeout)
	defer cancel()
	start := time.Now()
	left, err := p.c.PTTL(ctx, p.holdKey(key)).Result()
	if err := p.result("held", start, err); err != nil {
		return 0, err
	}
	return max(left, 0), nil
}

// Hold holds o back for d, capped at MaxHold. A shorter hold doesn't cut a
// longer one short.
func (p *Pacer) Hold(ctx context.Context, o robots.Origin, d time.Duration) error {
	key, ok := robots.Key(o)
	if !ok || d <= 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, p.o.Timeout)
	defer cancel()
	start := time.Now()
	err := holdScript.Run(ctx, p.c, []string{p.holdKey(key)}, ms(min(d, p.o.MaxHold))).Err()
	return p.result("hold", start, err)
}

// Pace takes o's slot and returns zero if o's Crawl-delay has passed since
// the last request any instance let through; otherwise it returns how long
// until it has, and takes nothing. A hold set since Held refuses too.
func (p *Pacer) Pace(ctx context.Context, o robots.Origin) (time.Duration, error) {
	key, ok := robots.Key(o)
	if !ok {
		return 0, nil
	}
	d, known := p.delay(o)
	d = min(d, p.o.MaxDelay)
	// A /robots.txt request is allowed before robots.txt was fetched.
	if !known {
		d = p.o.MaxDelay
	}
	if d <= 0 {
		return 0, nil
	}

	p.mu.Lock()
	checked, fresh := p.checked, max(p.freshUntil.Sub(p.now()), 0)
	p.mu.Unlock()
	start := time.Now()
	if !checked {
		return 0, p.result("pace", start, ErrUnchecked)
	}

	ctx, cancel := context.WithTimeout(ctx, p.o.Timeout)
	defer cancel()
	wait, err := paceScript.Run(
		ctx, p.c,
		[]string{p.holdKey(key), p.slotKey(key)},
		ms(d), fresh.Milliseconds(), ms(p.o.MaxDelay),
	).Int64()
	if err := p.result("pace", start, err); err != nil {
		return 0, err
	}
	return time.Duration(wait) * time.Millisecond, nil
}

func (p *Pacer) holdKey(key string) string { return p.o.Prefix + "hold:{" + key + "}" }
func (p *Pacer) slotKey(key string) string { return p.o.Prefix + "slot:{" + key + "}" }

// result reports a call to OnCall, and logs when Redis starts failing and
// when it answers again, not every failed call: while it is down, every
// paced request fails.
func (p *Pacer) result(op string, start time.Time, err error) error {
	if p.OnCall != nil {
		p.OnCall(op, time.Since(start), err)
	}
	if err != nil {
		if !p.failing.Swap(true) {
			slog.Warn("pacing store failed; paced requests are refused as 503 pacing", "err", err)
		}
		return fmt.Errorf("pacing store: %w", err)
	}
	if p.failing.Swap(false) {
		slog.Info("pacing store answers again")
	}
	return nil
}

// ms is d in whole milliseconds, at least one: Redis refuses an expiry of
// zero.
func ms(d time.Duration) int64 { return max(d.Milliseconds(), 1) }
