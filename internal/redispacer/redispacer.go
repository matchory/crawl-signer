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
	"maps"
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
	// pending holds what Hold couldn't write, by origin key, until Run has:
	// an origin's pause must not depend on Redis answering at that moment.
	pending map[string]time.Time

	// failing says, by operation, that its last call failed, so a working
	// operation doesn't report Redis as back while another keeps failing.
	failing map[string]*atomic.Bool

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
	p := &Pacer{
		c: c, delay: delay, o: o, now: now, id: id,
		pending: map[string]time.Time{},
		failing: map[string]*atomic.Bool{},
	}
	for _, op := range Operations {
		p.failing[op] = &atomic.Bool{}
	}
	return p
}

// Operations are the calls a Pacer makes to Redis, as OnCall names them.
var Operations = []string{"check", "held", "hold", "pace"}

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
// delay, what is left of the start-time rule, the cap, all in milliseconds,
// and "1" when the delay isn't known and the cap stands in for it.
//
// The slot holds the delay it was taken with: when instances disagree on an
// origin's delay, the larger wins. One taken without a known delay holds the
// cap negated: a request that knows the delay then waits that delay from
// when the slot was taken, not the rest of the cap. A request that doesn't
// know it waits for any slot there is.
var paceScript = redis.NewScript(`
local h = redis.call('PTTL', KEYS[1])
if h > 0 then return h end
local d = tonumber(ARGV[1])
local unknown = ARGV[4] == '1'
local r = redis.call('PTTL', KEYS[2])
if r < 0 then
  local wait = tonumber(ARGV[2]) - (tonumber(ARGV[3]) - d)
  if wait > 0 then return wait end
  if unknown then
    redis.call('SET', KEYS[2], -d, 'PX', d)
  else
    redis.call('SET', KEYS[2], d, 'PX', d)
  end
  return 0
end
if unknown then return r end
local s = tonumber(redis.call('GET', KEYS[2])) or d
if s < 0 then
  local wait = d - (-s - r)
  if wait <= 0 then
    redis.call('SET', KEYS[2], d, 'PX', d)
    return 0
  end
  redis.call('SET', KEYS[2], d, 'PX', wait)
  return wait
end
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

// Run checks every CheckEvery, and writes the holds Hold couldn't, until ctx
// ends. A failed call is logged as any is, and the next tick tries again.
func (p *Pacer) Run(ctx context.Context) {
	t := time.NewTicker(CheckEvery)
	defer t.Stop()
	for {
		_ = p.Check(ctx)
		p.flush(ctx)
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
	if left := p.pendingHold(key); left > 0 {
		return left, nil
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
// longer one short. A hold it can't write is kept here, so this instance
// refuses o meanwhile, and Run writes it once Redis answers: it returns the
// error all the same.
func (p *Pacer) Hold(ctx context.Context, o robots.Origin, d time.Duration) error {
	key, ok := robots.Key(o)
	if !ok || d <= 0 {
		return nil
	}
	d = min(d, p.o.MaxHold)
	if err := p.write(ctx, key, d); err != nil {
		p.mu.Lock()
		until := p.now().Add(d)
		if until.After(p.pending[key]) {
			p.pending[key] = until
		}
		p.mu.Unlock()
		return err
	}
	return nil
}

// Seed takes up holds kept elsewhere, by origin key and end, as a state file
// has them: this instance refuses their origins at once, and Run writes them.
func (p *Pacer) Seed(holds map[string]time.Time) {
	now := p.now()
	p.mu.Lock()
	defer p.mu.Unlock()
	for key, until := range holds {
		if capped := now.Add(p.o.MaxHold); until.After(capped) {
			until = capped
		}
		if until.After(now) && until.After(p.pending[key]) {
			p.pending[key] = until
		}
	}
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
	unknown := "0"
	if !known {
		d, unknown = p.o.MaxDelay, "1"
	}
	if d <= 0 {
		return 0, nil
	}
	if left := p.pendingHold(key); left > 0 {
		return left, nil
	}

	p.mu.Lock()
	checked, fresh := p.checked, max(p.freshUntil.Sub(p.now()), 0)
	p.mu.Unlock()
	if !checked {
		// No call to Redis failed: the check hasn't succeeded yet, and
		// reports its own failures.
		return 0, fmt.Errorf("pacing store: %w", ErrUnchecked)
	}

	ctx, cancel := context.WithTimeout(ctx, p.o.Timeout)
	defer cancel()
	start := time.Now()
	wait, err := paceScript.Run(
		ctx, p.c,
		[]string{p.holdKey(key), p.slotKey(key)},
		ms(d), fresh.Milliseconds(), ms(p.o.MaxDelay), unknown,
	).Int64()
	if err := p.result("pace", start, err); err != nil {
		return 0, err
	}
	return time.Duration(wait) * time.Millisecond, nil
}

// write writes a hold of d for key.
func (p *Pacer) write(ctx context.Context, key string, d time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, p.o.Timeout)
	defer cancel()
	start := time.Now()
	err := holdScript.Run(ctx, p.c, []string{p.holdKey(key)}, ms(d)).Err()
	return p.result("hold", start, err)
}

// pendingHold is what is left of a hold Hold couldn't write yet.
func (p *Pacer) pendingHold(key string) time.Duration {
	p.mu.Lock()
	defer p.mu.Unlock()
	until, ok := p.pending[key]
	if !ok {
		return 0
	}
	return max(until.Sub(p.now()), 0)
}

// flush writes the holds Hold couldn't, for what is left of each, and
// forgets those written or ended.
func (p *Pacer) flush(ctx context.Context) {
	p.mu.Lock()
	pending := maps.Clone(p.pending)
	p.mu.Unlock()
	for key, until := range pending {
		left := until.Sub(p.now())
		if left > 0 && p.write(ctx, key, left) != nil {
			continue
		}
		p.mu.Lock()
		if p.pending[key].Equal(until) {
			delete(p.pending, key)
		}
		p.mu.Unlock()
	}
}

func (p *Pacer) holdKey(key string) string { return p.o.Prefix + "hold:{" + key + "}" }
func (p *Pacer) slotKey(key string) string { return p.o.Prefix + "slot:{" + key + "}" }

// result reports a call to OnCall, and logs when an operation starts
// failing and when it works again, not every failed call: while Redis is
// down, every request fails. A call whose caller gave up, as when a request
// or crawl-signer stops, says nothing of Redis, and isn't reported.
func (p *Pacer) result(op string, start time.Time, err error) error {
	if errors.Is(err, context.Canceled) {
		return fmt.Errorf("pacing store: %w", err)
	}
	if p.OnCall != nil {
		p.OnCall(op, time.Since(start), err)
	}
	if err != nil {
		if !p.failing[op].Swap(true) {
			slog.Warn("pacing store failed; requests are refused as 503 pacing",
				"operation", op, "err", err)
		}
		return fmt.Errorf("pacing store: %w", err)
	}
	if p.failing[op].Swap(false) {
		slog.Info("pacing store answers again", "operation", op)
	}
	return nil
}

// ms is d in whole milliseconds, at least one: Redis refuses an expiry of
// zero.
func ms(d time.Duration) int64 { return max(d.Milliseconds(), 1) }
