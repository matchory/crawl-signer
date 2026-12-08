package redispacer

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"

	"github.com/matchory/crawl-signer/internal/robots"
)

var (
	ctx     = context.Background()
	example = robots.Origin{Scheme: "https", Authority: "example.com"}
)

// clock is a test clock that moves miniredis's expiries along with it.
type clock struct {
	mu sync.Mutex
	t  time.Time
	m  *miniredis.Miniredis
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
	c.m.FastForward(d)
}

// delays gives each origin its Crawl-delay; one absent isn't known.
type delays map[robots.Origin]time.Duration

func (d delays) of(o robots.Origin) (time.Duration, bool) {
	v, ok := d[o]
	return v, ok
}

// store starts a Redis and a clock for it.
func store(t *testing.T) (*miniredis.Miniredis, *clock) {
	t.Helper()
	m := miniredis.RunT(t)
	return m, &clock{t: time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC), m: m}
}

// pacer returns a checked Pacer on m.
func pacer(t *testing.T, m *miniredis.Miniredis, clk *clock, d delays, id string) *Pacer {
	t.Helper()
	c := redis.NewClient(&redis.Options{Addr: m.Addr()})
	t.Cleanup(func() { _ = c.Close() })
	p := New(c, d.of, Options{
		Prefix:   "test:",
		MaxDelay: time.Minute,
		MaxHold:  time.Hour,
		Timeout:  time.Second,
	}, id, clk.now)
	if err := p.Check(ctx); err != nil {
		t.Fatal(err)
	}
	return p
}

func pace(t *testing.T, p *Pacer, o robots.Origin) time.Duration {
	t.Helper()
	w, err := p.Pace(ctx, o)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// Guards: C2
//
// A Redis without keys starts the start-time rule; after it, an origin gets
// one request per Crawl-delay.
func TestPace(t *testing.T) {
	m, clk := store(t)
	p := pacer(t, m, clk, delays{example: 10 * time.Second}, "a")

	if w := pace(t, p, example); w != 10*time.Second {
		t.Fatalf("first request after Redis started empty waits %v, want 10s", w)
	}
	clk.advance(time.Minute)
	if err := p.Check(ctx); err != nil {
		t.Fatal(err)
	}
	if w := pace(t, p, example); w != 0 {
		t.Fatalf("first request waits %v", w)
	}
	if w := pace(t, p, example); w != 10*time.Second {
		t.Errorf("second request waits %v, want 10s", w)
	}
	clk.advance(4 * time.Second)
	if w := pace(t, p, example); w != 6*time.Second {
		t.Errorf("after 4s the request waits %v, want 6s", w)
	}
	clk.advance(6 * time.Second)
	if w := pace(t, p, example); w != 0 {
		t.Errorf("after the delay the request waits %v", w)
	}
}

// settled returns two pacers on one Redis whose start-time rule has passed.
func settled(t *testing.T, a, b delays) (*Pacer, *Pacer, *clock) {
	t.Helper()
	m, clk := store(t)
	p := pacer(t, m, clk, a, "a")
	clk.advance(time.Minute)
	q := pacer(t, m, clk, b, "b")
	if err := p.Check(ctx); err != nil {
		t.Fatal(err)
	}
	return p, q, clk
}

// Guards: C2
//
// Two instances on one Redis pace an origin as one.
func TestPaceShared(t *testing.T) {
	d := delays{example: 10 * time.Second}
	p, q, _ := settled(t, d, d)
	if w := pace(t, p, example); w != 0 {
		t.Fatalf("first request waits %v", w)
	}
	if w := pace(t, q, example); w != 10*time.Second {
		t.Errorf("the other instance's request waits %v, want 10s", w)
	}
}

// Guards: C2
//
// When instances disagree on an origin's delay, the larger wins, whichever
// took the slot.
func TestPaceLargerDelayWins(t *testing.T) {
	p, q, clk := settled(t, delays{example: 10 * time.Second}, delays{example: 30 * time.Second})
	if w := pace(t, p, example); w != 0 {
		t.Fatalf("first request waits %v", w)
	}
	clk.advance(5 * time.Second)
	if w := pace(t, q, example); w != 25*time.Second {
		t.Errorf("with the larger delay the request waits %v, want 25s", w)
	}
	if w := pace(t, p, example); w != 25*time.Second {
		t.Errorf("with the smaller delay, after the larger was seen, it waits %v, want 25s", w)
	}
	clk.advance(25 * time.Second)
	if w := pace(t, q, example); w != 0 {
		t.Errorf("after the larger delay the request waits %v", w)
	}
	// The larger delay took the slot; the smaller doesn't shorten it.
	if w := pace(t, p, example); w != 30*time.Second {
		t.Errorf("the slot taken with 30s leaves %v, want 30s", w)
	}
}

// An origin whose robots.txt isn't known waits the cap; one without a
// Crawl-delay isn't paced; what is no origin isn't either.
func TestPaceDelays(t *testing.T) {
	none := robots.Origin{Scheme: "https", Authority: "none.example"}
	unknown := robots.Origin{Scheme: "https", Authority: "unknown.example"}
	long := robots.Origin{Scheme: "https", Authority: "long.example"}
	p, _, _ := settled(t, delays{none: 0, long: time.Hour}, delays{})
	pace(t, p, unknown)
	if w := pace(t, p, unknown); w != time.Minute {
		t.Errorf("unknown delay: waits %v, want the 1m cap", w)
	}
	pace(t, p, long)
	if w := pace(t, p, long); w != time.Minute {
		t.Errorf("1h delay: waits %v, want the 1m cap", w)
	}
	for range 2 {
		if w := pace(t, p, none); w != 0 {
			t.Errorf("no delay: waits %v", w)
		}
	}
	if w := pace(t, p, robots.Origin{Scheme: "ftp", Authority: "x"}); w != 0 {
		t.Errorf("no origin: waits %v", w)
	}
}

// Guards: C2
//
// A hold refuses at every instance, is capped, and a shorter one doesn't
// cut it short; a hold set since Held refuses at Pace too.
func TestHold(t *testing.T) {
	d := delays{example: 10 * time.Second}
	p, q, clk := settled(t, d, d)
	if err := p.Hold(ctx, example, 30*time.Second); err != nil {
		t.Fatal(err)
	}
	if err := p.Hold(ctx, example, 10*time.Second); err != nil {
		t.Fatal(err)
	}
	for _, x := range []*Pacer{p, q} {
		if h, err := x.Held(ctx, example); err != nil || h != 30*time.Second {
			t.Errorf("Held = %v, %v; want 30s", h, err)
		}
	}
	if w := pace(t, q, example); w != 30*time.Second {
		t.Errorf("Pace during a hold waits %v, want 30s", w)
	}
	clk.advance(30 * time.Second)
	if h, _ := q.Held(ctx, example); h != 0 {
		t.Errorf("Held after the hold = %v", h)
	}
	if w := pace(t, q, example); w != 0 {
		t.Errorf("Pace after the hold waits %v; the hold took no slot", w)
	}

	if err := p.Hold(ctx, example, 7*24*time.Hour); err != nil {
		t.Fatal(err)
	}
	if h, _ := p.Held(ctx, example); h != time.Hour {
		t.Errorf("a week's hold = %v, want the 1h cap", h)
	}
}

// Guards: C2
//
// A Redis that lost its keys starts the start-time rule again at the next
// check, for every instance.
func TestLostKeys(t *testing.T) {
	m, clk := store(t)
	d := delays{example: 10 * time.Second}
	p := pacer(t, m, clk, d, "a")
	clk.advance(time.Minute)
	if err := p.Check(ctx); err != nil {
		t.Fatal(err)
	}
	if w := pace(t, p, example); w != 0 {
		t.Fatalf("first request waits %v", w)
	}

	m.FlushAll()
	q := pacer(t, m, clk, d, "b")
	if err := p.Check(ctx); err != nil {
		t.Fatal(err)
	}
	for name, x := range map[string]*Pacer{"a": p, "b": q} {
		if w := pace(t, x, example); w != 10*time.Second {
			t.Errorf("%s: after the keys were lost the request waits %v, want 10s", name, w)
		}
	}
}

// Guards: C2
//
// Until a check has succeeded, Pace can't tell a Redis that lost its keys
// from one without requests, and fails.
func TestUnchecked(t *testing.T) {
	m, clk := store(t)
	c := redis.NewClient(&redis.Options{Addr: m.Addr()})
	t.Cleanup(func() { _ = c.Close() })
	d := delays{example: 10 * time.Second}
	p := New(
		c,
		d.of,
		Options{Prefix: "test:", MaxDelay: time.Minute, Timeout: time.Second},
		"a",
		clk.now,
	)
	if _, err := p.Pace(ctx, example); !errors.Is(err, ErrUnchecked) {
		t.Errorf("Pace before a check: %v, want ErrUnchecked", err)
	}
}

// Guards: C2
//
// A Redis that doesn't answer fails every call, so the request is refused.
func TestDown(t *testing.T) {
	m, clk := store(t)
	p := pacer(t, m, clk, delays{example: 10 * time.Second}, "a")
	m.Close()
	if _, err := p.Held(ctx, example); err == nil {
		t.Error("Held succeeded")
	}
	if _, err := p.Pace(ctx, example); err == nil {
		t.Error("Pace succeeded")
	}
	if err := p.Hold(ctx, example, time.Minute); err == nil {
		t.Error("Hold succeeded")
	}
	if err := p.Check(ctx); err == nil {
		t.Error("Check succeeded")
	}
}
