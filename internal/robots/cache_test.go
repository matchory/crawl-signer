package robots

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *clock { return &clock{t: time.Date(2026, 11, 24, 0, 0, 0, 0, time.UTC)} }

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// fakeFetcher answers from fn and counts fetches per origin.
type fakeFetcher struct {
	mu    sync.Mutex
	calls map[Origin]int
	held  map[Origin]Validator // what the last fetch of an origin was sent with
	fn    func(Origin) (Result, error)
}

// settle waits for o's fetch in flight, if any, as a request that found a
// good stale copy doesn't.
func settle(c *Cache, o Origin) {
	o, _ = canonical(o)
	c.group.Do(o.key(), func() (any, error) { return struct{}{}, nil })
}

func newFake(fn func(Origin) (Result, error)) *fakeFetcher {
	return &fakeFetcher{calls: map[Origin]int{}, held: map[Origin]Validator{}, fn: fn}
}

func (f *fakeFetcher) Fetch(_ context.Context, o Origin, held Validator) (Result, error) {
	f.mu.Lock()
	f.calls[o]++
	f.held[o] = held
	fn := f.fn
	f.mu.Unlock()
	return fn(o)
}

func (f *fakeFetcher) count(o Origin) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[o]
}

func (f *fakeFetcher) set(fn func(Origin) (Result, error)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fn = fn
}

func body(s string) func(Origin) (Result, error) {
	return func(Origin) (Result, error) { return Result{Status: 200, Body: []byte(s)}, nil }
}

var example = Origin{Scheme: "https", Authority: "example.com"}

func TestTTL(t *testing.T) {
	for _, c := range []struct {
		name     string
		r        Result
		failures int
		want     time.Duration
	}{
		{"200 without max-age", Result{Status: 200}, 0, 24 * time.Hour},
		{"max-age=0 is raised to the floor", Result{Status: 200, HasMaxAge: true}, 0, time.Hour},
		{"max-age above the cap", Result{Status: 200, HasMaxAge: true, MaxAge: 172800 * time.Second}, 0, 24 * time.Hour},
		{"max-age within bounds", Result{Status: 200, HasMaxAge: true, MaxAge: 2 * time.Hour}, 0, 2 * time.Hour},
		{"404", Result{Status: 404}, 0, 24 * time.Hour},
		{"404 ignores max-age", Result{Status: 404, HasMaxAge: true, MaxAge: time.Hour}, 0, 24 * time.Hour},
		{"5xx first failure", Result{Status: 503}, 0, 5 * time.Minute},
		{"5xx second failure", Result{Status: 503}, 1, 10 * time.Minute},
		{"5xx third failure", Result{Status: 503}, 2, 20 * time.Minute},
		{"5xx capped", Result{Status: 503}, 5, time.Hour},
		{"unreachable", Result{}, 0, 5 * time.Minute},
		{"429 backs off", Result{Status: 429}, 1, 10 * time.Minute},
	} {
		if got := TTL(c.r, c.failures); got != c.want {
			t.Errorf("%s: TTL = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestNotFoundAllows(t *testing.T) {
	clk := newClock()
	f := newFake(func(Origin) (Result, error) {
		return Result{Status: 404, Body: []byte("User-agent: *\nDisallow: /")}, nil
	})
	c := NewCache(f, agent, 1<<20, clk.now)
	if got, _ := c.Check(context.Background(), example, "/a"); got != Allowed {
		t.Fatalf("Check after 404 = %v, want Allowed", got)
	}
	clk.advance(23 * time.Hour)
	c.Check(context.Background(), example, "/a")
	if n := f.count(example); n != 1 {
		t.Fatalf("fetches within 24 h = %d, want 1", n)
	}
	clk.advance(2 * time.Hour)
	c.Check(context.Background(), example, "/a")
	if n := f.count(example); n != 2 {
		t.Fatalf("fetches after 25 h = %d, want 2", n)
	}
}

// Guards: C1
func TestStaleOnError(t *testing.T) {
	clk := newClock()
	f := newFake(body("User-agent: ExampleBot\nDisallow: /x\n"))
	c := NewCache(f, agent, 1<<20, clk.now)
	ctx := context.Background()
	if got, rule := c.Check(ctx, example, "/x"); got != Disallowed || rule != "/x" {
		t.Fatalf("fresh: Check(/x) = %v, %q, want Disallowed, /x", got, rule)
	}

	f.set(func(Origin) (Result, error) { return Result{Status: 503}, nil })
	clk.advance(10 * 24 * time.Hour)
	if got, _ := c.Check(ctx, example, "/x"); got != Disallowed {
		t.Fatalf("10 days, 503: Check(/x) = %v, want Disallowed", got)
	}
	if got, _ := c.Check(ctx, example, "/a"); got != Allowed {
		t.Fatalf("10 days, 503: Check(/a) = %v, want Allowed", got)
	}

	f.set(func(Origin) (Result, error) { return Result{}, errors.New("unreachable") })
	clk.advance(21 * 24 * time.Hour)
	if got, _ := c.Check(ctx, example, "/a"); got != Unavailable {
		t.Fatalf("31 days: Check(/a) = %v, want Unavailable", got)
	}
}

func TestNotFoundIsNoStaleFallback(t *testing.T) {
	for _, first := range []string{"404 first", "200 then 404"} {
		t.Run(first, func(t *testing.T) {
			clk := newClock()
			f := newFake(body("User-agent: *\nDisallow: /x\n"))
			c := NewCache(f, agent, 1<<20, clk.now)
			ctx := context.Background()
			if first == "200 then 404" {
				c.Check(ctx, example, "/a")
				clk.advance(25 * time.Hour)
			}
			f.set(func(Origin) (Result, error) { return Result{Status: 404}, nil })
			if first == "200 then 404" {
				// The good copy decides while the refetch runs.
				if got, _ := c.Check(ctx, example, "/x"); got != Disallowed {
					t.Fatalf("during the refetch: %v, want Disallowed", got)
				}
				settle(c, example)
			}
			if got, _ := c.Check(ctx, example, "/x"); got != Allowed {
				t.Fatalf("after 404: %v, want Allowed", got)
			}
			f.set(func(Origin) (Result, error) { return Result{Status: 503}, nil })
			clk.advance(25 * time.Hour)
			if got, _ := c.Check(ctx, example, "/a"); got != Unavailable {
				t.Fatalf("503 after 404: %v, want Unavailable", got)
			}
		})
	}
}

func TestExpiredNotFoundOnWaitTimeout(t *testing.T) {
	old := waitTimeout
	waitTimeout = 50 * time.Millisecond
	t.Cleanup(func() { waitTimeout = old })

	clk := newClock()
	f := newFake(func(Origin) (Result, error) { return Result{Status: 404}, nil })
	c := NewCache(f, agent, 1<<20, clk.now)
	ctx := context.Background()
	if got, _ := c.Check(ctx, example, "/a"); got != Allowed {
		t.Fatalf("after 404: %v, want Allowed", got)
	}
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	f.set(func(Origin) (Result, error) {
		<-release
		return Result{Status: 404}, nil
	})
	clk.advance(25 * time.Hour)
	if got, _ := c.Check(ctx, example, "/a"); got != Unavailable {
		t.Fatalf("expired 404, refetch timed out: %v, want Unavailable", got)
	}
}

// Guards: C1
func TestFailureBackoff(t *testing.T) {
	clk := newClock()
	f := newFake(func(Origin) (Result, error) { return Result{Status: 500}, nil })
	c := NewCache(f, agent, 1<<20, clk.now)
	ctx := context.Background()
	if got, _ := c.Check(ctx, example, "/"); got != Unavailable {
		t.Fatalf("cold 500: %v, want Unavailable", got)
	}
	clk.advance(4 * time.Minute)
	c.Check(ctx, example, "/")
	if n := f.count(example); n != 1 {
		t.Fatalf("fetches within backoff = %d, want 1", n)
	}
	clk.advance(2 * time.Minute) // 6 min: first 5 min backoff over
	c.Check(ctx, example, "/")
	clk.advance(9 * time.Minute) // second backoff is 10 min
	c.Check(ctx, example, "/")
	if n := f.count(example); n != 2 {
		t.Fatalf("fetches = %d, want 2", n)
	}

	f.set(body(""))
	clk.advance(2 * time.Minute)
	if got, _ := c.Check(ctx, example, "/"); got != Allowed {
		t.Fatalf("after recovery: %v, want Allowed", got)
	}
	f.set(func(Origin) (Result, error) { return Result{Status: 500}, nil })
	clk.advance(25 * time.Hour)
	c.Check(ctx, example, "/")
	settle(c, example)
	clk.advance(6 * time.Minute) // failures reset on success: back to 5 min
	c.Check(ctx, example, "/")
	settle(c, example)
	if n := f.count(example); n != 5 {
		t.Fatalf("fetches = %d, want 5", n)
	}
}

func TestSingleflight(t *testing.T) {
	release := make(chan struct{})
	f := newFake(func(Origin) (Result, error) {
		<-release
		return Result{Status: 200}, nil
	})
	c := NewCache(f, agent, 1<<20, newClock().now)
	var wg, started sync.WaitGroup
	var allowed atomic.Int32
	for range 50 {
		started.Add(1)
		wg.Go(func() {
			started.Done()
			if got, _ := c.Check(context.Background(), example, "/a"); got == Allowed {
				allowed.Add(1)
			}
		})
	}
	started.Wait()
	close(release)
	wg.Wait()
	if n := f.count(example); n != 1 {
		t.Fatalf("fetches = %d, want 1", n)
	}
	if allowed.Load() != 50 {
		t.Fatalf("allowed = %d, want 50", allowed.Load())
	}
}

// Guards: C1
func TestWaitTimeout(t *testing.T) {
	old := waitTimeout
	waitTimeout = 100 * time.Millisecond // stands in for 10 s; the fetcher stands in for 11 s
	t.Cleanup(func() { waitTimeout = old })

	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	f := newFake(func(Origin) (Result, error) {
		<-release
		return Result{Status: 200}, nil
	})
	c := NewCache(f, agent, 1<<20, newClock().now)
	start := time.Now()
	got, _ := c.Check(context.Background(), example, "/a")
	elapsed := time.Since(start)
	if got != Unavailable {
		t.Fatalf("Check = %v, want Unavailable", got)
	}
	if elapsed < waitTimeout || elapsed > 10*waitTimeout {
		t.Fatalf("returned after %v, want about %v", elapsed, waitTimeout)
	}
}

func TestCallerContextCancels(t *testing.T) {
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	f := newFake(func(Origin) (Result, error) {
		<-release
		return Result{Status: 200}, nil
	})
	c := NewCache(f, agent, 1<<20, newClock().now)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got, _ := c.Check(ctx, example, "/a"); got != Unavailable {
		t.Fatalf("Check = %v, want Unavailable", got)
	}
}

func TestEviction(t *testing.T) {
	const robots = "User-agent: *\nDisallow: /x\n"
	f := newFake(body(robots))
	size := entrySize("https://a.com", Parse([]byte(robots), agent))
	c := NewCache(f, agent, 3*size, newClock().now)
	ctx := context.Background()
	o := func(h string) Origin { return Origin{Scheme: "https", Authority: h} }

	for _, h := range []string{"a.com", "b.com", "c.com"} {
		c.Check(ctx, o(h), "/")
	}
	c.Check(ctx, o("a.com"), "/") // a is now more recent than b
	c.Check(ctx, o("d.com"), "/") // evicts b
	for _, h := range []string{"a.com", "c.com", "d.com", "b.com"} {
		c.Check(ctx, o(h), "/")
	}
	for h, want := range map[string]int{"a.com": 1, "c.com": 1, "d.com": 1, "b.com": 2} {
		if n := f.count(o(h)); n != want {
			t.Errorf("fetches for %s = %d, want %d", h, n, want)
		}
	}
}

func TestRobotsPathExempt(t *testing.T) {
	f := newFake(func(Origin) (Result, error) { return Result{}, errors.New("must not fetch") })
	c := NewCache(f, agent, 1<<20, newClock().now)
	if got, _ := c.Check(context.Background(), example, "/robots.txt"); got != Allowed {
		t.Fatalf("Check(/robots.txt) = %v, want Allowed", got)
	}
	if n := f.count(example); n != 0 {
		t.Fatalf("fetches = %d, want 0", n)
	}
}

func TestCheckCanonicalisesOrigin(t *testing.T) {
	f := newFake(body("User-agent: *\nDisallow: /x\n"))
	c := NewCache(f, agent, 1<<20, newClock().now)
	ctx := context.Background()
	c.Check(ctx, Origin{Scheme: "HTTPS", Authority: "Example.COM:443"}, "/")
	c.Check(ctx, example, "/")
	if n := f.count(example); n != 1 {
		t.Fatalf("fetches for canonical origin = %d, want 1 (calls: %v)", n, f.calls)
	}
	if got, _ := c.Check(
		ctx,
		Origin{Scheme: "https", Authority: "a b.com"},
		"/",
	); got != Unavailable {
		t.Fatalf("invalid authority: %v, want Unavailable", got)
	}
	if got, _ := c.Check(
		ctx,
		Origin{Scheme: "ftp", Authority: "example.com"},
		"/",
	); got != Unavailable {
		t.Fatalf("ftp scheme: %v, want Unavailable", got)
	}
}

func TestLookupHookAndStats(t *testing.T) {
	const robots = "User-agent: *\nDisallow: /x\n"
	clk := newClock()
	c := NewCache(newFake(body(robots)), agent, 1<<20, clk.now)
	var hits, misses int
	c.OnLookup = func(hit bool) {
		if hit {
			hits++
		} else {
			misses++
		}
	}
	ctx := context.Background()
	c.Check(ctx, example, "/")
	c.Check(ctx, example, "/x")
	c.Check(ctx, example, "/robots.txt")
	clk.advance(25 * time.Hour)
	c.Check(ctx, example, "/")
	if hits != 1 || misses != 2 {
		t.Errorf("hits %d misses %d, want 1 and 2", hits, misses)
	}
	entries, bytes := c.Stats()
	if entries != 1 || bytes != entrySize(example.key(), Parse([]byte(robots), agent)) {
		t.Errorf("stats: %d entries, %d bytes", entries, bytes)
	}
}

// An expired good copy decides at once while its refetch runs; the refetched
// rules apply from the next request.
func TestStaleWhileRefetching(t *testing.T) {
	clk := newClock()
	f := newFake(body("User-agent: *\nDisallow: /x\n"))
	c := NewCache(f, agent, 1<<20, clk.now)
	ctx := context.Background()
	c.Check(ctx, example, "/a")

	release := make(chan struct{})
	f.set(func(Origin) (Result, error) {
		<-release
		return Result{Status: 200, Body: []byte("User-agent: *\nDisallow: /y\n")}, nil
	})
	clk.advance(25 * time.Hour)
	start := time.Now()
	if got, _ := c.Check(ctx, example, "/x"); got != Disallowed {
		t.Fatalf("during the refetch: %v, want the old rules' Disallowed", got)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("waited %v on the refetch", d)
	}
	close(release)
	settle(c, example)
	if got, _ := c.Check(ctx, example, "/y"); got != Disallowed {
		t.Fatalf("after the refetch: %v, want the new rules' Disallowed", got)
	}
}

// Fetches in flight are bounded; a request whose fetch waits for a slot is
// decided as if the fetch were slow, and the origin isn't marked as failing.
func TestFetchSlots(t *testing.T) {
	old := waitTimeout
	waitTimeout = 50 * time.Millisecond
	t.Cleanup(func() { waitTimeout = old })

	release := make(chan struct{})
	var running, most atomic.Int32
	f := newFake(func(Origin) (Result, error) {
		if n := running.Add(1); n > most.Load() {
			most.Store(n) // racy, but enough to see a second fetch run
		}
		<-release
		running.Add(-1)
		return Result{Status: 200}, nil
	})
	c := NewCache(f, agent, 1<<20, newClock().now)
	c.slots = make(chan struct{}, 1)
	ctx := context.Background()
	a, b := Origin{
		Scheme:    "https",
		Authority: "a.example",
	}, Origin{
		Scheme:    "https",
		Authority: "b.example",
	}
	if got, _ := c.Check(ctx, a, "/"); got != Unavailable {
		t.Fatalf("a: %v, want Unavailable while its fetch runs", got)
	}
	if got, _ := c.Check(ctx, b, "/"); got != Unavailable {
		t.Fatalf("b: %v, want Unavailable while it waits for a slot", got)
	}
	close(release)
	settle(c, a)
	settle(c, b)
	if most.Load() != 1 {
		t.Errorf("%d fetches ran at once, want 1", most.Load())
	}
	if got, _ := c.Check(ctx, b, "/"); got != Allowed {
		t.Errorf("b after its fetch: %v, want Allowed", got)
	}
}

func (f *fakeFetcher) sentWith(o Origin) Validator {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.held[o]
}

// A refetch names the copy the cache holds. A 304 keeps its rules, counts as
// a fetch of that moment and starts a new max-age; a 200 replaces them.
//
// Guards: C1
func TestNotModifiedKeepsTheRules(t *testing.T) {
	clk := newClock()
	v1, v2 := Validator{
		ETag: `"v1"`,
	}, Validator{
		ETag:         `"v2"`,
		LastModified: "Tue, 01 Dec 2026 10:00:00 GMT",
	}
	f := newFake(func(Origin) (Result, error) {
		return Result{
			Status:    200,
			Body:      []byte("User-agent: *\nDisallow: /x\n"),
			Validator: v1,
		}, nil
	})
	c := NewCache(f, agent, 1<<20, clk.now)
	ctx := context.Background()
	if got, _ := c.Check(ctx, example, "/x"); got != Disallowed {
		t.Fatalf("fresh: Check(/x) = %v, want Disallowed", got)
	}
	if got := f.sentWith(example); got != (Validator{}) {
		t.Errorf("the first fetch was sent with %+v", got)
	}

	f.set(func(Origin) (Result, error) {
		return Result{Status: 304, MaxAge: 2 * time.Hour, HasMaxAge: true, Validator: v2}, nil
	})
	clk.advance(25 * time.Hour)
	c.Check(ctx, example, "/x")
	settle(c, example)
	if got := f.sentWith(example); got != v1 {
		t.Errorf("the refetch was sent with %+v, want %+v", got, v1)
	}
	if got, _ := c.Check(ctx, example, "/x"); got != Disallowed {
		t.Errorf("after a 304: Check(/x) = %v, want Disallowed", got)
	}
	if got, _ := c.Check(ctx, example, "/a"); got != Allowed {
		t.Errorf("after a 304: Check(/a) = %v, want Allowed", got)
	}
	e, _ := c.lookup(example.key())
	if !e.goodAt.Equal(clk.now()) || !e.expires.Equal(clk.now().Add(2*time.Hour)) ||
		e.validator != v2 {
		t.Errorf(
			"after a 304: fetched %v, expires %v, validator %+v",
			e.goodAt,
			e.expires,
			e.validator,
		)
	}
	if n := f.count(example); n != 2 {
		t.Errorf("%d fetches, want 2: the 304 makes the copy fresh", n)
	}

	f.set(func(Origin) (Result, error) {
		return Result{Status: 200, Body: []byte("User-agent: *\nDisallow: /y\n")}, nil
	})
	clk.advance(3 * time.Hour)
	c.Check(ctx, example, "/x")
	settle(c, example)
	if got := f.sentWith(example); got != v2 {
		t.Errorf("the next refetch was sent with %+v, want %+v", got, v2)
	}
	if got, _ := c.Check(ctx, example, "/x"); got != Allowed {
		t.Errorf("after a changed file: Check(/x) = %v, want Allowed", got)
	}
	if got, _ := c.Check(ctx, example, "/y"); got != Disallowed {
		t.Errorf("after a changed file: Check(/y) = %v, want Disallowed", got)
	}
	if e, _ := c.lookup(example.key()); e.validator != (Validator{}) {
		t.Errorf("a 200 without validators kept %+v", e.validator)
	}
}

// A 304 means something only for a copy the fetch named. Without one, an
// origin that answers 304 has given no rules, and nothing is crawled.
//
// Guards: C1
func TestNotModifiedWithoutACopyIsNoAnswer(t *testing.T) {
	clk := newClock()
	f := newFake(func(Origin) (Result, error) { return Result{Status: 304}, nil })
	c := NewCache(f, agent, 1<<20, clk.now)
	ctx := context.Background()
	if got, _ := c.Check(ctx, example, "/a"); got != Unavailable {
		t.Fatalf("a 304 to a first fetch: Check = %v, want Unavailable", got)
	}

	// A copy without validators is refetched whole, and a 304 to that
	// doesn't confirm it: it stays the stale copy it was.
	f.set(body("User-agent: *\nDisallow: /x\n"))
	clk.advance(2 * time.Hour)
	if got, _ := c.Check(ctx, example, "/x"); got != Disallowed {
		t.Fatalf("Check(/x) = %v, want Disallowed", got)
	}
	fetched := clk.now()
	f.set(func(Origin) (Result, error) { return Result{Status: 304}, nil })
	clk.advance(25 * time.Hour)
	c.Check(ctx, example, "/x")
	settle(c, example)
	if e, _ := c.lookup(example.key()); !e.goodAt.Equal(fetched) || e.failures != 1 {
		t.Errorf("a 304 nobody asked for: fetched %v, %d failures", e.goodAt, e.failures)
	}
}

// A copy too old to decide requests is not confirmed by a 304, and neither
// is the "no robots.txt" a 404 gave: both are fetched whole.
func TestRefetchWithoutACopyThatDecides(t *testing.T) {
	clk := newClock()
	v1 := Validator{ETag: `"v1"`}
	f := newFake(func(Origin) (Result, error) {
		return Result{
			Status:    200,
			Body:      []byte("User-agent: *\nDisallow: /x\n"),
			Validator: v1,
		}, nil
	})
	c := NewCache(f, agent, 1<<20, clk.now)
	ctx := context.Background()
	c.Check(ctx, example, "/x")

	clk.advance(31 * 24 * time.Hour)
	c.Check(ctx, example, "/x")
	if got := f.sentWith(example); got != (Validator{}) {
		t.Errorf("a copy past 30 days was sent as %+v", got)
	}

	f.set(func(Origin) (Result, error) { return Result{Status: 404, Validator: v1}, nil })
	clk.advance(25 * time.Hour)
	c.Check(ctx, example, "/x")
	settle(c, example)
	clk.advance(25 * time.Hour)
	c.Check(ctx, example, "/x")
	if got := f.sentWith(example); got != (Validator{}) {
		t.Errorf("after a 404, the refetch was sent with %+v", got)
	}
}
