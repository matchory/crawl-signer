package robots

import (
	"context"
	"errors"
	"slices"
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
	held  map[Origin][]string // the ETag each fetch of an origin was sent with
	fn    func(Origin) (Result, error)
}

// settle waits for o's fetch in flight, if any, as a request that found a
// good stale copy doesn't.
func settle(c *Cache, o Origin) {
	o, _ = canonical(o)
	c.group.Do(o.key(), func() (any, error) { return struct{}{}, nil })
}

func newFake(fn func(Origin) (Result, error)) *fakeFetcher {
	return &fakeFetcher{calls: map[Origin]int{}, held: map[Origin][]string{}, fn: fn}
}

func (f *fakeFetcher) Fetch(_ context.Context, o Origin, etag string) (Result, error) {
	f.mu.Lock()
	f.calls[o]++
	f.held[o] = append(f.held[o], etag)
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

// sentWith returns the ETag each fetch of o was sent with, in order.
func (f *fakeFetcher) sentWith(o Origin) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.held[o])
}

// A refetch names the copy the cache holds. A 304 keeps its rules, counts as
// a fetch of that moment and starts a new max-age, its own or the file's; a
// 200 replaces them.
//
// Guards: C1
func TestNotModifiedKeepsTheRules(t *testing.T) {
	clk := newClock()
	f := newFake(func(Origin) (Result, error) {
		return Result{
			Status: 200, Body: []byte("User-agent: *\nDisallow: /x\n"), ETag: `"v1"`,
			MaxAge: 2 * time.Hour, HasMaxAge: true,
		}, nil
	})
	c := NewCache(f, agent, 1<<20, clk.now)
	ctx := context.Background()
	if got, _ := c.Check(ctx, example, "/x"); got != Disallowed {
		t.Fatalf("fresh: Check(/x) = %v, want Disallowed", got)
	}

	// The 304 repeats no Cache-Control: the file's two hours still hold.
	f.set(func(Origin) (Result, error) { return Result{Status: 304, ETag: `"v2"`}, nil })
	clk.advance(3 * time.Hour)
	c.Check(ctx, example, "/x")
	settle(c, example)
	if got := f.sentWith(example); !slices.Equal(got, []string{"", `"v1"`}) {
		t.Errorf(
			"fetches were sent with %q, want the first without and the second with the ETag",
			got,
		)
	}
	if got, _ := c.Check(ctx, example, "/x"); got != Disallowed {
		t.Errorf("after a 304: Check(/x) = %v, want Disallowed", got)
	}
	if got, _ := c.Check(ctx, example, "/a"); got != Allowed {
		t.Errorf("after a 304: Check(/a) = %v, want Allowed", got)
	}
	e, _ := c.lookup(example.key())
	if !e.goodAt.Equal(clk.now()) || !e.expires.Equal(clk.now().Add(2*time.Hour)) ||
		e.etag != `"v2"` {
		t.Errorf("after a 304: fetched %v, expires %v, ETag %s", e.goodAt, e.expires, e.etag)
	}
	if _, bytes := c.Stats(); bytes != e.size() {
		t.Errorf("the cache counts %d bytes, the entry %d", bytes, e.size())
	}

	// This 304 has a max-age of its own, and no ETag: the one held stays.
	f.set(func(Origin) (Result, error) {
		return Result{Status: 304, MaxAge: 4 * time.Hour, HasMaxAge: true}, nil
	})
	clk.advance(3 * time.Hour)
	c.Check(ctx, example, "/x")
	settle(c, example)
	e, _ = c.lookup(example.key())
	if !e.expires.Equal(clk.now().Add(4*time.Hour)) || e.etag != `"v2"` {
		t.Errorf("after a 304 with max-age: expires %v, ETag %s", e.expires, e.etag)
	}

	f.set(func(Origin) (Result, error) {
		return Result{Status: 200, Body: []byte("User-agent: *\nDisallow: /y\n")}, nil
	})
	clk.advance(5 * time.Hour)
	c.Check(ctx, example, "/x")
	settle(c, example)
	if got, _ := c.Check(ctx, example, "/x"); got != Allowed {
		t.Errorf("after a changed file: Check(/x) = %v, want Allowed", got)
	}
	if got, _ := c.Check(ctx, example, "/y"); got != Disallowed {
		t.Errorf("after a changed file: Check(/y) = %v, want Disallowed", got)
	}
	if e, _ := c.lookup(example.key()); e.etag != "" {
		t.Errorf("a 200 without an ETag kept %s", e.etag)
	}
	if n := f.count(example); n != 4 {
		t.Errorf("%d fetches, want 4", n)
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

	// A copy without an ETag is refetched whole, and a 304 to that doesn't
	// confirm it: it stays the stale copy it was.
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

// An answer that only the condition can have caused is no answer about the
// file, so the file is fetched: a 4xx such as 412, which would otherwise mean
// "no robots.txt" and allow everything, and a 304 for a copy the cache has
// dropped while the fetch ran.
//
// Guards: C1
func TestConditionalAnswerThatSaysNothing(t *testing.T) {
	file := Result{Status: 200, Body: []byte("User-agent: *\nDisallow: /x\n"), ETag: `"v1"`}
	for name, conditional := range map[string]int{"412": 412, "404": 404, "304": 304} {
		clk := newClock()
		var f *fakeFetcher
		var c *Cache
		f = newFake(func(Origin) (Result, error) { return file, nil })
		c = NewCache(f, agent, 1<<20, clk.now)
		ctx := context.Background()
		c.Check(ctx, example, "/x")

		answers := 0
		f.set(func(Origin) (Result, error) {
			if answers++; answers > 1 {
				return file, nil
			}
			if conditional == 304 {
				// As when the cache drops the copy while the fetch runs.
				c.mu.Lock()
				c.entries[example.key()].etag = `"other"`
				c.mu.Unlock()
			}
			return Result{Status: conditional}, nil
		})
		clk.advance(25 * time.Hour)
		c.Check(ctx, example, "/x")
		settle(c, example)
		if got := f.sentWith(example); !slices.Equal(got, []string{"", `"v1"`, ""}) {
			t.Errorf("%s: fetches were sent with %q, want a last one for the file", name, got)
		}
		if got, _ := c.Check(ctx, example, "/x"); got != Disallowed {
			t.Errorf("%s to a conditional fetch: Check(/x) = %v, want Disallowed", name, got)
		}
		if e, _ := c.lookup(
			example.key(),
		); !e.good || e.failures != 0 ||
			!e.goodAt.Equal(clk.now()) {
			t.Errorf("%s: the entry is %+v", name, e)
		}
	}

	// A failing origin is not asked twice.
	clk := newClock()
	f := newFake(func(Origin) (Result, error) { return file, nil })
	c := NewCache(f, agent, 1<<20, clk.now)
	c.Check(context.Background(), example, "/x")
	f.set(func(Origin) (Result, error) { return Result{Status: 503}, nil })
	clk.advance(25 * time.Hour)
	c.Check(context.Background(), example, "/x")
	settle(c, example)
	if n := f.count(example); n != 2 {
		t.Errorf("%d fetches of an origin that answers 503, want 2", n)
	}
}

// A copy too old to decide requests is not confirmed by a 304, and neither
// is the "no robots.txt" a 404 gave. And 304s alone keep no copy for longer
// than 30 days: then the file is fetched.
func TestRefetchOfTheFile(t *testing.T) {
	clk := newClock()
	file := func(Origin) (Result, error) {
		return Result{Status: 200, Body: []byte("User-agent: *\nDisallow: /x\n"), ETag: `"v1"`}, nil
	}
	f := newFake(file)
	c := NewCache(f, agent, 1<<20, clk.now)
	ctx := context.Background()
	c.Check(ctx, example, "/x")

	clk.advance(31 * 24 * time.Hour)
	c.Check(ctx, example, "/x")
	settle(c, example)
	if got := f.sentWith(example); got[len(got)-1] != "" {
		t.Errorf("a copy past 30 days was named as %s", got[len(got)-1])
	}

	// Confirmed every day, the copy is named until its file is 30 days old.
	// The file fetched then is named again the day after.
	f.set(func(Origin) (Result, error) { return Result{Status: 304}, nil })
	for day := 1; day <= 31; day++ {
		clk.advance(24*time.Hour + time.Minute)
		c.Check(ctx, example, "/x")
		settle(c, example)
		got := f.sentWith(example)
		if named := got[len(got)-1] != ""; named != (day != 30) {
			t.Fatalf("day %d: the refetch named the copy: %v", day, named)
		}
		if day == 29 {
			f.set(file)
		}
	}

	f.set(func(Origin) (Result, error) { return Result{Status: 404, ETag: `"v1"`}, nil })
	clk.advance(25 * time.Hour)
	c.Check(ctx, example, "/x")
	settle(c, example)
	clk.advance(25 * time.Hour)
	c.Check(ctx, example, "/x")
	settle(c, example)
	if got := f.sentWith(example); got[len(got)-1] != "" {
		t.Errorf("after a 404, the refetch named a copy as %s", got[len(got)-1])
	}
}

// Refresh fetches the file whole and applies it from the next request on,
// but not within a minute of the last Refresh of that origin.
func TestRefresh(t *testing.T) {
	clk := newClock()
	f := newFake(func(Origin) (Result, error) {
		return Result{Status: 200, Body: []byte("User-agent: *\nDisallow: /x\n"), ETag: `"v1"`}, nil
	})
	c := NewCache(f, agent, 1<<20, clk.now)
	ctx := context.Background()
	if got, _ := c.Check(ctx, example, "/y"); got != Allowed {
		t.Fatalf("Check(/y) = %v, want Allowed", got)
	}

	f.set(func(Origin) (Result, error) {
		return Result{Status: 200, Body: []byte("User-agent: *\nDisallow: /y\n")}, nil
	})
	// Written as a caller might, with the scheme's port and in capitals.
	if err := c.Refresh(ctx, Origin{Scheme: "HTTPS", Authority: "Example.com:443"}); err != nil {
		t.Fatal(err)
	}
	if got := f.sentWith(example); !slices.Equal(got, []string{"", ""}) {
		t.Errorf("fetches were sent with %q: Refresh must fetch the file whole", got)
	}
	if got, _ := c.Check(ctx, example, "/y"); got != Disallowed {
		t.Errorf("after Refresh: Check(/y) = %v, want Disallowed", got)
	}
	if n := f.count(example); n != 2 {
		t.Errorf("%d fetches, want 2", n)
	}
	f.set(body("User-agent: *\nDisallow: /z\n"))
	clk.advance(59 * time.Second)
	if err := c.Refresh(ctx, example); !errors.Is(err, ErrTooSoon) {
		t.Errorf("a second Refresh within a minute: %v, want ErrTooSoon", err)
	}
	if got, _ := c.Check(ctx, example, "/y"); got != Disallowed || f.count(example) != 2 {
		t.Errorf(
			"a refused Refresh fetched: Check(/y) = %v after %d fetches",
			got,
			f.count(example),
		)
	}
	clk.advance(time.Second)
	if err := c.Refresh(ctx, example); err != nil {
		t.Errorf("a Refresh a minute after the last: %v", err)
	}
	if got, _ := c.Check(ctx, example, "/z"); got != Disallowed {
		t.Errorf("after the second Refresh: Check(/z) = %v, want Disallowed", got)
	}
}

// A Refresh that fails says why, and the copy from before still decides. One
// for something that is no origin fetches nothing.
//
// Guards: C1
func TestRefreshFailureKeepsTheCopy(t *testing.T) {
	clk := newClock()
	f := newFake(body("User-agent: *\nDisallow: /x\n"))
	c := NewCache(f, agent, 1<<20, clk.now)
	ctx := context.Background()
	c.Check(ctx, example, "/x")

	for name, fn := range map[string]func(Origin) (Result, error){
		"503":         func(Origin) (Result, error) { return Result{Status: 503}, nil },
		"unreachable": func(Origin) (Result, error) { return Result{}, errors.New("unreachable") },
		"304":         func(Origin) (Result, error) { return Result{Status: 304}, nil },
	} {
		f.set(fn)
		clk.advance(2 * time.Minute)
		if err := c.Refresh(ctx, example); err == nil || errors.Is(err, ErrTooSoon) {
			t.Errorf("%s: Refresh: %v, want the failure", name, err)
		}
		if got, _ := c.Check(ctx, example, "/x"); got != Disallowed {
			t.Errorf("%s: Check(/x) = %v, want Disallowed", name, got)
		}
	}

	before := f.count(example)
	for _, o := range []Origin{{Scheme: "ftp", Authority: "example.com"}, {Scheme: "https"}} {
		if err := c.Refresh(ctx, o); !errors.Is(err, ErrOrigin) {
			t.Errorf("Refresh(%+v): %v, want ErrOrigin", o, err)
		}
	}
	if f.count(example) != before {
		t.Error("a Refresh of no origin fetched")
	}

	// A 404 is an answer: there is no robots.txt now.
	f.set(func(Origin) (Result, error) { return Result{Status: 404}, nil })
	clk.advance(2 * time.Minute)
	if err := c.Refresh(ctx, example); err != nil {
		t.Errorf("Refresh, 404: %v", err)
	}
	if got, _ := c.Check(ctx, example, "/x"); got != Allowed {
		t.Errorf("after a 404: Check(/x) = %v, want Allowed", got)
	}

	// That answer holds for its 24 hours, also through a Refresh that fails.
	f.set(func(Origin) (Result, error) { return Result{Status: 503}, nil })
	clk.advance(2 * time.Minute)
	if err := c.Refresh(ctx, example); err == nil {
		t.Error("Refresh, 503 after a 404: no error")
	}
	if got, _ := c.Check(ctx, example, "/x"); got != Allowed {
		t.Errorf("after a 503 that followed a 404: Check(/x) = %v, want Allowed", got)
	}
	clk.advance(24 * time.Hour)
	if got, _ := c.Check(ctx, example, "/x"); got != Unavailable {
		t.Errorf("once the 404 has run out: Check(/x) = %v, want Unavailable", got)
	}
}

// ExpireAll makes every copy due: the next request starts a fetch, and is
// still decided by the copy it had.
func TestExpireAll(t *testing.T) {
	clk := newClock()
	other := Origin{Scheme: "https", Authority: "example.net"}
	f := newFake(body("User-agent: *\nDisallow: /x\n"))
	c := NewCache(f, agent, 1<<20, clk.now)
	ctx := context.Background()
	c.Check(ctx, example, "/x")
	c.Check(ctx, other, "/x")

	f.set(body("User-agent: *\nDisallow: /y\n"))
	if n, err := c.ExpireAll(); n != 2 || err != nil {
		t.Errorf("ExpireAll = %d, %v, want 2", n, err)
	}
	if got, _ := c.Check(ctx, example, "/x"); got != Disallowed {
		t.Errorf("the request that starts the fetch: Check(/x) = %v, want Disallowed", got)
	}
	settle(c, example)
	if got, _ := c.Check(ctx, example, "/x"); got != Allowed {
		t.Errorf("the request after: Check(/x) = %v, want Allowed", got)
	}
	if f.count(example) != 2 || f.count(other) != 1 {
		t.Errorf("%d and %d fetches, want 2 and 1", f.count(example), f.count(other))
	}

	clk.advance(59 * time.Second)
	if _, err := c.ExpireAll(); !errors.Is(err, ErrTooSoon) {
		t.Errorf("a second ExpireAll within a minute: %v, want ErrTooSoon", err)
	}
	c.Check(ctx, example, "/x")
	settle(c, example)
	if n := f.count(example); n != 2 {
		t.Errorf("%d fetches after an ExpireAll that was refused, want 2", n)
	}
	clk.advance(time.Second)
	if _, err := c.ExpireAll(); err != nil {
		t.Errorf("ExpireAll a minute later: %v", err)
	}
}

func TestParseOrigin(t *testing.T) {
	for in, want := range map[string]Origin{
		"https://example.com":      {Scheme: "https", Authority: "example.com"},
		"https://Example.com:443/": {Scheme: "https", Authority: "example.com"},
		"http://example.com:8080":  {Scheme: "http", Authority: "example.com:8080"},
		"example.com":              {Scheme: "https", Authority: "example.com"},
		"example.com:8443":         {Scheme: "https", Authority: "example.com:8443"},
	} {
		if got, ok := ParseOrigin(in); !ok || got != want {
			t.Errorf("ParseOrigin(%q) = %+v, %v; want %+v", in, got, ok, want)
		}
	}
	for _, in := range []string{
		"", "*", "ftp://example.com", "https://", "https://example.com/page", "https://example.com/?a=1",
		"https://user@example.com", "https://example.com/#x", "example.com/robots.txt", "https://exa mple.com",
	} {
		if got, ok := ParseOrigin(in); ok {
			t.Errorf("ParseOrigin(%q) = %+v, want none", in, got)
		}
	}
}
