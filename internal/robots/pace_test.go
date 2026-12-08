package robots

import (
	"context"
	"sync"
	"testing"
	"time"
)

// newPaced returns a cache serving robots.txt bodies by host, and a Pacer
// reading its delays with a 1-minute cap, started long enough ago to refuse
// no first request.
func newPaced(t *testing.T, bodies map[string]string, maxBytes int64) (*Cache, *Pacer, *clock) {
	t.Helper()
	clk := newClock()
	f := newFake(func(o Origin) (Result, error) {
		return Result{Status: 200, Body: []byte(bodies[o.Authority])}, nil
	})
	c := NewCache(f, agent, maxBytes, clk.now)
	p := NewPacer(c.Delay, time.Minute, time.Hour, clk.now)
	clk.advance(time.Minute)
	return c, p, clk
}

// The cache knows an origin's delay once it has its rules or the answer that
// it has none, not before a fetch and not after one that failed.
func TestDelayKnown(t *testing.T) {
	results := map[string]Result{
		"rules.example":  {Status: 200, Body: []byte("User-agent: *\nCrawl-delay: 10\n")},
		"none.example":   {Status: 404},
		"broken.example": {Status: 500},
	}
	f := newFake(func(o Origin) (Result, error) { return results[o.Authority], nil })
	c := NewCache(f, agent, 1<<20, newClock().now)

	for _, tc := range []struct {
		authority string
		fetch     bool
		delay     time.Duration
		known     bool
	}{
		{"rules.example", true, 10 * time.Second, true},
		{"none.example", true, 0, true},
		{"broken.example", true, 0, false},
		{"unfetched.example", false, 0, false},
	} {
		o := Origin{Scheme: "https", Authority: tc.authority}
		if tc.fetch {
			c.Check(context.Background(), o, "/a")
		}
		if d, known := c.Delay(o); d != tc.delay || known != tc.known {
			t.Errorf("Delay(%s) = %v, %v, want %v, %v", tc.authority, d, known, tc.delay, tc.known)
		}
	}
}

// Guards: C2
//
// A /robots.txt request is allowed without a fetch, so the origin's delay
// may not be known when it is paced. Right after the start that is no
// reason to let it through: the delay could be as long as the cap.
func TestPaceAfterStartWithoutRobots(t *testing.T) {
	clk := newClock()
	f := newFake(func(Origin) (Result, error) {
		return Result{Status: 200, Body: []byte("User-agent: *\nCrawl-delay: 10\n")}, nil
	})
	c := NewCache(f, agent, 1<<20, clk.now)
	p := NewPacer(c.Delay, time.Minute, time.Hour, clk.now)

	clk.advance(20 * time.Second)
	if w := p.Pace(example); w != 40*time.Second {
		t.Fatalf("Pace 20s after the start, the delay unknown = %v, want 40s", w)
	}
	c.Check(context.Background(), example, "/a")
	if w := p.Pace(example); w != 0 {
		t.Fatalf("Pace once the delay of 10s is known = %v, want 0", w)
	}

	other := Origin{Scheme: "https", Authority: "other.example"}
	clk.advance(40 * time.Second)
	if w := p.Pace(other); w != 0 {
		t.Fatalf("Pace the cap after the start, the delay unknown = %v, want 0", w)
	}
	if w := p.Pace(other); w != 0 {
		t.Fatalf("Pace after a first request, the delay unknown = %v, want 0", w)
	}
}

// Guards: C2
//
// A Pacer that just started can't know of the requests before a restart,
// so an origin's first request waits as if one had gone out at the start.
func TestPaceAfterStart(t *testing.T) {
	clk := newClock()
	f := newFake(func(o Origin) (Result, error) {
		body := "User-agent: *\nCrawl-delay: 10\n"
		if o.Authority != example.Authority {
			body = ""
		}
		return Result{Status: 200, Body: []byte(body)}, nil
	})
	c := NewCache(f, agent, 1<<20, clk.now)
	p := NewPacer(c.Delay, time.Minute, time.Hour, clk.now)
	ctx := context.Background()

	clk.advance(4 * time.Second)
	c.Check(ctx, example, "/a")
	if w := p.Pace(example); w != 6*time.Second {
		t.Fatalf("Pace 4s after the start = %v, want 6s", w)
	}
	other := Origin{Scheme: "https", Authority: "other.example"}
	c.Check(ctx, other, "/a")
	if w := p.Pace(other); w != 0 {
		t.Fatalf("Pace for an origin without a Crawl-delay = %v, want 0", w)
	}
	clk.advance(6 * time.Second)
	if w := p.Pace(example); w != 0 {
		t.Fatalf("Pace 10s after the start = %v, want 0", w)
	}
	if w := p.Pace(example); w != 10*time.Second {
		t.Fatalf("Pace right after = %v, want 10s", w)
	}
}

// Guards: C2
func TestPace(t *testing.T) {
	c, p, clk := newPaced(
		t,
		map[string]string{"example.com": "User-agent: *\nCrawl-delay: 10\n"},
		1<<20,
	)
	ctx := context.Background()

	if got, _ := c.Check(ctx, example, "/a"); got != Allowed {
		t.Fatalf("Check = %v, want Allowed", got)
	}
	if w := p.Pace(example); w != 0 {
		t.Fatalf("first Pace = %v, want 0", w)
	}
	clk.advance(4 * time.Second)
	if w := p.Pace(example); w != 6*time.Second {
		t.Fatalf("Pace 4s later = %v, want 6s", w)
	}
	// A refused request takes no slot, so asking again doesn't push the next one back.
	clk.advance(5 * time.Second)
	if w := p.Pace(example); w != time.Second {
		t.Fatalf("Pace 9s later = %v, want 1s", w)
	}
	clk.advance(time.Second)
	if w := p.Pace(example); w != 0 {
		t.Fatalf("Pace 10s later = %v, want 0", w)
	}
	if w := p.Pace(Origin{Scheme: "HTTPS", Authority: "Example.COM:443"}); w != 10*time.Second {
		t.Fatalf("Pace for the same origin, spelled differently = %v, want 10s", w)
	}
	other := Origin{Scheme: "https", Authority: "other.example"}
	c.Check(ctx, other, "/a")
	if w := p.Pace(other); w != 0 {
		t.Fatalf("Pace for another origin = %v, want 0", w)
	}
}

// Guards: C2
func TestPaceCap(t *testing.T) {
	c, p, _ := newPaced(
		t,
		map[string]string{"example.com": "User-agent: *\nCrawl-delay: 3600\n"},
		1<<20,
	)
	c.Check(context.Background(), example, "/a")
	p.Pace(example)
	if w := p.Pace(example); w != time.Minute {
		t.Fatalf("Pace = %v, want the 1m cap", w)
	}
}

func TestPaceWithoutDelay(t *testing.T) {
	c, p, _ := newPaced(t, map[string]string{"example.com": "User-agent: *\nDisallow: /x\n"}, 1<<20)
	c.Check(context.Background(), example, "/a")
	for range 3 {
		if w := p.Pace(example); w != 0 {
			t.Fatalf("Pace = %v, want 0", w)
		}
	}
}

// Guards: C2
//
// A caller's first request to an origin, for /robots.txt, goes before
// robots.txt is fetched, so its delay isn't known yet. It still counts.
func TestPaceRobotsTxtFirst(t *testing.T) {
	c, p, _ := newPaced(
		t,
		map[string]string{"example.com": "User-agent: *\nCrawl-delay: 10\n"},
		1<<20,
	)
	ctx := context.Background()

	if got, _ := c.Check(ctx, example, "/robots.txt"); got != Allowed {
		t.Fatalf("Check(/robots.txt) = %v", got)
	}
	if w := p.Pace(example); w != 0 {
		t.Fatalf("Pace for the first request = %v, want 0", w)
	}
	c.Check(ctx, example, "/a")
	if w := p.Pace(example); w != 10*time.Second {
		t.Fatalf("Pace right after /robots.txt = %v, want 10s", w)
	}
}

// Guards: C2
//
// An origin dropped from the robots.txt cache keeps its pacing.
func TestPaceSurvivesEviction(t *testing.T) {
	const robots = "User-agent: *\nCrawl-delay: 10\n"
	size := entrySize("https://example.com", Parse([]byte(robots), agent))
	c, p, _ := newPaced(t, map[string]string{
		"example.com": robots, "b.example": robots, "c.example": robots,
	}, 2*size)
	ctx := context.Background()

	c.Check(ctx, example, "/a")
	p.Pace(example)
	for _, h := range []string{"b.example", "c.example"} {
		c.Check(ctx, Origin{Scheme: "https", Authority: h}, "/a")
	}
	if n, _ := c.Stats(); n != 2 {
		t.Fatalf("cache holds %d origins, want 2 after evicting example.com", n)
	}
	c.Check(ctx, example, "/a")
	if w := p.Pace(example); w != 10*time.Second {
		t.Fatalf("Pace after eviction = %v, want 10s", w)
	}
}

// Origins whose last request is longer ago than the cap are forgotten, so
// the Pacer holds only the origins it may still refuse.
func TestPaceForgets(t *testing.T) {
	c, p, clk := newPaced(
		t,
		map[string]string{"example.com": "User-agent: *\nCrawl-delay: 10\n"},
		1<<20,
	)
	c.Check(context.Background(), example, "/a")
	p.Pace(example)
	clk.advance(time.Minute)
	p.Pace(Origin{Scheme: "https", Authority: "other.example"})
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, ok := p.last[example.key()]; ok || len(p.last) != 1 {
		t.Fatalf("Pacer holds %v", p.last)
	}
}

// A Retry-After holds the origin, capped, and a shorter one doesn't end a
// longer one.
func TestHold(t *testing.T) {
	_, p, clk := newPaced(t, nil, 1<<20)
	other := Origin{Scheme: "https", Authority: "other.example"}

	p.Hold(example, 2*time.Minute)
	if got := p.Held(example); got != 2*time.Minute {
		t.Errorf("held %v, want 2m", got)
	}
	if got := p.Held(other); got != 0 {
		t.Errorf("another origin held %v", got)
	}
	// The cache key: another spelling of the same origin is held too.
	if got := p.Held(Origin{Scheme: "HTTPS", Authority: "Example.com:443"}); got != 2*time.Minute {
		t.Errorf("held %v for another spelling", got)
	}

	p.Hold(example, time.Minute)
	if got := p.Held(example); got != 2*time.Minute {
		t.Errorf("a shorter hold cut it to %v", got)
	}

	p.Hold(other, 48*time.Hour)
	if got := p.Held(other); got != time.Hour {
		t.Errorf("held %v, want the 1h cap", got)
	}

	clk.advance(2 * time.Minute)
	if got := p.Held(example); got != 0 {
		t.Errorf("held %v after it ended", got)
	}

	// An ended hold is forgotten with the next sweep.
	p.Pace(example)
	p.mu.Lock()
	_, kept := p.until[example.key()]
	p.mu.Unlock()
	if kept {
		t.Error("an ended hold was kept")
	}

	// Hold sweeps as well, for a server that never calls Pace.
	p.Hold(other, time.Second)
	clk.advance(time.Hour)
	p.Hold(example, time.Minute)
	p.mu.Lock()
	_, kept = p.until[other.key()]
	p.mu.Unlock()
	if kept {
		t.Error("an ended hold was kept without Pace")
	}
}

// Guards: C2
// Concurrent requests to an origin without a Crawl-delay all go through:
// none is refused for reading the time before another that got the lock first.
func TestPaceConcurrentWithoutDelay(t *testing.T) {
	p := NewPacer(
		func(Origin) (time.Duration, bool) { return 0, true },
		time.Minute,
		time.Hour,
		time.Now,
	)
	o := Origin{Scheme: "https", Authority: "example.com"}

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 20000 {
				if wait := p.Pace(o); wait != 0 {
					t.Errorf("refused for %v without a Crawl-delay", wait)
					return
				}
			}
		})
	}
	wg.Wait()
}

// A snapshot restored into a new Pacer keeps the holds and the pacing.
func TestPacerSnapshotRoundTrip(t *testing.T) {
	c, p, clk := newPaced(
		t,
		map[string]string{"b.example": "User-agent: *\nCrawl-delay: 10\n"},
		1<<20,
	)
	a := Origin{Scheme: "https", Authority: "a.example"}
	b := Origin{Scheme: "https", Authority: "b.example"}
	c.Check(context.Background(), b, "/a")
	p.Hold(a, 30*time.Second)
	if w := p.Pace(b); w != 0 {
		t.Fatalf("first Pace = %v, want 0", w)
	}

	q := NewPacer(c.Delay, time.Minute, time.Hour, clk.now)
	q.RestoreHolds(p.Holds())
	q.RestoreLast(p.Last(), p.Unseen())
	if h := q.Held(a); h != 30*time.Second {
		t.Errorf("Held after Restore = %v, want 30s", h)
	}
	if w := q.Pace(b); w != 10*time.Second {
		t.Errorf("Pace after Restore = %v, want 10s", w)
	}
}

// Guards: C2
//
// An origin absent from a restored last map waits from the earlier run's
// unseen, or from the cap ago if that is later: an earlier run that paced from
// its own start a moment ago passes that on. Without an unseen the map can't
// be trusted to be complete, and the start-time rule stays.
func TestPacerRestoreUnseen(t *testing.T) {
	known := Origin{Scheme: "https", Authority: "known.example"}
	unknown := Origin{Scheme: "https", Authority: "unknown.example"}
	delay := func(o Origin) (time.Duration, bool) {
		if o == known {
			return 30 * time.Second, true
		}
		return 0, false
	}
	for _, tc := range []struct {
		name                string
		unseen              time.Duration // before now; -1 for none
		wantKnown, wantUnkn time.Duration
	}{
		{"long ago", time.Hour, 0, 0},
		{"5s ago", 5 * time.Second, 25 * time.Second, 55 * time.Second},
		{"in the future", -time.Hour, 30 * time.Second, time.Minute},
		{"none", -1, 30 * time.Second, time.Minute},
	} {
		clk := newClock()
		p := NewPacer(delay, time.Minute, time.Hour, clk.now)
		var unseen time.Time
		if tc.unseen != -1 {
			unseen = clk.now().Add(-tc.unseen)
		}
		p.RestoreLast(map[string]time.Time{}, unseen)
		if w := p.Pace(known); w != tc.wantKnown {
			t.Errorf("%s: Pace(known) = %v, want %v", tc.name, w, tc.wantKnown)
		}
		if w := p.Pace(unknown); w != tc.wantUnkn {
			t.Errorf("%s: Pace(unknown) = %v, want %v", tc.name, w, tc.wantUnkn)
		}
	}
}

// Guards: C2
//
// Without a last map nothing is known of the requests before the start, so
// the start-time rule stays, while the holds come back.
func TestPacerRestoreWithoutLast(t *testing.T) {
	clk := newClock()
	delay := func(Origin) (time.Duration, bool) { return 0, false }
	p := NewPacer(delay, time.Minute, time.Hour, clk.now)
	a := Origin{Scheme: "https", Authority: "a.example"}
	b := Origin{Scheme: "https", Authority: "b.example"}

	p.RestoreHolds(map[string]time.Time{a.key(): clk.now().Add(30 * time.Second)})
	if h := p.Held(a); h != 30*time.Second {
		t.Errorf("Held = %v, want 30s", h)
	}
	if w := p.Pace(b); w != time.Minute {
		t.Errorf("Pace(b) = %v, want 1m", w)
	}
}

// A state file may come from a clock that was ahead, or from a longer
// maxHold.
func TestPacerRestoreClamps(t *testing.T) {
	clk := newClock()
	delay := func(Origin) (time.Duration, bool) { return 10 * time.Second, true }
	p := NewPacer(delay, time.Minute, time.Hour, clk.now)
	now := clk.now()
	a := Origin{Scheme: "https", Authority: "a.example"}
	b := Origin{Scheme: "https", Authority: "b.example"}
	c := Origin{Scheme: "https", Authority: "c.example"}

	p.RestoreLast(map[string]time.Time{a.key(): now.Add(time.Hour)}, now.Add(-time.Hour))
	p.RestoreHolds(map[string]time.Time{
		b.key(): now.Add(7 * 24 * time.Hour),
		c.key(): now.Add(-time.Second),
	})
	if w := p.Pace(a); w != 10*time.Second {
		t.Errorf("Pace after a last request in the future = %v, want 10s", w)
	}
	if h := p.Held(b); h != time.Hour {
		t.Errorf("Held(b) = %v, want 1h", h)
	}
	if h := p.Held(c); h != 0 {
		t.Errorf("Held(c) = %v, want 0", h)
	}
	if until := p.Holds(); len(until) != 1 {
		t.Errorf("Snapshot holds %v, want only b", until)
	}
}

// Keys from a file are canonicalised, and those no origin can have are
// dropped.
func TestPacerRestoreKeys(t *testing.T) {
	clk := newClock()
	delay := func(Origin) (time.Duration, bool) { return 0, true }
	p := NewPacer(delay, time.Minute, time.Hour, clk.now)
	now := clk.now()
	early, late := now.Add(-20*time.Second), now.Add(-10*time.Second)

	paced := p.RestoreLast(map[string]time.Time{
		"HTTPS://Example.COM": late,
		"https://example.com": early,
		"ftp://x":             late,
		"":                    late,
		"example.com":         late,
	}, now.Add(-time.Hour))
	holds := p.RestoreHolds(map[string]time.Time{
		"HTTPS://Example.COM": now.Add(time.Minute),
		"https://example.com": now.Add(time.Second),
		"example.com":         now.Add(time.Minute),
	})
	last, until := p.Last(), p.Holds()
	if len(last) != 1 || !last["https://example.com"].Equal(late) {
		t.Errorf("last = %v, want only https://example.com at %v", last, late)
	}
	if len(until) != 1 || !until["https://example.com"].Equal(now.Add(time.Minute)) {
		t.Errorf("until = %v, want only https://example.com at +1m", until)
	}
	// Counted by origin, not by key, so the startup log says what was taken up.
	if paced != 1 || holds != 1 {
		t.Errorf("RestoreLast, RestoreHolds = %d, %d; want 1, 1", paced, holds)
	}
}

// Every key a Pacer writes comes back, even one url.Parse would refuse, and
// a key with more than an authority after the scheme is still dropped.
func TestPacerRestoreOwnKeys(t *testing.T) {
	clk := newClock()
	delay := func(Origin) (time.Duration, bool) { return 0, true }
	p := NewPacer(delay, time.Minute, time.Hour, clk.now)
	odd := Origin{Scheme: "https", Authority: "example.com:abc"}
	p.Hold(odd, time.Minute)
	if len(p.Holds()) != 1 {
		t.Fatalf("no hold for %v", odd)
	}

	q := NewPacer(delay, time.Minute, time.Hour, clk.now)
	if n := q.RestoreHolds(p.Holds()); n != 1 || q.Held(odd) != time.Minute {
		t.Errorf("RestoreHolds = %d, Held = %v; want 1, 1m", n, q.Held(odd))
	}
	until := map[string]time.Time{"https://example.com/path": clk.now().Add(time.Minute)}
	if n := q.RestoreHolds(until); n != 0 {
		t.Errorf("RestoreHolds took up %v", until)
	}
}

// A closed Pacer lets nothing through and records nothing.
func TestPacerClose(t *testing.T) {
	_, p, _ := newPaced(t, map[string]string{"example.com": "User-agent: *\n"}, 1<<20)
	p.Pace(Origin{Scheme: "https", Authority: "other.example"})
	before := p.Last()

	p.Close()
	if w := p.Pace(example); w <= 0 {
		t.Errorf("Pace after Close = %v, want > 0", w)
	}
	after := p.Last()
	if len(after) != len(before) {
		t.Errorf("Snapshot changed after Close: %v, was %v", after, before)
	}
}

// Guards: C2
//
// A restored last request doesn't say what the origin's Crawl-delay is: with
// the delay unknown, as for a /robots.txt request whose copy wasn't restored,
// the request waits the cap from that last request, not from the start, and
// only until this run lets a request through to the origin.
func TestPacerRestoredLastUnknownDelay(t *testing.T) {
	clk := newClock()
	known := false
	delay := func(Origin) (time.Duration, bool) { return 0, known }
	p := NewPacer(delay, time.Minute, time.Hour, clk.now)
	clk.advance(10 * time.Minute)

	p.RestoreLast(
		map[string]time.Time{example.key(): clk.now().Add(-2 * time.Second)},
		clk.now().Add(-time.Hour),
	)
	if w := p.Pace(example); w != 58*time.Second {
		t.Fatalf("Pace 2s after a restored last request, the delay unknown = %v, want 58s", w)
	}

	known = true
	clk.advance(58 * time.Second)
	if w := p.Pace(example); w != 0 {
		t.Fatalf("Pace once the cap has passed = %v, want 0", w)
	}
	known = false
	if w := p.Pace(example); w != 0 {
		t.Fatalf("Pace after this run's request, the delay unknown = %v, want 0", w)
	}
}
