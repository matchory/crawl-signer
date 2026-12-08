package main

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/matchory/crawl-signer/internal/config"
	"github.com/matchory/crawl-signer/internal/metrics"
	"github.com/matchory/crawl-signer/internal/robots"
	"github.com/matchory/crawl-signer/internal/state"
)

type stateClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *stateClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *stateClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// delayFetcher serves every origin a robots.txt with a 30 s Crawl-delay
// that disallows /private, and counts the fetches.
type delayFetcher struct{ n atomic.Int32 }

func (f *delayFetcher) Fetch(context.Context, robots.Origin, string) (robots.Result, error) {
	f.n.Add(1)
	return robots.Result{
		Status: 200,
		Body:   []byte("User-agent: *\nCrawl-delay: 30\nDisallow: /private\n"),
	}, nil
}

// instance is what openState restores into: a fresh cache and pacer.
type instance struct {
	st      *persister
	cache   *robots.Cache
	pacer   *robots.Pacer
	fetches *delayFetcher
}

var (
	held   = robots.Origin{Scheme: "https", Authority: "held.example"}
	paced  = robots.Origin{Scheme: "https", Authority: "paced.example"}
	other  = robots.Origin{Scheme: "https", Authority: "other.example"}
	unseen = robots.Origin{Scheme: "https", Authority: "unseen.example"}
)

func stateConfig(t *testing.T) config.Config {
	t.Helper()
	return config.Config{
		StateFile:            filepath.Join(t.TempDir(), "state.json"),
		RobotsAgent:          "ExampleBot",
		RobotsCacheBytes:     1 << 20,
		MaxCrawlDelaySeconds: 60,
		MaxRetryAfterSeconds: 3600,
	}
}

// boot starts an instance from cfg's state file, as run does.
func boot(t *testing.T, cfg config.Config, clk *stateClock) *instance {
	t.Helper()
	f := &delayFetcher{}
	c := robots.NewCache(f, cfg.RobotsAgent, cfg.RobotsCacheBytes, clk.now)
	p := robots.NewPacer(
		c.Delay,
		time.Duration(cfg.MaxCrawlDelaySeconds)*time.Second,
		time.Duration(cfg.MaxRetryAfterSeconds)*time.Second,
		clk.now,
	)
	st, err := openState(cfg, c, p, metrics.New(prometheus.NewRegistry()), clk.now)
	if err != nil {
		t.Fatal(err)
	}
	return &instance{st: st, cache: c, pacer: p, fetches: f}
}

// crawled holds one origin, paces another and fetches the robots.txt of
// that one and a third, long enough after the start that the start-time
// rule refuses nothing.
func crawled(t *testing.T, cfg config.Config, clk *stateClock) *instance {
	t.Helper()
	a := boot(t, cfg, clk)
	clk.advance(2 * time.Minute)
	a.pacer.Hold(held, time.Hour)
	for _, o := range []robots.Origin{paced, other} {
		if got, _ := a.cache.Check(context.Background(), o, "/"); got != robots.Allowed {
			t.Fatalf("%v: %v", o, got)
		}
	}
	if d := a.pacer.Pace(paced); d != 0 {
		t.Fatalf("first request to %v waits %v", paced, d)
	}
	return a
}

// readFile decodes the state file at path.
func readFile(t *testing.T, path string) map[string]any {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var f map[string]any
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

// noFetch checks that b decides paced's and other's robots.txt from restored
// copies.
func noFetch(t *testing.T, b *instance) {
	t.Helper()
	if got, _ := b.cache.Check(context.Background(), paced, "/"); got != robots.Allowed {
		t.Errorf("%v: %v", paced, got)
	}
	if got, _ := b.cache.Check(context.Background(), other, "/private"); got != robots.Disallowed {
		t.Errorf("%v /private: %v", other, got)
	}
	if n := b.fetches.n.Load(); n != 0 {
		t.Errorf("%d robots.txt fetches after the restart", n)
	}
}

// Guards: C2
// After a clean shutdown the hold still refuses, the paced origin waits only
// for the rest of its Crawl-delay, an origin not paced recently goes at
// once, and the cached robots.txt decide without a fetch.
func TestStateCleanRestart(t *testing.T) {
	clk := &stateClock{t: time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)}
	cfg := stateConfig(t)
	a := crawled(t, cfg, clk)
	clk.advance(10 * time.Second)
	a.st.shutdown(clk.now())

	clk.advance(5 * time.Second)
	out := captureLog(t)
	b := boot(t, cfg, clk)
	t.Cleanup(func() { b.st.shutdown(clk.now()) })
	restored(t, out, `"clean":true,"paced":1,"holds":1,"copies":2}`)
	if d := b.pacer.Held(held); d <= 0 {
		t.Error("the hold was lost")
	}
	if d := b.pacer.Pace(paced); d != 15*time.Second {
		t.Errorf("%v waits %v, want the 15 s left of its Crawl-delay", paced, d)
	}
	if d := b.pacer.Pace(other); d != 0 {
		t.Errorf("%v, never paced, waits %v", other, d)
	}
	noFetch(t, b)
}

// Guards: C2
// After a crash only the last periodic write is there: the hold still
// refuses and the copies decide, but pacing isn't trusted, so the start-time
// rule applies.
func TestStateCrashRestart(t *testing.T) {
	clk := &stateClock{t: time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)}
	cfg := stateConfig(t)
	a := crawled(t, cfg, clk)
	a.st.tick()
	clk.advance(10 * time.Second)
	a.st.release()

	clk.advance(5 * time.Second)
	out := captureLog(t)
	b := boot(t, cfg, clk)
	t.Cleanup(func() { b.st.shutdown(clk.now()) })
	restored(t, out, `"clean":false,"paced":0,"holds":1,"copies":2,"pacing":"crash snapshot"}`)
	if d := b.pacer.Held(held); d <= 0 {
		t.Error("the hold was lost")
	}
	for _, o := range []robots.Origin{paced, other} {
		if d := b.pacer.Pace(o); d != 30*time.Second {
			t.Errorf("%v waits %v, want its whole Crawl-delay from the start", o, d)
		}
	}
	noFetch(t, b)
}

// Guards: C2
// A run that paced from its own start, after a crash, and stopped cleanly
// within the cap passes that on: the next start doesn't take an origin it
// let nothing through to as free, though its last request was a moment
// before the crash.
func TestStateQuickRestarts(t *testing.T) {
	clk := &stateClock{t: time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)}
	cfg := stateConfig(t)
	a := crawled(t, cfg, clk)
	a.st.tick()
	a.st.release()

	clk.advance(time.Second)
	b := boot(t, cfg, clk)
	clk.advance(4 * time.Second)
	b.st.shutdown(clk.now())

	clk.advance(time.Second)
	c := boot(t, cfg, clk)
	t.Cleanup(func() { c.st.shutdown(clk.now()) })
	if d := c.pacer.Pace(paced); d != 25*time.Second {
		t.Errorf("%v waits %v, want the 25 s left of its Crawl-delay from the run before", paced, d)
	}
}

// Guards: C2
// A clean snapshot written under a lower max_crawl_delay_seconds restores
// its last requests, but an origin absent from it may have had one within
// the new cap, so the start-time rule applies to it.
func TestStateLowerCap(t *testing.T) {
	clk := &stateClock{t: time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)}
	cfg := stateConfig(t)
	a := crawled(t, cfg, clk)
	clk.advance(10 * time.Second)
	a.st.shutdown(clk.now())

	cfg.MaxCrawlDelaySeconds = 120
	out := captureLog(t)
	b := boot(t, cfg, clk)
	t.Cleanup(func() { b.st.shutdown(clk.now()) })
	restored(t, out, `"pacing":"written under a lower max_crawl_delay_seconds"}`)
	if d := b.pacer.Pace(paced); d != 20*time.Second {
		t.Errorf("%v waits %v, want the 20 s left of its Crawl-delay", paced, d)
	}
	if d := b.pacer.Pace(other); d != 30*time.Second {
		t.Errorf("%v waits %v, want its whole Crawl-delay from the start", other, d)
	}
}

// Guards: C2
// A clean snapshot at least max_crawl_delay_seconds old may predate a run
// without the file, whose requests it lacks, so the start-time rule applies
// as after a crash. One written in the future, by a clock since set back,
// counts as recent.
func TestStateOldCleanSnapshot(t *testing.T) {
	for _, tc := range []struct {
		name     string
		after    time.Duration
		wantWait time.Duration
		wantLog  string
	}{
		{
			"older than the cap", 90 * time.Second, 30 * time.Second,
			`"clean":true,"paced":0,"holds":1,"copies":2,"pacing":"older than max_crawl_delay_seconds"}`,
		},
		{
			"from the future", -10 * time.Second, 0,
			`"clean":true,"paced":1,"holds":1,"copies":2}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clk := &stateClock{t: time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)}
			cfg := stateConfig(t)
			a := crawled(t, cfg, clk)
			a.st.shutdown(clk.now())

			clk.advance(tc.after)
			out := captureLog(t)
			b := boot(t, cfg, clk)
			t.Cleanup(func() { b.st.shutdown(clk.now()) })
			restored(t, out, tc.wantLog)
			if d := b.pacer.Pace(other); d != tc.wantWait {
				t.Errorf("%v waits %v, want %v", other, d, tc.wantWait)
			}
		})
	}
}

// Guards: C2
// The startup write replaces a clean snapshot with one that isn't, so a
// crash before the next write can't restore pacing older than this run's
// requests.
func TestStateStartupWriteMarksUnclean(t *testing.T) {
	clk := &stateClock{t: time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)}
	cfg := stateConfig(t)
	a := crawled(t, cfg, clk)
	a.st.shutdown(clk.now())
	if f := readFile(t, cfg.StateFile); f["clean"] != true {
		t.Fatalf("shutdown wrote %v", f)
	}

	b := boot(t, cfg, clk)
	if f := readFile(t, cfg.StateFile); f["clean"] != nil || f["last"] != nil {
		t.Errorf("after the startup write the file is %v", f)
	}
	b.st.release()

	c := boot(t, cfg, clk)
	t.Cleanup(func() { c.st.shutdown(clk.now()) })
	if d := c.pacer.Pace(paced); d != 30*time.Second {
		t.Errorf("%v waits %v after a crash, want its whole Crawl-delay", paced, d)
	}
}

// Guards: C2
// A state_file crawl-signer can't use stops startup: every later write would
// fail too, and the next start would trust a snapshot older than this run.
func TestStateStartupStops(t *testing.T) {
	clk := &stateClock{t: time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)}
	for name, setup := range map[string]func(t *testing.T) string{
		"directory missing": func(t *testing.T) string {
			return filepath.Join(t.TempDir(), "missing", "state.json")
		},
		"directory read-only": func(t *testing.T) string {
			if os.Geteuid() == 0 {
				t.Skip("root writes a read-only directory")
			}
			dir := t.TempDir()
			path := filepath.Join(dir, "state.json")
			// The lock file exists, so the startup write is what fails.
			if err := os.WriteFile(path+".lock", nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(dir, 0o500); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { os.Chmod(dir, 0o700) })
			return path
		},
		"a directory": func(t *testing.T) string {
			path := filepath.Join(t.TempDir(), "state.json")
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
			return path
		},
		"copies file a directory": func(t *testing.T) string {
			path := filepath.Join(t.TempDir(), "state.json")
			if err := os.Mkdir(path+copiesSuffix, 0o700); err != nil {
				t.Fatal(err)
			}
			return path
		},
		"copies file locked": func(t *testing.T) string {
			path := filepath.Join(t.TempDir(), "state.json")
			s, err := state.Open(path+copiesSuffix, state.CopiesLimit(1<<20))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { s.Close() })
			return path
		},
		"locked": func(t *testing.T) string {
			path := filepath.Join(t.TempDir(), "state.json")
			s, err := state.Open(path, state.PacingLimit)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { s.Close() })
			return path
		},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := stateConfig(t)
			cfg.StateFile = setup(t)
			c := robots.NewCache(&delayFetcher{}, cfg.RobotsAgent, cfg.RobotsCacheBytes, clk.now)
			p := robots.NewPacer(c.Delay, time.Minute, time.Hour, clk.now)
			st, err := openState(cfg, c, p, metrics.New(prometheus.NewRegistry()), clk.now)
			if err == nil {
				st.release()
				t.Fatal("started")
			}
			if !strings.Contains(err.Error(), cfg.StateFile) {
				t.Errorf("error %q doesn't name %s", err, cfg.StateFile)
			}
		})
	}
}

// captureLog sends slog's records to the returned buffer for the rest of
// the test.
func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	before := slog.Default()
	t.Cleanup(func() { slog.SetDefault(before) })
	var out bytes.Buffer
	slog.SetDefault(jsonLogger(&out))
	return &out
}

// restored checks that out logged the restore with the attributes want
// ends with.
func restored(t *testing.T, out *bytes.Buffer, want string) {
	t.Helper()
	for line := range strings.Lines(out.String()) {
		if strings.Contains(line, `"msg":"state restored"`) {
			if !strings.HasSuffix(strings.TrimSpace(line), want) {
				t.Errorf("logged %s, want it to end %s", line, want)
			}
			return
		}
	}
	t.Errorf("no state restored in %s", out)
}

// A file whose contents are bad is ignored with a warning, and the startup
// write replaces it.
func TestStateBadFileIgnored(t *testing.T) {
	clk := &stateClock{t: time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)}
	hold := clk.now().Add(time.Hour).Format(time.RFC3339Nano)
	for name, content := range map[string]string{
		"malformed": `{"version":1,"holds":`,
		"version 2": `{"version":2,"clean":true,"holds":{"https://held.example":"` + hold + `"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			out := captureLog(t)
			cfg := stateConfig(t)
			if err := os.WriteFile(cfg.StateFile, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			b := boot(t, cfg, clk)
			t.Cleanup(func() { b.st.shutdown(clk.now()) })
			if d := b.pacer.Held(held); d != 0 {
				t.Errorf("hold %v restored from an ignored file", d)
			}
			if !strings.Contains(out.String(), `"level":"WARN"`) {
				t.Errorf("no warning: %s", out)
			}
			if f := readFile(t, cfg.StateFile); f["version"] != float64(state.Version) {
				t.Errorf("file not replaced: %v", f)
			}
		})
	}
}

// A copies file whose contents are bad is ignored on its own: the pacing
// file is still restored, and the copies are fetched again.
func TestStateCopiesFileIgnored(t *testing.T) {
	clk := &stateClock{t: time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)}
	cfg := stateConfig(t)
	a := crawled(t, cfg, clk)
	clk.advance(10 * time.Second)
	a.st.shutdown(clk.now())
	if err := os.WriteFile(cfg.StateFile+copiesSuffix, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}

	clk.advance(5 * time.Second)
	out := captureLog(t)
	b := boot(t, cfg, clk)
	t.Cleanup(func() { b.st.shutdown(clk.now()) })
	restored(t, out, `"clean":true,"paced":1,"holds":1,"copies":0}`)
	if !strings.Contains(out.String(), `"level":"WARN"`) {
		t.Errorf("no warning: %s", out)
	}
}

// With a pacing store, state_file isn't used: holds and pacing are kept in
// the store, and only the copies file is written and restored.
func TestStateWithPacingStore(t *testing.T) {
	clk := &stateClock{t: time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)}
	cfg := stateConfig(t)
	cfg.PacingStore = &config.PacingStore{Redis: &config.Redis{Address: "redis:6379"}}
	a := crawled(t, cfg, clk)
	a.st.tick()
	clk.advance(10 * time.Second)
	a.st.shutdown(clk.now())
	if _, err := os.Stat(cfg.StateFile); !os.IsNotExist(err) {
		t.Errorf("state_file written with a pacing store: %v", err)
	}

	clk.advance(5 * time.Second)
	out := captureLog(t)
	b := boot(t, cfg, clk)
	t.Cleanup(func() { b.st.shutdown(clk.now()) })
	restored(t, out, `"clean":false,"paced":0,"holds":0,"copies":2}`)
	noFetch(t, b)
}

// A state file from before a pacing store hands its holds on: the pacer
// takes them up for the store, and the file isn't written again.
func TestStateHoldsToPacingStore(t *testing.T) {
	clk := &stateClock{t: time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)}
	cfg := stateConfig(t)
	a := crawled(t, cfg, clk)
	clk.advance(10 * time.Second)
	a.st.shutdown(clk.now())
	before, err := os.Stat(cfg.StateFile)
	if err != nil {
		t.Fatal(err)
	}

	cfg.PacingStore = &config.PacingStore{Redis: &config.Redis{Address: "redis:6379"}}
	clk.advance(5 * time.Second)
	out := captureLog(t)
	b := boot(t, cfg, clk)
	restored(
		t,
		out,
		`"clean":false,"paced":0,"holds":1,"copies":2,"pacing":"kept in the pacing store"}`,
	)
	if until := b.pacer.Holds()["https://held.example"]; until.IsZero() {
		t.Error("the hold wasn't taken up for the pacing store")
	}
	b.pacer.Hold(paced, time.Hour)
	b.st.tick()
	b.st.shutdown(clk.now())
	if after, _ := os.Stat(cfg.StateFile); !os.SameFile(before, after) {
		t.Error("state_file was written with a pacing store")
	}
}

// Copies parsed for another robots_agent or by another crawl-signer version
// are dropped; the holds stay.
func TestStateCopiesDropped(t *testing.T) {
	clk := &stateClock{t: time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)}
	for field, value := range map[string]string{
		"robots_agent":         "OtherBot",
		"crawl_signer_version": "v0.0.0-other",
	} {
		t.Run(field, func(t *testing.T) {
			cfg := stateConfig(t)
			a := crawled(t, cfg, clk)
			a.st.shutdown(clk.now())
			f := readFile(t, cfg.StateFile+copiesSuffix)
			f[field] = value
			b, err := json.Marshal(f)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(cfg.StateFile+copiesSuffix, b, 0o600); err != nil {
				t.Fatal(err)
			}

			r := boot(t, cfg, clk)
			t.Cleanup(func() { r.st.shutdown(clk.now()) })
			if d := r.pacer.Held(held); d <= 0 {
				t.Error("the hold was lost")
			}
			if n, _ := r.cache.Stats(); n != 0 {
				t.Errorf("%d copies restored", n)
			}
		})
	}
}

// A tick writes the pacing file for a changed hold at once, the copies file
// for changed copies at most once a minute, and nothing when nothing changed;
// the pacing file it writes is never clean and carries no pacing.
func TestStateTick(t *testing.T) {
	clk := &stateClock{t: time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)}
	cfg := stateConfig(t)
	a := boot(t, cfg, clk)
	t.Cleanup(func() { a.st.shutdown(clk.now()) })
	copiesPath := cfg.StateFile + copiesSuffix
	stat := func(path string) os.FileInfo {
		t.Helper()
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		return fi
	}
	// Every write renames a new file over the old one.
	written := func(before os.FileInfo, path string) bool {
		return !os.SameFile(before, stat(path))
	}

	before := stat(cfg.StateFile)
	clk.advance(2 * time.Minute)
	a.st.tick()
	if written(before, cfg.StateFile) {
		t.Error("written with nothing changed")
	}
	if _, err := os.Stat(copiesPath); !os.IsNotExist(err) {
		t.Errorf("copies file written with no copies changed: %v", err)
	}

	a.pacer.Hold(held, time.Hour)
	a.cache.Check(context.Background(), other, "/")
	a.st.tick()
	if !written(before, cfg.StateFile) {
		t.Fatal("a new hold not written")
	}
	f := readFile(t, cfg.StateFile)
	if holds, _ := f["holds"].(map[string]any); holds["https://held.example"] == nil {
		t.Errorf("hold missing: %v", f)
	}
	if f["clean"] != nil || f["last"] != nil || f["copies"] != nil {
		t.Errorf("periodic pacing file %v", f)
	}
	copies := stat(copiesPath)

	a.cache.Check(context.Background(), paced, "/")
	a.pacer.Pace(paced)
	clk.advance(30 * time.Second)
	a.st.tick()
	if written(copies, copiesPath) {
		t.Error("a changed copy written within a minute of the last write")
	}
	clk.advance(31 * time.Second)
	a.st.tick()
	if !written(copies, copiesPath) {
		t.Fatal("a changed copy not written after a minute")
	}
	f = readFile(t, copiesPath)
	if c, _ := f["copies"].([]any); len(c) != 2 || f["holds"] != nil || f["last"] != nil {
		t.Errorf("copies file %v", f)
	}
}

// A hold that has only ended writes nothing, and a new hold writes the
// pacing file alone: the copies aren't written with it.
func TestStateTickHoldsAlone(t *testing.T) {
	clk := &stateClock{t: time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)}
	cfg := stateConfig(t)
	a := boot(t, cfg, clk)
	t.Cleanup(func() { a.st.shutdown(clk.now()) })
	clk.advance(2 * time.Minute)
	a.pacer.Hold(held, 20*time.Second)
	a.cache.Check(context.Background(), other, "/")
	a.st.tick()
	pacing, err := os.Stat(cfg.StateFile)
	if err != nil {
		t.Fatal(err)
	}
	copies, err := os.Stat(cfg.StateFile + copiesSuffix)
	if err != nil {
		t.Fatal(err)
	}

	clk.advance(30 * time.Second)
	a.cache.Check(context.Background(), paced, "/")
	a.st.tick()
	if after, _ := os.Stat(cfg.StateFile); !os.SameFile(pacing, after) {
		t.Error("written for a hold that only ended")
	}

	a.pacer.Hold(paced, time.Hour)
	a.st.tick()
	f := readFile(t, cfg.StateFile)
	if holds, _ := f["holds"].(map[string]any); holds["https://paced.example"] == nil {
		t.Fatalf("new hold missing: %v", f)
	}
	if after, _ := os.Stat(cfg.StateFile + copiesSuffix); !os.SameFile(copies, after) {
		t.Error("the copies were written for a hold")
	}
}

// A periodic write whose directory sync alone fails has replaced the file:
// it is logged as written, and the next tick doesn't write it again.
func TestStateTickNotDurable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads anything")
	}
	clk := &stateClock{t: time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)}
	cfg := stateConfig(t)
	a := boot(t, cfg, clk)
	dir := filepath.Dir(cfg.StateFile)
	if err := os.Chmod(dir, 0o300); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	out := captureLog(t)
	a.pacer.Hold(held, time.Hour)
	a.st.tick()
	a.st.tick()
	a.st.release()
	if strings.Contains(out.String(), "not written") {
		t.Errorf("logged %s", out)
	}
	if n := strings.Count(out.String(), "power loss may undo it"); n != 1 {
		t.Errorf("%d warnings of the failed sync, want 1: %s", n, out)
	}
}

// After shutdown the pacer lets nothing through, so nothing a late handler
// lets out is missing from the clean snapshot.
func TestStateShutdownClosesThePacer(t *testing.T) {
	clk := &stateClock{t: time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)}
	a := boot(t, stateConfig(t), clk)
	clk.advance(2 * time.Minute)
	if d := a.pacer.Pace(paced); d != 0 {
		t.Fatalf("before shutdown %v waits %v", paced, d)
	}
	a.st.shutdown(clk.now())
	if d := a.pacer.Pace(unseen); d <= 0 {
		t.Error("the pacer let a request through after shutdown")
	}
}

// A shutdown write whose directory sync alone fails has replaced the file,
// so the log doesn't say the next start restores no pacing.
func TestStateShutdownNotDurable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads anything")
	}
	clk := &stateClock{t: time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)}
	cfg := stateConfig(t)
	a := boot(t, cfg, clk)
	dir := filepath.Dir(cfg.StateFile)
	// The rename works; opening the directory to sync it doesn't.
	if err := os.Chmod(dir, 0o300); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	out := captureLog(t)
	a.st.shutdown(clk.now())
	if strings.Contains(out.String(), "restores no pacing") {
		t.Errorf("logged %s", out)
	}
	if !strings.Contains(out.String(), "not synced") {
		t.Errorf("no warning of the failed sync: %s", out)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if f := readFile(t, cfg.StateFile); f["clean"] != true {
		t.Errorf("the file is %v, want the clean snapshot", f)
	}
}

// Without state_file, run writes nothing beside its configuration.
func TestRunWithoutStateFile(t *testing.T) {
	t.Setenv("CRAWL_SIGNER_TEST_KEY", testKey)
	_, path, _ := started(
		t,
		`{"private_key": {"environment_variable": "CRAWL_SIGNER_TEST_KEY"}}`,
	)
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() != "config.json" && e.Name() != "s" {
			t.Errorf("run wrote %s", e.Name())
		}
	}
}

// With state_file, run writes a snapshot that isn't clean before it serves,
// and a clean one when it stops.
func TestRunKeepsState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	// Registered first, so it runs once run has returned.
	t.Cleanup(func() {
		if f := readFile(t, path); f["clean"] != true {
			t.Errorf("after the stop the file is %v", f)
		}
		if _, err := os.Stat(path + copiesSuffix); !os.IsNotExist(err) {
			t.Errorf("a copies file with no copies: %v", err)
		}
	})
	t.Setenv("CRAWL_SIGNER_TEST_KEY", testKey)
	started(
		t,
		`{"private_key": {"environment_variable": "CRAWL_SIGNER_TEST_KEY"}}`,
		`, "state_file": "`+path+`"`,
	)
	if f := readFile(t, path); f["clean"] != nil {
		t.Errorf("while running the file is %v", f)
	}
}

// A reload that changes state_file applies nothing of it, and says so.
func TestReloadWarnsOfStateFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	body := `{
  "listen": "/nonexistent",
  "user_agent": "ExampleBot/1.0",
  "signature_agent": "https://bot.example.com",
  "skip_robots_txt": true,
  "signing_key": {"private_key": {"inline_string": "a key"}}`
	if err := os.WriteFile(path, []byte(body+"\n}"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(
		path,
		[]byte(body+`, "state_file": "/var/lib/crawl-signer/state.json"}`),
		0o600,
	); err != nil {
		t.Fatal(err)
	}
	out := captureLog(t)
	build := func(config.Config) (keyed, error) { return keyed{}, nil }
	if _, err := reloaded(path, cfg, build); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "restart for other changes") {
		t.Errorf("no warning: %s", out)
	}
}
