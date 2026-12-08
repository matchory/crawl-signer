package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"google.golang.org/grpc"

	"github.com/matchory/crawl-signer/internal/extproc"
	"github.com/matchory/crawl-signer/internal/robots"
)

// countingFetcher answers every robots.txt fetch with a file, but for
// down.example, and counts the fetches per authority.
type countingFetcher struct {
	mu    sync.Mutex
	calls map[string]int
}

func (f *countingFetcher) Fetch(
	_ context.Context,
	o robots.Origin,
	_ string,
) (robots.Result, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls[o.Authority]++
	if o.Authority == "down.example" {
		return robots.Result{}, errors.New("unreachable")
	}

	return robots.Result{Status: 200, Body: []byte("User-agent: *\nDisallow: /x\n")}, nil
}

func (f *countingFetcher) count(authority string) int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.calls[authority]
}

func newRefresher() (refresher, *countingFetcher) {
	f := &countingFetcher{calls: map[string]int{}}
	cache := robots.NewCache(f, "ExampleBot", 1<<20, time.Now)

	return refresher{
		cache: cache,
		pacer: extproc.Local(robots.NewPacer(cache.Delay, time.Minute, time.Hour, time.Now)),
	}, f
}

// An origin that asked for a pause gets no robots.txt fetch an operator asks
// for either, and every origin is made due once a minute at most.
func TestRefreshWaits(t *testing.T) {
	r, f := newRefresher()
	_ = r.pacer.(extproc.Pacer).Hold(
		context.Background(),
		robots.Origin{Scheme: "https", Authority: "example.com"},
		90*time.Second,
	)

	rec := httptest.NewRecorder()
	r.ServeHTTP(
		rec,
		httptest.NewRequest(http.MethodPost, "/robots/refresh?origin=example.com", nil),
	)
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "90" {
		t.Errorf(
			"a held origin: %d, Retry-After %q, want 429 and 90",
			rec.Code,
			rec.Header().Get("Retry-After"),
		)
	}
	if n := f.count("example.com"); n != 0 {
		t.Errorf("%d fetches of a held origin's robots.txt, want 0", n)
	}

	for _, want := range []int{http.StatusNoContent, http.StatusTooManyRequests} {
		rec = httptest.NewRecorder()
		r.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/robots/refresh?origin=*", nil))
		if rec.Code != want {
			t.Errorf("every origin: %d, want %d", rec.Code, want)
		}
	}
}

// The admin listener fetches an origin's robots.txt again on a POST, once a
// minute at most, and says why when it doesn't.
func TestRefreshOverHTTP(t *testing.T) {
	r, f := newRefresher()
	post := func(h http.Handler, method, origin string) int {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(
			w,
			httptest.NewRequest(method, "/robots/refresh?origin="+url.QueryEscape(origin), nil),
		)

		return w.Code
	}
	for _, tc := range []struct {
		name, method, origin string
		want                 int
	}{
		{"an origin", http.MethodPost, "https://example.com", http.StatusNoContent},
		{"the same origin again", http.MethodPost, "example.com", http.StatusTooManyRequests},
		{"a GET", http.MethodGet, "https://example.net", http.StatusMethodNotAllowed},
		{"a page", http.MethodPost, "https://example.net/page", http.StatusBadRequest},
		{"no origin", http.MethodPost, "", http.StatusBadRequest},
		{"an origin that is down", http.MethodPost, "https://down.example", http.StatusBadGateway},
		{"every origin", http.MethodPost, allOrigins, http.StatusNoContent},
	} {
		if got := post(r, tc.method, tc.origin); got != tc.want {
			t.Errorf("%s: status %d, want %d", tc.name, got, tc.want)
		}
	}
	if f.count("example.com") != 1 || f.count("example.net") != 0 || f.count("down.example") != 1 {
		t.Errorf("fetches: %v", f.calls)
	}

	// Every origin: the next request to one starts its fetch.
	r.cache.Check(
		context.Background(),
		robots.Origin{Scheme: "https", Authority: "example.com"},
		"/",
	)
	deadline := time.Now().Add(5 * time.Second)
	for f.count("example.com") != 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if n := f.count("example.com"); n != 2 {
		t.Errorf("%d fetches of example.com after every origin was asked for, want 2", n)
	}

	r.off = true
	if got := post(r, http.MethodPost, "https://example.org"); got != http.StatusConflict {
		t.Errorf("with skip_robots_txt: status %d, want %d", got, http.StatusConflict)
	}
}

// -refresh-robots asks the running crawl-signer over its socket, and reports
// what it answered.
func TestRefreshOverTheSocket(t *testing.T) {
	// os.MkdirTemp, not t.TempDir: macOS limits a socket path to 104 bytes.
	dir, err := os.MkdirTemp("", "refresh") //nolint:usetesting // see above
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "s")
	lis, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	r, f := newRefresher()
	g := grpc.NewServer()
	g.RegisterService(&robotsService, r)
	go func() { _ = g.Serve(lis) }()
	t.Cleanup(g.Stop)

	if err := refreshRobots("", sock, "https://example.com"); err != nil {
		t.Fatal(err)
	}
	if n := f.count("example.com"); n != 1 {
		t.Errorf("%d fetches, want 1", n)
	}
	for origin, want := range map[string]string{
		"https://example.com":      "refreshed less than a minute ago",
		"https://example.com/page": "not an http or https origin",
		"https://down.example":     "unreachable",
	} {
		if err := refreshRobots(
			"",
			sock,
			origin,
		); err == nil ||
			!strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want an error with %q", origin, err, want)
		}
	}
	if err := refreshRobots("", sock, allOrigins); err != nil {
		t.Errorf("every origin: %v", err)
	}
}

// run serves the method on its socket: with skip_robots_txt, as here, it
// answers that there is nothing to refresh.
func TestRunAnswersRefresh(t *testing.T) {
	t.Setenv("CRAWL_SIGNER_TEST_KEY", testKey)
	_, path, _ := started(t, `{"private_key": {"environment_variable": "CRAWL_SIGNER_TEST_KEY"}}`)
	err := refreshRobots(path, "", "https://example.com")
	if err == nil || !strings.Contains(err.Error(), "robots.txt is off") {
		t.Errorf("refresh with skip_robots_txt: %v", err)
	}
}

// SIGUSR1 asks for every robots.txt again; SIGHUP still reloads.
func TestServeTellsTheSignalsApart(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	signals := make(chan os.Signal)
	expired, reloads := 0, 0
	r := &reloader{
		path:  filepath.Join(t.TempDir(), "missing.json"),
		count: func(bool) { reloads++ },
	}
	done := make(chan error, 1)
	go func() { done <- serve(ctx, nil, signals, nil, r, func() { expired++ }) }()
	signals <- syscall.SIGUSR1
	signals <- syscall.SIGHUP
	signals <- syscall.SIGUSR1
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if expired != 2 || reloads != 1 {
		t.Errorf("%d expiries and %d reloads, want 2 and 1", expired, reloads)
	}
}
