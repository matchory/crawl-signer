package metrics

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	dto "github.com/prometheus/client_model/go"

	"github.com/matchory/crawl-signer/internal/redispacer"
	"github.com/matchory/crawl-signer/internal/robots"
)

type fakeFetcher []struct {
	r   robots.Result
	err error
}

func (f *fakeFetcher) Fetch(context.Context, robots.Origin, string) (robots.Result, error) {
	x := (*f)[0]
	*f = (*f)[1:]
	return x.r, x.err
}

type fakeBackend struct{ err error }

func (b fakeBackend) Sign(context.Context, []byte) ([]byte, error) { return []byte("sig"), b.err }

func TestMetrics(t *testing.T) {
	reg := prometheus.NewPedanticRegistry()
	m := New(reg)

	f := m.Fetcher(&fakeFetcher{
		{r: robots.Result{Status: 200, Body: []byte("User-agent: *\nDisallow: /x\n")}},
		{r: robots.Result{Status: 503}},
		{err: errors.New("dial")},
	})
	now := time.Now()
	c := robots.NewCache(f, "ExampleBot", 1<<20, func() time.Time { return now })
	m.Cache(c)
	ctx := context.Background()
	c.Check(ctx, robots.Origin{Scheme: "https", Authority: "a.example"}, "/")
	c.Check(ctx, robots.Origin{Scheme: "https", Authority: "a.example"}, "/")
	c.Check(ctx, robots.Origin{Scheme: "https", Authority: "b.example"}, "/")
	c.Check(ctx, robots.Origin{Scheme: "https", Authority: "c.example"}, "/")

	m.Backend(fakeBackend{}).Sign(ctx, nil)
	m.Backend(fakeBackend{err: errors.New("down")}).Sign(ctx, nil)
	m.Verdict("ok", time.Millisecond)
	m.Verdict("robots", time.Millisecond)
	m.Verdict("ok", 2*time.Second)
	m.Reload(true)
	m.Reload(false)
	m.Reload(true)
	m.BuildInfo("v1.2.3")
	m.StateWrite(true)
	m.StateWrite(false)
	m.StateWrite(true)
	m.StateDropped(3)
	m.StateDropped(0)

	_, size := c.Stats()
	want := `
# HELP crawl_signer_requests_total Requests by verdict.
# TYPE crawl_signer_requests_total counter
crawl_signer_requests_total{verdict="body"} 0
crawl_signer_requests_total{verdict="crawl-delay"} 0
crawl_signer_requests_total{verdict="method"} 0
crawl_signer_requests_total{verdict="ok"} 2
crawl_signer_requests_total{verdict="pacing"} 0
crawl_signer_requests_total{verdict="port"} 0
crawl_signer_requests_total{verdict="retry-after"} 0
crawl_signer_requests_total{verdict="robots"} 1
crawl_signer_requests_total{verdict="robots-unavailable"} 0
crawl_signer_requests_total{verdict="scheme"} 0
crawl_signer_requests_total{verdict="signing"} 0
crawl_signer_requests_total{verdict="target"} 0
# HELP crawl_signer_build_info Always 1; the version label names the running build.
# TYPE crawl_signer_build_info gauge
crawl_signer_build_info{version="v1.2.3"} 1
# HELP crawl_signer_robots_cache_bytes Size of the cached robots.txt rules.
# TYPE crawl_signer_robots_cache_bytes gauge
crawl_signer_robots_cache_bytes ` + strconv.FormatInt(size, 10) + `
# HELP crawl_signer_robots_cache_entries Origins in the robots.txt cache.
# TYPE crawl_signer_robots_cache_entries gauge
crawl_signer_robots_cache_entries 3
# HELP crawl_signer_robots_cache_hits_total robots.txt checks answered from a fresh cache entry.
# TYPE crawl_signer_robots_cache_hits_total counter
crawl_signer_robots_cache_hits_total 1
# HELP crawl_signer_robots_cache_misses_total robots.txt checks that needed a fetch.
# TYPE crawl_signer_robots_cache_misses_total counter
crawl_signer_robots_cache_misses_total 3
# HELP crawl_signer_robots_fetches_in_flight robots.txt fetches running; at the limit, new ones wait.
# TYPE crawl_signer_robots_fetches_in_flight gauge
crawl_signer_robots_fetches_in_flight 0
# HELP crawl_signer_robots_fetches_limit The most robots.txt fetches that run at once.
# TYPE crawl_signer_robots_fetches_limit gauge
crawl_signer_robots_fetches_limit 256
# HELP crawl_signer_robots_fetch_total robots.txt fetches by outcome.
# TYPE crawl_signer_robots_fetch_total counter
crawl_signer_robots_fetch_total{outcome="2xx"} 1
crawl_signer_robots_fetch_total{outcome="5xx"} 1
crawl_signer_robots_fetch_total{outcome="error"} 1
# HELP crawl_signer_sign_total Signing key calls by result.
# TYPE crawl_signer_sign_total counter
crawl_signer_sign_total{result="error"} 1
crawl_signer_sign_total{result="ok"} 1
# HELP crawl_signer_reloads_total Reloads of the keys by result.
# TYPE crawl_signer_reloads_total counter
crawl_signer_reloads_total{result="error"} 1
crawl_signer_reloads_total{result="ok"} 2
# HELP crawl_signer_state_writes_total Writes of the state file by result.
# TYPE crawl_signer_state_writes_total counter
crawl_signer_state_writes_total{result="error"} 1
crawl_signer_state_writes_total{result="ok"} 2
# HELP crawl_signer_state_entries_dropped_total Entries left out of the state file to fit its size bound.
# TYPE crawl_signer_state_entries_dropped_total counter
crawl_signer_state_entries_dropped_total 3
`
	names := []string{
		"crawl_signer_requests_total",
		"crawl_signer_build_info",
		"crawl_signer_robots_cache_bytes",
		"crawl_signer_robots_cache_entries",
		"crawl_signer_robots_cache_hits_total",
		"crawl_signer_robots_cache_misses_total",
		"crawl_signer_robots_fetches_in_flight",
		"crawl_signer_robots_fetches_limit",
		"crawl_signer_robots_fetch_total",
		"crawl_signer_sign_total",
		"crawl_signer_reloads_total",
		"crawl_signer_state_writes_total",
		"crawl_signer_state_entries_dropped_total",
	}
	if err := testutil.GatherAndCompare(reg, strings.NewReader(want), names...); err != nil {
		t.Error(err)
	}
	for _, h := range []struct {
		c     prometheus.Collector
		name  string
		count uint64
	}{
		{m.signSeconds, "crawl_signer_sign_seconds", 2},
		{m.fetchSecs, "crawl_signer_robots_fetch_seconds", 3},
		{m.decisions, "crawl_signer_decision_seconds", 3},
	} {
		if n := testutil.CollectAndCount(h.c, h.name); n != 1 {
			t.Errorf("%s: %d series", h.name, n)
		}
		var mm dto.Metric
		if err := h.c.(prometheus.Histogram).Write(
			&mm,
		); err != nil ||
			mm.GetHistogram().GetSampleCount() != h.count {
			t.Errorf(
				"%s: %d observations, want %d",
				h.name,
				mm.GetHistogram().GetSampleCount(),
				h.count,
			)
		}
	}
}

// A pacing store's calls are timed and its errors counted by operation,
// each operation's errors present from the start.
func TestPacingStore(t *testing.T) {
	reg := prometheus.NewPedanticRegistry()
	m := New(reg)
	p := redispacer.New(nil, nil, redispacer.Options{}, "a", time.Now)
	m.PacingStore(p)
	p.OnCall("pace", time.Millisecond, nil)
	p.OnCall("pace", time.Millisecond, errors.New("down"))

	want := `
# HELP crawl_signer_pacing_store_errors_total Pacing store calls that failed, by operation.
# TYPE crawl_signer_pacing_store_errors_total counter
crawl_signer_pacing_store_errors_total{operation="check"} 0
crawl_signer_pacing_store_errors_total{operation="held"} 0
crawl_signer_pacing_store_errors_total{operation="hold"} 0
crawl_signer_pacing_store_errors_total{operation="pace"} 1
`
	err := testutil.GatherAndCompare(reg, strings.NewReader(want),
		"crawl_signer_pacing_store_errors_total")
	if err != nil {
		t.Error(err)
	}
	if n := testutil.CollectAndCount(reg, "crawl_signer_pacing_store_seconds"); n != 1 {
		t.Errorf("%d pacing store histograms, want the one for pace", n)
	}
}
