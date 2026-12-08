// Package metrics exposes crawl-signer's Prometheus metrics. It wraps the
// robots and sign components instead of reaching into them.
package metrics

import (
	"context"
	"strconv"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/matchory/crawl-signer/internal/redispacer"
	"github.com/matchory/crawl-signer/internal/robots"
	"github.com/matchory/crawl-signer/internal/sign"
)

// Metrics holds crawl-signer's metrics.
type Metrics struct {
	reg         prometheus.Registerer
	requests    *prometheus.CounterVec
	hits        prometheus.Counter
	misses      prometheus.Counter
	decisions   prometheus.Histogram
	fetches     *prometheus.CounterVec
	fetchSecs   prometheus.Histogram
	signs       *prometheus.CounterVec
	signSeconds prometheus.Histogram
	reloads     *prometheus.CounterVec
	stateWrites *prometheus.CounterVec
	dropped     prometheus.Counter
}

// The result label and its values.
const (
	resultLabel = "result"
	resultOK    = "ok"
	resultError = "error"
)

func result(ok bool) string {
	if ok {
		return resultOK
	}
	return resultError
}

// Verdicts are the values of requests_total's verdict label, each present
// from the start so an alert's rate() sees the first one.
var Verdicts = []string{
	"ok", "method", "body", "port", "target", "scheme",
	"robots", "robots-unavailable", "crawl-delay", "retry-after", "signing", "pacing",
}

// New registers crawl-signer's metrics with reg.
func New(reg prometheus.Registerer) *Metrics {
	m := &Metrics{
		reg: reg,
		requests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "crawl_signer_requests_total", Help: "Requests by verdict.",
		}, []string{"verdict"}),
		hits: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "crawl_signer_robots_cache_hits_total",
			Help: "robots.txt checks answered from a fresh cache entry.",
		}),
		misses: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "crawl_signer_robots_cache_misses_total",
			Help: "robots.txt checks that needed a fetch.",
		}),
		fetches: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "crawl_signer_robots_fetch_total", Help: "robots.txt fetches by outcome.",
		}, []string{"outcome"}),
		fetchSecs: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name:    "crawl_signer_robots_fetch_seconds",
			Help:    "robots.txt fetch duration, redirects included.",
			Buckets: []float64{.05, .1, .25, .5, 1, 2.5, 5, 10, 30},
		}),
		decisions: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name: "crawl_signer_decision_seconds",
			Help: "Time from a request's headers to crawl-signer's answer.",
			// A cached decision takes microseconds; a robots.txt fetch or a
			// signing call up to seconds.
			Buckets: []float64{.0001, .0005, .001, .005, .01, .05, .1, .5, 1, 2.5, 5, 10},
		}),
		signs: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "crawl_signer_sign_total", Help: "Signing key calls by result.",
		}, []string{resultLabel}),
		signSeconds: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name: "crawl_signer_sign_seconds", Help: "Signing key call duration.",
		}),
		reloads: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "crawl_signer_reloads_total", Help: "Reloads of the keys by result.",
		}, []string{resultLabel}),
		stateWrites: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "crawl_signer_state_writes_total", Help: "Writes of the state file by result.",
		}, []string{resultLabel}),
		dropped: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "crawl_signer_state_entries_dropped_total",
			Help: "Entries left out of the state file to fit its size bound.",
		}),
	}
	reg.MustRegister(
		m.requests, m.decisions, m.hits, m.misses, m.fetches, m.fetchSecs, m.signs, m.signSeconds,
		m.reloads, m.stateWrites, m.dropped,
	)
	// Present from the start, so an alert's rate() sees the first error.
	for _, result := range []string{resultOK, resultError} {
		m.signs.WithLabelValues(result)
		m.reloads.WithLabelValues(result)
		m.stateWrites.WithLabelValues(result)
	}
	for _, v := range Verdicts {
		m.requests.WithLabelValues(v)
	}
	return m
}

// BuildInfo registers crawl_signer_build_info, 1 with the version as label.
func (m *Metrics) BuildInfo(version string) {
	g := prometheus.NewGauge(prometheus.GaugeOpts{
		Name:        "crawl_signer_build_info",
		Help:        "Always 1; the version label names the running build.",
		ConstLabels: prometheus.Labels{"version": version},
	})
	g.Set(1)
	m.reg.MustRegister(g)
}

// Reload counts one reload of the keys, by whether the new keys now sign.
func (m *Metrics) Reload(ok bool) {
	m.reloads.WithLabelValues(result(ok)).Inc()
}

// StateWrite counts one write of the state file, by whether it succeeded.
func (m *Metrics) StateWrite(ok bool) {
	m.stateWrites.WithLabelValues(result(ok)).Inc()
}

// StateDropped counts n entries a write left out of the state file to fit
// its size bound.
func (m *Metrics) StateDropped(n int) { m.dropped.Add(float64(n)) }

// Verdict counts one request and how long its decision took; it fits
// extproc.Server.Count.
func (m *Metrics) Verdict(v string, took time.Duration) {
	m.requests.WithLabelValues(v).Inc()
	m.decisions.Observe(took.Seconds())
}

// Cache registers c's size gauges and counts its hits and misses.
func (m *Metrics) Cache(c *robots.Cache) {
	c.OnLookup = func(hit bool) {
		if hit {
			m.hits.Inc()
		} else {
			m.misses.Inc()
		}
	}
	m.reg.MustRegister(
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name: "crawl_signer_robots_cache_entries", Help: "Origins in the robots.txt cache.",
		}, func() float64 { n, _ := c.Stats(); return float64(n) }),
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name: "crawl_signer_robots_cache_bytes",
			Help: "Size of the cached robots.txt rules.",
		}, func() float64 { _, b := c.Stats(); return float64(b) }),
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name: "crawl_signer_robots_fetches_in_flight",
			Help: "robots.txt fetches running; at the limit, new ones wait.",
		}, func() float64 { n, _ := c.Fetching(); return float64(n) }),
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name: "crawl_signer_robots_fetches_limit",
			Help: "The most robots.txt fetches that run at once.",
		}, func() float64 { _, n := c.Fetching(); return float64(n) }),
	)
}

// PacingStore registers the metrics of a pacing store in Redis, and has p
// report its calls to them.
func (m *Metrics) PacingStore(p *redispacer.Pacer) {
	seconds := prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name: "crawl_signer_pacing_store_seconds",
		Help: "Pacing store call duration by operation.",
		// From a local Redis's fraction of a millisecond to the longest
		// timeout_ms, 10 seconds.
		Buckets: []float64{
			.0001,
			.0005,
			.001,
			.0025,
			.005,
			.01,
			.025,
			.05,
			.1,
			.25,
			.5,
			1,
			2.5,
			5,
			10,
		},
	}, []string{"operation"})
	errs := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "crawl_signer_pacing_store_errors_total",
		Help: "Pacing store calls that failed, by operation.",
	}, []string{"operation"})
	m.reg.MustRegister(seconds, errs)
	// Present from the start, so an alert's rate() sees the first error.
	for _, op := range redispacer.Operations {
		errs.WithLabelValues(op)
	}
	p.OnCall = func(op string, took time.Duration, err error) {
		seconds.WithLabelValues(op).Observe(took.Seconds())
		if err != nil {
			errs.WithLabelValues(op).Inc()
		}
	}
}

type fetcher struct {
	m *Metrics
	f robots.Fetcher
}

// Fetcher wraps f to count robots.txt fetches by outcome.
func (m *Metrics) Fetcher(f robots.Fetcher) robots.Fetcher { return fetcher{m, f} }

func (w fetcher) Fetch(
	ctx context.Context,
	o robots.Origin,
	etag string,
) (robots.Result, error) {
	start := time.Now()
	r, err := w.f.Fetch(ctx, o, etag)
	w.m.fetchSecs.Observe(time.Since(start).Seconds())
	outcome := resultError
	if err == nil {
		outcome = strconv.Itoa(r.Status/100) + "xx"
	}
	w.m.fetches.WithLabelValues(outcome).Inc()
	return r, err
}

type backend struct {
	m *Metrics
	b sign.Backend
}

// Backend wraps b to count and time signing calls.
func (m *Metrics) Backend(b sign.Backend) sign.Backend { return backend{m, b} }

func (w backend) Sign(ctx context.Context, msg []byte) ([]byte, error) {
	start := time.Now()
	sig, err := w.b.Sign(ctx, msg)
	w.m.signSeconds.Observe(time.Since(start).Seconds())
	w.m.signs.WithLabelValues(result(err == nil)).Inc()
	return sig, err
}
