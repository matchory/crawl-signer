package main

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/matchory/crawl-signer/internal/config"
	"github.com/matchory/crawl-signer/internal/extproc"
	"github.com/matchory/crawl-signer/internal/metrics"
	"github.com/matchory/crawl-signer/internal/robots"
)

// Without a pacing store, requests are paced in this process.
func TestPacingStoreLocal(t *testing.T) {
	cache := robots.NewCache(&delayFetcher{}, "ExampleBot", 1<<20, time.Now)
	pacer := robots.NewPacer(cache.Delay, time.Minute, time.Hour, time.Now)
	p, closeIt, err := pacingStore(
		t.Context(),
		config.Config{},
		cache,
		pacer,
		metrics.New(prometheus.NewRegistry()),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer closeIt()
	if p != extproc.Local(pacer) {
		t.Errorf("pacer %T, want the local one", p)
	}
}

// Guards: C2
//
// Two instances on one Redis, with its password, check it by themselves and
// pace an origin as one.
func TestPacingStoreRedis(t *testing.T) {
	m := miniredis.RunT(t)
	m.RequireAuth("secret")
	cfg := config.Config{
		MaxCrawlDelaySeconds: 60,
		MaxRetryAfterSeconds: 3600,
		PacingStore: &config.PacingStore{Redis: &config.Redis{
			Address:   m.Addr(),
			Password:  &config.DataSource{InlineString: "secret\n"},
			KeyPrefix: config.DefaultRedisKeyPrefix,
			TimeoutMS: 1000,
		}},
	}
	o := robots.Origin{Scheme: "https", Authority: "example.com"}
	var pacers []extproc.Pacer
	for range 2 {
		cache := robots.NewCache(&delayFetcher{}, "ExampleBot", 1<<20, time.Now)
		if got, _ := cache.Check(context.Background(), o, "/"); got != robots.Allowed {
			t.Fatalf("robots.txt: %v", got)
		}
		pacer := robots.NewPacer(cache.Delay, time.Minute, time.Hour, time.Now)
		p, closeIt, err := pacingStore(
			t.Context(),
			cfg,
			cache,
			pacer,
			metrics.New(prometheus.NewRegistry()),
		)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(closeIt)
		pacers = append(pacers, p)
	}
	// Once both have checked Redis, which begins the start-time rule, past
	// that rule.
	deadline := time.Now().Add(5 * time.Second)
	for _, p := range pacers {
		for {
			if _, err := p.Pace(context.Background(), o); err == nil {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("Redis never checked")
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	m.FastForward(time.Minute)

	for {
		w, err := pacers[0].Pace(context.Background(), o)
		if err == nil && w == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no request let through: %v, %v", w, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if w, err := pacers[1].Pace(context.Background(), o); err != nil || w != 30*time.Second {
		t.Errorf("the other instance's request: %v, %v; want the 30s Crawl-delay", w, err)
	}
}

// A password that can't be read stops startup.
func TestPacingStoreBadPassword(t *testing.T) {
	cfg := config.Config{PacingStore: &config.PacingStore{Redis: &config.Redis{
		Address:  "redis:6379",
		Password: &config.DataSource{EnvironmentVariable: "CRAWL_SIGNER_TEST_UNSET"},
	}}}
	cache := robots.NewCache(&delayFetcher{}, "ExampleBot", 1<<20, time.Now)
	pacer := robots.NewPacer(cache.Delay, time.Minute, time.Hour, time.Now)
	if _, _, err := pacingStore(
		t.Context(),
		cfg,
		cache,
		pacer,
		metrics.New(prometheus.NewRegistry()),
	); err == nil {
		t.Error("started without the password")
	}
}

// Guards: C2
//
// timeout_ms bounds a call to a Redis that accepts the connection and never
// answers, so the request is refused at once rather than after go-redis's
// own timeouts.
func TestPacingStoreTimeout(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lis.Close() })
	go func() {
		for {
			c, err := lis.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = c.Close() })
		}
	}()
	cfg := config.Config{
		MaxCrawlDelaySeconds: 60,
		MaxRetryAfterSeconds: 3600,
		PacingStore: &config.PacingStore{Redis: &config.Redis{
			Address: lis.Addr().String(), KeyPrefix: "t:", TimeoutMS: 50,
		}},
	}
	cache := robots.NewCache(&delayFetcher{}, "ExampleBot", 1<<20, time.Now)
	pacer := robots.NewPacer(cache.Delay, time.Minute, time.Hour, time.Now)
	p, closeIt, err := pacingStore(
		t.Context(),
		cfg,
		cache,
		pacer,
		metrics.New(prometheus.NewRegistry()),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(closeIt)

	start := time.Now()
	_, err = p.Held(context.Background(), robots.Origin{Scheme: "https", Authority: "example.com"})
	if took := time.Since(start); err == nil || took > 500*time.Millisecond {
		t.Errorf(
			"Held against a silent Redis: %v after %v, want an error within the timeout",
			err,
			took,
		)
	}
}
