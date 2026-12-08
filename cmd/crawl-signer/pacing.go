package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/redis/go-redis/v9/maintnotifications"

	"github.com/matchory/crawl-signer/internal/config"
	"github.com/matchory/crawl-signer/internal/extproc"
	"github.com/matchory/crawl-signer/internal/metrics"
	"github.com/matchory/crawl-signer/internal/redispacer"
	"github.com/matchory/crawl-signer/internal/robots"
)

// origins sets up what crawl-signer knows about origins: the pacer requests
// go through, and the state file it is restored from and kept in. stop ends
// both, with the state file's shutdown write when clean; only its first call
// does anything.
func origins(
	ctx context.Context,
	cfg config.Config,
	cache *robots.Cache,
	m *metrics.Metrics,
) (extproc.Pacer, func(clean bool), error) {
	pacer := robots.NewPacer(
		cache.Delay,
		time.Duration(cfg.MaxCrawlDelaySeconds)*time.Second,
		time.Duration(cfg.MaxRetryAfterSeconds)*time.Second,
		time.Now,
	)
	st, err := openState(cfg, cache, pacer, m, time.Now)
	if err != nil {
		return nil, nil, err
	}
	stopState := st.start(ctx)
	paced, closePacing, err := pacingStore(ctx, cfg, cache, pacer, m)
	if err != nil {
		stopState(false)
		return nil, nil, err
	}
	var once sync.Once
	return paced, func(clean bool) {
		once.Do(func() {
			closePacing()
			stopState(clean)
		})
	}, nil
}

// pacingStore returns the pacer requests go through: pacer itself, or the
// pacing store cfg names, which then checks Redis until ctx ends. The
// returned func closes what it opened.
func pacingStore(
	ctx context.Context,
	cfg config.Config,
	cache *robots.Cache,
	pacer *robots.Pacer,
	m *metrics.Metrics,
) (extproc.Pacer, func(), error) {
	if cfg.PacingStore == nil {
		return extproc.Local(pacer), func() {}, nil
	}
	r := cfg.PacingStore.Redis
	timeout := time.Duration(r.TimeoutMS) * time.Millisecond
	opts := &redis.Options{
		Addr:     r.Address,
		Username: r.Username,
		// Each call has its own deadline; a retry within it only adds load
		// to a Redis that is struggling.
		MaxRetries: -1,
		// No CLIENT SETINFO or CLIENT MAINT_NOTIFICATIONS on connect, so
		// an ACL needn't allow them.
		DisableIdentity:          true,
		MaintNotificationsConfig: &maintnotifications.Config{Mode: maintnotifications.ModeDisabled},
		// Without it go-redis reads and writes under its own timeouts,
		// whatever the deadline of the call; with them all at timeout_ms,
		// no part of a call can take longer.
		ContextTimeoutEnabled: true,
		DialTimeout:           timeout,
		ReadTimeout:           timeout,
		WriteTimeout:          timeout,
	}
	if path, ok := strings.CutPrefix(r.Address, "unix://"); ok {
		opts.Network, opts.Addr = "unix", path
	}
	if r.TLS {
		opts.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	if r.Password != nil {
		pw, err := r.Password.Read()
		if err != nil {
			return nil, nil, fmt.Errorf("pacing_store.redis.password: %w", err)
		}
		opts.Password = strings.TrimSpace(string(pw))
	}
	client := redis.NewClient(opts)

	host, _ := os.Hostname()
	p := redispacer.New(client, cache.Delay, redispacer.Options{
		Prefix:   r.KeyPrefix,
		MaxDelay: time.Duration(cfg.MaxCrawlDelaySeconds) * time.Second,
		MaxHold:  time.Duration(cfg.MaxRetryAfterSeconds) * time.Second,
		Timeout:  timeout,
	}, host+":"+strconv.Itoa(os.Getpid()), time.Now)
	m.PacingStore(p)
	// The holds a state file had before the pacing store, which pacer took
	// up: this instance refuses their origins until Redis has them.
	p.Seed(pacer.Holds())

	// Startup doesn't wait for Redis: until a check succeeds, paced
	// requests are refused, as when it fails later. Checks go on while the
	// servers stop after ctx ends, as requests still come; the returned
	// func ends them.
	ctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	done := make(chan struct{})
	go func() {
		defer close(done)
		p.Run(ctx)
	}()
	slog.Info("holds and pacing are kept in Redis", "address", r.Address, "key_prefix", r.KeyPrefix)

	return p, func() {
		cancel()
		<-done
		_ = client.Close()
	}, nil
}
